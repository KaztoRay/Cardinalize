package server

import (
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 재시도 정책의 서버 측 파싱, docs/LLM재시도설계.md 참조. 5개 계층 중：
//   - 연결 수립 / 빈 응답 / 동일 provider 안전 윈도는 '엔드포인트를 따라감', 각 LLM 설정이 덮어쓸 수 있음
//     전역 기본값(profile의 특정 항목을 비우면 전역을 상속하고, 전역도 설정되지 않으면 내장 기본값 사용）；
//   - 서킷 차단 / 의도 재실행은 프로세스 수준이며 전역에 하나만 존재。
//
// 전역 정책은 DB 의 settings 한 행을 한 번 읽음, 호출 지점은 모두 저빈도 경로(provider 구축, work 마무리、
// 설정 저장), 캐시 계층을 더 둘 가치는 없음; 차단 파라미터는 예외——실패 경로에서 매번 읽어야 하므로
// applyRetryPolicy가 Registry에 넘겨 저장。

// retryPolicy reads the global policy; a nil DB yields the zero policy (all
// layers on their built-in defaults).
func (s *Server) retryPolicy() db.LLMRetryPolicy {
	if s.m == nil || s.m.pg == nil {
		return db.LLMRetryPolicy{}
	}
	return s.m.pg.LLMRetryPolicy()
}

// resolveRetry layers one profile's override on top of the global policy and
// converts the result into the form agent.Config carries. Rules combine field by
// field, so a profile that only pins an interval still inherits the global count.
func resolveRetry(o db.RetryOverride, pol db.LLMRetryPolicy) agent.RetryConfig {
	connect := o.Connect.Or(pol.Connect)
	empty := o.Empty.Or(pol.Empty)
	stream := o.Stream.Or(pol.Stream)
	return agent.RetryConfig{
		// 횟수는 여기서 유지「0=기본값 / 음수=끄기」의 원래 시맨틱: SDK의 MaxRetries /
		// EmptyResponseRetries 그것과 완전히 동형이므로 자체적으로 파싱하게 하면 됨。
		ConnectAttempts: connect.Attempts, ConnectInterval: connect.Interval(),
		EmptyAttempts: empty.Attempts, EmptyInterval: empty.Interval(),
		StreamAttempts: stream.Attempts, StreamInterval: stream.Interval(),
	}
}

// applyProfileRetry fills cfg.Retry for a profile read from the DB.
func (s *Server) applyProfileRetry(cfg *agent.Config, p *db.LLMProfile) {
	if p == nil {
		return
	}
	cfg.Retry = resolveRetry(p.Retry, s.retryPolicy())
}

// 서킷 브레이커(폴링 쿨다운)의 기본값, llmpool 내장값과 일치 —— 여기서는 「사용자가 값을 설정했을 때」만 덮어씀。
// 의도 재실행 기본값은 engine.go 의 modelErrorRetries / modelErrorRetryBackoff。

// applyRetryPolicy pushes the process-wide layers of the policy into the objects
// that consume them on a hot path: the circuit-breaker registry. Called at
// startup and whenever the policy is saved.
func (s *Server) applyRetryPolicy() {
	pol := s.retryPolicy()
	if s.llmHealth != nil {
		s.llmHealth.SetPolicy(pol.Breaker.Attempts, pol.Breaker.Interval())
	}
}

// modelErrorRetryPolicy resolves the intent-level replay knobs (layer ⑤): how
// many times a model_error work is re-run and how long to back off between runs.
func (e *Engine) modelErrorRetryPolicy() (retries int, backoff time.Duration) {
	retries, backoff = modelErrorRetries, modelErrorRetryBackoff
	if e == nil || e.m == nil || e.m.pg == nil {
		return retries, backoff
	}
	rule := e.m.pg.LLMRetryPolicy().Intent
	if rule.Attempts != 0 {
		retries = max(rule.Attempts, 0)
	}
	if d := rule.Interval(); d > 0 {
		backoff = d
	}
	return retries, backoff
}

// emptyTurnNudgeLimit resolves how many empty-turn continuations one work may
// inject (see steerHooks.Stop). It deliberately reuses layer ②'s knob —— 「빈 응답
// 재시도 횟수': 둘은 같은 일의 두 수단. SDK 레이어는 '콘텐츠 블록이 하나도 없음'을 담당, 수단은 다음을
// 동일 요청을 그대로 재전송;여기서는 '사고만 있고 본문도 도구도 없음'을 처리, 수단은 지시 하나를 추가하여 다음을 유도
// 모델이 기존 사고를 가지고 이어서 진행(이런 컨텍스트 형태로 결정되는 공회전에는 원본 재전송이 의미 없음). 공백 판정 기준
// 다른 이유는 SDK가 '이벤트를 yield한 적 있는지'를 기준으로 삼는데, 사고 증분 자체가 이벤트이기 때문——그러나 사용자가 설정
// 「빈 응답 재시도 횟수」로 표현하려는 것은 「모델이 실질 내용을 안 내놓으면 한 번 더」이며, 두 계층이 하나의 횟수를 공유
// 이 멘탈 모델에 들어맞음。
//
// 특정 profile의 오버라이드가 아니라 전역 정책을 읽음: 한 run이 중간에 페일오버로 profile을 바꿀 수 있는데, 이
// 의도 전체의 총량 게이트로, 엔드포인트 교체에 따라 바뀌면 안 됨. 의미는 SDK의 emptyRetries()와 동형:
// 0 = 기본값 defaultEmptyTurnNudges;-1(음수) = 공회전 재개 끄기;>0 = 해당 값 사용。
func (e *Engine) emptyTurnNudgeLimit() int {
	if e == nil || e.m == nil || e.m.pg == nil {
		return defaultEmptyTurnNudges
	}
	switch n := e.m.pg.LLMRetryPolicy().Empty.Attempts; {
	case n == 0:
		return defaultEmptyTurnNudges
	case n < 0:
		return 0
	default:
		return n
	}
}
