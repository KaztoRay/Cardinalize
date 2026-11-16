package agent

import (
	"log"
	"path/filepath"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/noaadapter"
)

// noaWarn returns a diagnostics sink tagging non-fatal noa messages with the
// session, routed through the package logger (agents have no per-instance one).
func noaWarn(session string) func(string) {
	return func(msg string) { log.Printf("[noa] %s: %s", session, msg) }
}

// noa norma v0.4.0이 도입한 '모델 주도 컨텍스트 압축' 메커니즘, 플랫폼 실험 기능으로 사용자가 다음에서 설정
// 시스템 설정의 스위치. 내장 compaction과 상호 배타적임: noaadapter.Enable이 유일한 진입점이며, 한 번 연결하면
// 컨텍스트 인수기(Compactor), Compress 도구, 세 구간의 상주 프롬프트, Enable을 호출하지 않으면 꺼진 상태
// (내장 compaction 은 정상 동작). 스위치는 각 agent 가 주입한 noaEnabledFn 이 파싱, run 마다 읽음
// 한 번, 그래서 전환은 이후 시작되는 run 에만 영향, 재구성 불필요 agent。

// enableNoa 파서 보고가 켜져 있을 때 noa 를 opts 에 연결. archiveRoot 는 압축 원문의 영속화 기준 디렉터리
// (전역 workDir 가져옴, 각 agent는 통일하여 다음에 위치 <workDir>/noa 아래, 작업/의도 디렉터리에 따라 분산되지 않음),sessionID
// 그 하위 아카이브 서브디렉터리 명명(전역 고유, 동일 기본 디렉터리 내 충돌 없음))。
//
// noa 실험 기능임: 연동 실패가 실제 작업을 중단시켜서는 안 됨. 오류 발생 시 onWarn으로 보고하고 내장 압축으로 폴백。
// 활성화 성공 시 opts.Compaction을 비워, agentcore가 '두 컨텍스트 관리자가 동시에 설정됨' 경고를 내는 것을 방지。
func enableNoa(opts *agentcore.Options, enabled func() bool, archiveRoot, sessionID string, onWarn func(string)) {
	if enabled == nil || !enabled() {
		return
	}
	if opts.OnWarn == nil {
		opts.OnWarn = onWarn
	}
	if err := noaadapter.Enable(opts, noaadapter.Options{
		ArchiveBaseDir: filepath.Join(archiveRoot, "noa"),
		SessionID:      sessionID,
		OnWarn:         onWarn,
	}); err != nil {
		if onWarn != nil {
			onWarn("noa 압축 활성화 실패, 내장 압축으로 폴백: " + err.Error())
		}
		return
	}
	// Compactor Compaction 을 오버라이드, 다만 둘이 공존하면 agentcore 가 매번 경고;명확히 비움。
	opts.Compaction = nil
}
