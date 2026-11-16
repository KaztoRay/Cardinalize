package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"runtime"
	"sync"
	"time"

	"github.com/Autumn-27/artex/selfupdate"
)

// 페이지 원클릭 업데이트의 HTTP 면. 실제 다운로드/검증/교체 로직은 전부 selfupdate 패키지 안에 있음,
// 여기서는 인증 경계, 동시성 상호 배제, 진행 상황 브로드캐스트, 그리고"종료해야 함"알림 main.
//
// 재시작은 본 프로세스가 수행하지 않음: 새 버전을 스테이징한 뒤 프로세스는 selfupdate.ExitRestart로 종료,
// 감시 스크립트(start.sh / start.bat, Docker 환경에서는 ENTRYPOINT)가 재기동.

// 사용자에게 노출되는 업데이트 메시지(SSE 진행 메시지·검사 사유·에러 응답).
// 프런트엔드(system/settings 의 update-card)가 progress.message·reason·writeErr
// 본문을 그대로 렌더하므로 한국어로 둔다. 로그·중국어 주석은 Z2(로그 최하위)라 범위 밖.
const (
	updateMsgPreparing          = "준비 중…"
	updateMsgFailed             = "업데이트 실패"
	updateMsgStaged             = "새 버전이 준비되었습니다. 재시작 중…"
	updateErrNotReleaseFmt      = "현재 버전 %q 은(는) 정식 릴리스 버전이 아니므로 원클릭 업데이트를 사용할 수 없습니다"
	updateErrAlreadyLatestFmt   = "이미 최신 버전입니다 (%s)"
	updateErrInProgress         = "이미 업데이트가 진행 중입니다"
	updateErrRollbackInProgress = "업데이트가 진행 중이어서 롤백할 수 없습니다"
)

// restartCh 업그레이드 준비 완료 또는 롤백 완료 후 닫힘, main이 수신하면 ExitRestart로 종료.
var (
	restartOnce sync.Once
	restartCh   = make(chan struct{})
)

// RestartRequested 에서 하나를 반환"종료하고 데몬 프로세스가 나를 재기동하게 할 것"때 닫힌 channel.
func RestartRequested() <-chan struct{} { return restartCh }

func requestRestart() { restartOnce.Do(func() { close(restartCh) }) }

// bootState 이번 시작 시 selfupdate.Bootstrap의 결론(업그레이드 성공 / 방금 롤백 /
// 임시 저장 파일이 폐기됨), main이 주입하며 /api/update/check가 직전 업그레이드의 결과를 프론트엔드에 사실대로 알려주는 데 사용.
var (
	bootStateMu sync.Mutex
	bootState   selfupdate.State
)

// SetBootUpdateState main이 시작 시 한 번 호출.
func SetBootUpdateState(st selfupdate.State) {
	bootStateMu.Lock()
	defer bootStateMu.Unlock()
	bootState = st
}

func bootUpdateState() selfupdate.State {
	bootStateMu.Lock()
	defer bootStateMu.Unlock()
	return bootState
}

// releaseCache GitHub의 최신 버전 조회 결과 캐시.
//
// 상단 바의"새 버전 있음"알림은 전체 페이지 로드마다 한 번 조회, 인증되지 않은 GitHub API는
// IP 당 시간당 60 회——캐시하지 않으면 탭 몇 개 더 열거나 페이지 몇 번 새로고침으로 할당량을 소진함,
// 이후 정작 갱신하려 할 때 오히려 조회가 안 됨. 사용자가 명시적으로 클릭"업데이트 확인"시 force로 캐시 우회 가능.
type releaseCache struct {
	mu  sync.Mutex
	rel *selfupdate.Release
	err error
	at  time.Time
	// fetch 데이터 조회 함수로, 테스트용으로만 남긴 주입 지점; nil이면 실제 GitHub 조회로 진행.
	fetch func(context.Context, *http.Client) (*selfupdate.Release, error)
}

const (
	releaseTTL = 30 * time.Minute
	// 실패 결과도 잠시 캐시, 그렇지 않으면 GitHub 접근 불가 시 매 페이지 로드마다 타임아웃을 하염없이 기다려야 함;
	// 단 TTL은 짧아야 하며, 네트워크 복구 후 빠르게 자체 회복됨.
	releaseErrTTL = 2 * time.Minute
	// 조회용 타임아웃. NewClient의 30분 타임아웃은 전체 패키지 다운로드용이며, 버전 조회는 그만큼 기다릴 수 없음.
	releaseTimeout = 20 * time.Second
)

var relCache = &releaseCache{}

// get 최신 Release 반환, 캐시 적중 시 네트워크 접근 안 함.
//
// 데이터 조회 동안 락을 계속 보유: 동시 요청은 같은 쿼리 결과를 대기열로 기다림, 각자 호출하지 않음 GitHub
// (페이지 로드 직후 여러 탭이 동시에 조회하는 때가 바로 레이트 리밋이 가장 잘 트리거되는 순간).
func (c *releaseCache) get(ctx context.Context, client *http.Client, force bool) (*selfupdate.Release, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !force {
		ttl := releaseTTL
		if c.err != nil {
			ttl = releaseErrTTL
		}
		if !c.at.IsZero() && time.Since(c.at) < ttl {
			return c.rel, c.err
		}
	}

	fetch := c.fetch
	if fetch == nil {
		fetch = selfupdate.FetchLatest
	}
	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()
	rel, err := fetch(ctx, client)
	// 요청 취소(사용자가 탭을 닫음)는 GitHub에 문제가 있다는 뜻이 아님, 이를 캐시에 쓰지 말 것,
	// 그렇지 않으면 다음 방문자가 영문 모를 메시지를 받게 됨"취소됨"오류.
	if err != nil && ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
		return c.rel, err
	}
	c.rel, c.err, c.at = rel, err, time.Now()
	return rel, err
}

// updateProgress 프론트엔드로 푸시하는 진행 상황 한 건.
type updateProgress struct {
	Phase   selfupdate.Phase `json:"phase"`
	Percent int              `json:"percent"` // 다운로드 단계에서만 의미 있음; 그 외는 -1
	Message string           `json:"message"`
	Version string           `json:"version,omitempty"`
	Error   string           `json:"error,omitempty"`
}

// updateHub 한 번의 업그레이드 진행 상태를 보유하고 SSE 구독자에게 브로드캐스트.
//
// running 동시에 뮤텍스 역할: 업그레이드 중 다시 POST /api/update/apply 하면 바로 409,
// 두 goroutine 이 동일 artex.new 에 동시에 쓰는 것 방지.
type updateHub struct {
	mu      sync.Mutex
	running bool
	cur     updateProgress
	subs    map[chan updateProgress]struct{}
}

var updHub = &updateHub{
	cur:  updateProgress{Phase: selfupdate.PhaseIdle, Percent: -1},
	subs: map[chan updateProgress]struct{}{},
}

// begin 업그레이드 권한 선점, 이미 진행 중이면 반환 false.
func (h *updateHub) begin(version string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.running {
		return false
	}
	h.running = true
	h.cur = updateProgress{Phase: selfupdate.PhaseDownload, Percent: 0, Message: updateMsgPreparing, Version: version}
	h.fanout(h.cur)
	return true
}

// finish 한 번의 업그레이드 종료. err가 nil이면 임시 저장 성공, 재시작 대기.
func (h *updateHub) finish(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.running = false
	if err != nil {
		h.cur = updateProgress{Phase: selfupdate.PhaseFailed, Percent: -1, Message: updateMsgFailed, Error: err.Error(), Version: h.cur.Version}
	} else {
		h.cur = updateProgress{Phase: selfupdate.PhaseStaged, Percent: 100, Message: updateMsgStaged, Version: h.cur.Version}
	}
	h.fanout(h.cur)
}

func (h *updateHub) publish(ph selfupdate.Phase, pct int, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cur = updateProgress{Phase: ph, Percent: pct, Message: msg, Version: h.cur.Version}
	h.fanout(h.cur)
}

// fanout h.mu를 보유한 상태에서 호출해야 함. 구독자 channel은 버퍼가 있으며, 가득 차면 드롭——
// 진행 상황은 폐기 가능한 일시적 정보이므로, 멈춘 SSE 연결이 업그레이드 자체를 막게 해서는 절대 안 됨.
func (h *updateHub) fanout(p updateProgress) {
	for ch := range h.subs {
		select {
		case ch <- p:
		default:
		}
	}
}

func (h *updateHub) snapshot() (updateProgress, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cur, h.running
}

func (h *updateHub) subscribe() (<-chan updateProgress, func()) {
	ch := make(chan updateProgress, 64)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, ch)
			h.mu.Unlock()
			close(ch)
		})
	}
}

// updateCheck GitHub의 최신 정식 버전을 조회하여 현재 버전과 비교.
//
// 프론트엔드도 api.github.com 에 직접 연결함(GitHub 의 CORS 는 *), 그러나**본 인터페이스를 기준으로 함**:
// 다운로드는 백엔드가 수행, 백엔드가 GitHub에 접근 가능해야 업데이트를 논할 수 있음. 브라우저는 연결되고 서버는 연결 안 됨
// 경우가 흔함(서버가 내부망에 있거나 프록시가 브라우저에만 설정됨), 그럴 때 업데이트를 누르면 반드시 실패,
// 차라리 이 검사 단계에서 사실대로 에러를 내는 것이 나음.
func (s *Server) updateCheck(w http.ResponseWriter, r *http.Request) {
	current := BuildVersion
	mode := "binary"
	if selfupdate.InDocker() {
		mode = "docker"
	}
	boot := bootUpdateState()
	out := map[string]any{
		"current":     current,
		"mode":        mode,
		"os":          runtime.GOOS,
		"arch":        runtime.GOARCH,
		"has_backup":  selfupdate.HasBackup(),
		"repo":        selfupdate.Repo,
		"boot_notice": boot.Detail,
		"rolled_back": boot.RolledBack,
	}

	// 상단 바 안내는 캐시 사용(기본값); 사용자가 클릭하면"업데이트 확인"일 때 함께 포함 force=1 강제 origin 재요청.
	force := r.URL.Query().Get("force") != ""
	client := selfupdate.NewClient(s.m.GlobalProxy())
	rel, err := relCache.get(r.Context(), client, force)
	if err != nil {
		out["error"] = err.Error()
		writeJSON(w, 200, out)
		return
	}

	latest := rel.TagName
	out["latest"] = latest
	out["notes"] = rel.Body
	out["html_url"] = rel.HTMLURL
	if !rel.PublishedAt.IsZero() {
		out["published_at"] = rel.PublishedAt.Format(time.RFC3339)
	}

	asset := selfupdate.AssetName(latest, runtime.GOOS, runtime.GOARCH)
	out["asset"] = asset
	if a, ok := rel.FindAsset(asset); ok {
		out["asset_available"] = true
		out["size"] = a.Size
	} else {
		out["asset_available"] = false
	}

	cmp, comparable := selfupdate.CompareVersions(current, latest)
	out["comparable"] = comparable
	out["has_update"] = comparable && cmp < 0
	if !comparable {
		// 개발 빌드(dev / git describe 접미사 포함)는 비교 가능한 버전 번호가 없음. 통과시키면 단지
		// 정식 버전으로 로컬 디버깅 중인 바이너리를 덮어쓰게 되므로, 업데이트를 아예 제공 안 함.
		out["reason"] = fmt.Sprintf(updateErrNotReleaseFmt, current)
	}
	writeJSON(w, 200, out)
}

// updateApply 새 버전을 다운로드·스테이징, 완료 후 프로세스를 종료시켜 데몬 스크립트가 재시작하게 함.
//
// 즉시 202 반환, 실제 작업은 백그라운드 goroutine에서 실행: 전체 패키지 다운로드는 몇 분 걸릴 수 있음,
// 요청에 걸어두면 리버스 프록시 타임아웃으로 끊김. 진행률은 다음으로 /api/update/stream.
func (s *Server) updateApply(w http.ResponseWriter, r *http.Request) {
	current := BuildVersion

	// 캐시 경유: 설치되는 것이 사용자가 UI에서 보고 확인한 바로 그 버전임을 보장.
	client := selfupdate.NewClient(s.m.GlobalProxy())
	rel, err := relCache.get(r.Context(), client, false)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	cmp, comparable := selfupdate.CompareVersions(current, rel.TagName)
	if !comparable {
		writeErr(w, 400, fmt.Sprintf(updateErrNotReleaseFmt, current))
		return
	}
	if cmp >= 0 {
		writeErr(w, 400, fmt.Sprintf(updateErrAlreadyLatestFmt, current))
		return
	}
	if !updHub.begin(rel.TagName) {
		writeErr(w, 409, updateErrInProgress)
		return
	}

	go func() {
		// 의도적으로 요청의 ctx가 아닌 s.ctx 사용: HTTP 응답이 반환되면 요청은 끝나버림,
		// 그 위에 걸어 다운로드하면 즉시 취소됨.
		err := selfupdate.Stage(s.ctx, client, rel, current, func(ph selfupdate.Phase, pct int, msg string) {
			updHub.publish(ph, pct, msg)
		})
		updHub.finish(err)
		if err != nil {
			log.Printf("[update] 업데이트 실패:%v", err)
			return
		}
		log.Printf("[update] %s → %s 스테이징 완료, 교체를 마치기 위해 곧 종료", current, rel.TagName)
		// 마지막 진행 상황을 프런트엔드에 푸시할 시간을 조금 둔 뒤 종료 트리거.
		time.Sleep(1500 * time.Millisecond)
		requestRestart()
	}()

	writeJSON(w, 202, map[string]any{"ok": true, "target": rel.TagName})
}

// updateRollback 능동적으로 이전 버전으로 되돌림(교체 전 백업한 artex.old).
func (s *Server) updateRollback(w http.ResponseWriter, r *http.Request) {
	if _, running := updHub.snapshot(); running {
		writeErr(w, 409, updateErrRollbackInProgress)
		return
	}
	if err := selfupdate.Rollback(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	log.Printf("[update] 이전 버전으로 수동 롤백됨, 전환 완료를 위해 곧 종료")
	writeJSON(w, 202, map[string]any{"ok": true})
	go func() {
		time.Sleep(500 * time.Millisecond)
		requestRestart()
	}()
}

// updateStream SSE로 업데이트 진행률 푸시.
func (s *Server) updateStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := updHub.subscribe()
	defer unsub()

	send := func(p updateProgress) {
		b, _ := json.Marshal(p)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}
	// 먼저 현재 상태를 하나 보완하여, 페이지 새로고침 후 진행 중인 업그레이드를 즉시 볼 수 있게 함.
	cur, _ := updHub.snapshot()
	send(cur)

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case p, ok := <-ch:
			if !ok {
				return
			}
			send(p)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
