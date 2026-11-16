package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"
)

// smokeEnv 스모크 테스트로 기동된 자식 프로세스를 바로 건너뛰게 함 Bootstrap.
//
// 엄밀히는 추가하지 않아도 문제없음: 자식 프로세스의 os.Executable()은 artex.new, 유도된
// 모든 경로에 .new 접두사가 붙어 실제 업그레이드 파일에 닿지 않음. 하지만 이런 우연에 의존하는 것은 너무 취약,
// 명시적 숏서킷이 한눈에 보이고, 자식 프로세스의 불필요한 디스크 탐색도 절약.
const smokeEnv = "ARTEX_SELFUPDATE_SMOKE"

// Action Bootstrap이 main에 주는 지시.
type Action int

const (
	// Continue: 평소대로 시작 server.
	Continue Action = iota
	// Restart: 즉시 ExitRestart 로 종료하여 데몬 스크립트가 다시 띄우게 함.
	Restart
)

// State 이번 시작 시의 업그레이드 상태 설명, /api/update/check 가 프론트엔드에 사실대로 알려주는 용도
// "직전 업그레이드가 성공했는지 롤백됐는지".
type State struct {
	Pending     bool   // 교체 후 아직 안정 확인 안 됨
	RolledBack  bool   // 이번 기동에서 방금 자동 롤백을 수행함
	FailedStage bool   // 스테이징 파일 검증/스모크 미통과, 폐기됨
	Detail      string // 사용자 대상 한 줄 설명
}

// Bootstrap main의 맨 처음에 실행, 포트 리스닝이나 DB 열기보다 반드시 먼저 호출해야 함.
//
// 세 가지 상황:
//
//	① 임시 파일 존재 artex.new  → 검증 + 스모크 테스트, 통과하면 교체 후 재시작 요구; 미통과면 폐기하고 구버전 계속 실행
//	② 마커 파일만 남음          → 방금 교체 완료되었음을 나타냄, 시도 1회 누적; 연속 실패가 충분히 많으면 롤백
//	③ 아무것도 없음            → 정상 시작
func Bootstrap() (Action, State) {
	if os.Getenv(smokeEnv) != "" {
		return Continue, State{}
	}
	p, err := ResolvePaths()
	if err != nil {
		log.Printf("[update] 부트스트랩 건너뛰기:%v", err)
		return Continue, State{}
	}

	if _, err := os.Stat(p.New); err == nil {
		return applyStaged(p)
	}

	m, ok := readMarker(p.Marker)
	if !ok {
		return Continue, State{}
	}
	return confirmOrRollback(p, m)
}

// applyStaged 처리"임시 파일 존재"의 상황: 검증 통과 시 교체, 실패 시 폐기.
//
// 여기가 업그레이드 경로 전체에서 실행 파일을 덮어쓰는 유일한 곳이자 마지막 관문——스모크 테스트로 차단
// 다운로드 손상, 아키텍처 선택 오류, 동적 링크 누락 같은 문제. 실행되지 않는 바이너리를 한번 통과시키면,
// 가디언 스크립트가 지치지 않고 반복해서 기동시킴, Go 코드는 아예 실행 기회가 없어 자동 롤백도 불가능.
func applyStaged(p Paths) (Action, State) {
	m, _ := readMarker(p.Marker)

	if err := verifyStaged(p); err != nil {
		log.Printf("[update] 임시 저장된 신버전이 검증을 통과하지 못해 폐기됨, 현재 버전으로 계속 실행:%v", err)
		cleanStaged(p)
		_ = os.Remove(p.Marker)
		return Continue, State{FailedStage: true, Detail: "새 버전 검증에 실패해 폐기했습니다: " + err.Error()}
	}

	if err := swap(p); err != nil {
		log.Printf("[update] 교체 실패, 현재 버전으로 계속 실행:%v", err)
		cleanStaged(p)
		_ = os.Remove(p.Marker)
		return Continue, State{FailedStage: true, Detail: "버전 교체에 실패했습니다: " + err.Error()}
	}

	// 교체 설치 성공. 마커를 유지하여 다음 시작(실행되는 것이 새 버전)에서 안정 여부를 확인하도록 넘김.
	m.Attempts = 0
	if m.StagedAt == 0 {
		m.StagedAt = time.Now().Unix()
	}
	if err := writeMarker(p.Marker, m); err != nil {
		log.Printf("[update] 업그레이드 마커 쓰기 실패(자동 롤백 능력 상실):%v", err)
	}
	log.Printf("[update] %s 로 교체 완료, 재시작을 위해 종료(exit %d)", orUnknown(m.To), ExitRestart)
	return Restart, State{Pending: true}
}

// confirmOrRollback 처리"교체 후의 시작": 시도 횟수 누적, 한도 초과 시 구 버전으로 되돌림.
//
// 카운트는 Go 코드가 실행된 후에만 증가하므로, 그것이 커버하는 것은"실행은 되지만 초기화 시 크래시"
// (설정 비호환, 포트 점유, DB 마이그레이션 실패와 같은 장애;"근본적으로 불가능 exec" 교체 전의
// 스모크 테스트로 막음, 둘을 합쳐야 완전함.
func confirmOrRollback(p Paths, m marker) (Action, State) {
	m.Attempts++
	if m.Attempts > maxAttempts {
		if err := rollback(p); err != nil {
			// 롤백마저 실패하면 더는 재시작하지 말 것, 아니면 무한 재시작에 빠짐. 표시 제거,
			// 프로세스를 현재 상태로 기동——기동 실패 시 사용자는 적어도 로그에서 원인을 볼 수 있음.
			log.Printf("[update] 신버전이 %d회 연속 기동 실패했고 롤백도 실패:%v", maxAttempts, err)
			_ = os.Remove(p.Marker)
			return Continue, State{Detail: "새 버전 시작에 실패하고 롤백도 실패했습니다: " + err.Error()}
		}
		log.Printf("[update] 새 버전이 연속 %d회 시작 실패, %s로 롤백됨, 재시작을 위해 종료(exit %d)",
			maxAttempts, orUnknown(m.From), ExitRestart)
		_ = os.Remove(p.Marker)
		return Restart, State{RolledBack: true, Detail: fmt.Sprintf("새 버전 시작에 실패해 이전 버전으로 롤백했습니다(%s)", orUnknown(m.From))}
	}
	if err := writeMarker(p.Marker, m); err != nil {
		log.Printf("[update] 업그레이드 마커 업데이트 실패:%v", err)
	}
	log.Printf("[update] 새 버전 시작 중(%d/%d번째 시도), 안정 동작 후 업그레이드를 확정함",
		m.Attempts, maxAttempts)
	return Continue, State{Pending: true}
}

// Settle 새 버전이 안정적으로 실행됨을 확인하고, 업그레이드 마커 제거.
//
// main 이 HTTP 리스닝 시작 후 지연 호출: 이 시간을 넘겨 살아남아야 유효, 아니면 표시가 그대로 남음,
// 다음 기동 시 시도 횟수를 계속 누적, 롤백이 트리거될 때까지.
func Settle() {
	p, err := ResolvePaths()
	if err != nil {
		return
	}
	settle(p)
}

func settle(p Paths) {
	if _, ok := readMarker(p.Marker); !ok {
		return // 업그레이드 후의 시작이 아님, 할 일 없음
	}
	if err := os.Remove(p.Marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("[update] 업그레이드 플래그 제거 실패:%v", err)
		return
	}
	log.Printf("[update] 새 버전이 안정적으로 실행, 업그레이드 완료(이전 버전은 다음으로 보존) %s)", p.Old)
}

// SettleDelay 는 판정"새 버전이 살아남음"필요한 실행 시간.
const SettleDelay = 30 * time.Second

// verifyStaged 스테이징 파일 검증: 먼저 SHA256 대조, 그 다음 실제로 기동해 한 번 실행.
func verifyStaged(p Paths) error {
	want, err := os.ReadFile(p.Sum)
	if err != nil {
		return fmt.Errorf("체크섬 읽기 실패: %w", err)
	}
	got, err := fileSHA256(p.New)
	if err != nil {
		return fmt.Errorf("체크섬 계산 실패: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(string(want)), got) {
		return errors.New("SHA256 이 일치하지 않습니다(다운로드가 손상됐거나 변조됨)")
	}
	return smokeTest(p.New)
}

// smokeTest -h 로 새 바이너리를 기동해 현재 시스템에서 실제로 실행 가능한지 확인.
// 이것은 다운로드 절단, 아키텍처 선택 오류(exec format error), 의존성 누락 등 큰 부류의 문제를 막음.
func smokeTest(bin string) error {
	if err := os.Chmod(bin, 0o755); err != nil {
		return fmt.Errorf("실행 권한 부여 실패: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, "-h")
	cmd.Env = append(os.Environ(), smokeEnv+"=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return errors.New("스모크 테스트 시간 초과(새 바이너리가 응답하지 않음)")
	}
	if err != nil {
		snippet := strings.TrimSpace(string(out))
		if len(snippet) > 300 {
			snippet = snippet[:300] + "…"
		}
		return fmt.Errorf("스모크 테스트 실패: %v: %s", err, snippet)
	}
	return nil
}

// swap 현재 바이너리를 임시 저장된 신버전으로 교체.
//
// Unix 와 Windows 모두 실행 중인 실행 파일의 rename을 허용(Windows가 금지하는 것은 삭제와)
// 덮어쓰기, rename은 여기에 포함되지 않음), 따라서 여기서는 플랫폼을 구분할 필요도, 먼저 자신을 멈출 필요도 없음.
func swap(p Paths) error {
	// Windows 의 rename은 기존 대상을 덮어쓰지 않으므로, 이전 업그레이드가 남긴 .old를 먼저 정리해야 함.
	if err := os.Remove(p.Old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("이전 백업 %s 정리 실패: %w", p.Old, err)
	}
	if err := os.Rename(p.Current, p.Old); err != nil {
		return fmt.Errorf("현재 버전 백업 실패: %w", err)
	}
	if err := os.Rename(p.New, p.Current); err != nil {
		// 교체 실패했으나 현재 버전이 이미 옮겨졌으면, 반드시 원래대로 되돌려야 함, 그렇지 않으면 다음 시작 시 실행 파일이 없음.
		if rerr := os.Rename(p.Old, p.Current); rerr != nil {
			return fmt.Errorf("새 버전 설치 실패(%v), 현재 버전 복구도 실패: %w", err, rerr)
		}
		return fmt.Errorf("새 버전 설치 실패: %w", err)
	}
	_ = os.Remove(p.Sum)
	return nil
}

// rollback swap 백업한 구버전으로 되돌림.
func rollback(p Paths) error {
	if _, err := os.Stat(p.Old); err != nil {
		return fmt.Errorf("롤백할 백업이 없습니다(%s): %w", p.Old, err)
	}
	// 기동 안 되는 새 버전을 .failed 로 옮겨 조사용으로 보존, 바로 삭제하지 않음.
	failed := p.Current + ".failed"
	_ = os.Remove(failed)
	if err := os.Rename(p.Current, failed); err != nil {
		return fmt.Errorf("실패한 버전 이동 실패: %w", err)
	}
	if err := os.Rename(p.Old, p.Current); err != nil {
		return fmt.Errorf("이전 버전 복구 실패: %w", err)
	}
	return nil
}

// Rollback /api/update/rollback의 구현: 능동적으로 이전 버전으로 되돌림.
// 교체만 수행하고 재시작도 데몬 스크립트에 맡김(호출자는 이어서 ExitRestart로 종료).
func Rollback() error {
	p, err := ResolvePaths()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p.Old); err != nil {
		return errors.New("롤백할 이전 버전이 없습니다(" + p.Old + " 없음)")
	}
	cleanStaged(p)
	if err := smokeTest(p.Old); err != nil {
		return fmt.Errorf("이전 버전을 실행할 수 없어 롤백을 거부합니다: %w", err)
	}
	// 현재와 백업 교체: 롤백 후에도 다시 되돌릴 수 있음.
	tmp := p.Current + ".swap"
	_ = os.Remove(tmp)
	if err := os.Rename(p.Current, tmp); err != nil {
		return fmt.Errorf("현재 버전 이동 실패: %w", err)
	}
	if err := os.Rename(p.Old, p.Current); err != nil {
		_ = os.Rename(tmp, p.Current)
		return fmt.Errorf("이전 버전 설치 실패: %w", err)
	}
	if err := os.Rename(tmp, p.Old); err != nil {
		log.Printf("[update] 롤백 후 백업 정리 실패(실행에는 영향 없음):%v", err)
	}
	_ = os.Remove(p.Marker)
	return nil
}

// HasBackup 롤백 가능한 이전 버전이 있는지 보고, 프런트가 롤백 버튼 표시 여부를 결정하도록 함.
func HasBackup() bool {
	p, err := ResolvePaths()
	if err != nil {
		return false
	}
	_, err = os.Stat(p.Old)
	return err == nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "알 수 없는 버전"
	}
	return s
}
