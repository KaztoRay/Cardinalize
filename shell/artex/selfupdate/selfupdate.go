// Package selfupdate implements ARTEX 의 페이지 원클릭 업데이트: GitHub Release에서 새 버전을 당겨옴
// 바이너리, 검증, 임시 저장, 그리고 다음 시작 시 원자적으로 교체.
//
// 전체 역할 분담(참조 start.sh / start.bat):
//
//	기동 스크립트  = 단순 가디언 루프, 다음만 담당"프로세스 종료 후 종료 코드에 따라 재기동 여부 결정"
//	본 패키지      = 오류가 나기 쉬운 모든 로직(다운로드 / SHA256 검증 / 스모크 테스트 / 교체 설치 / 실패 롤백)
//
// 교체를 스크립트가 아닌 Go에 두는 이유는 sha256 검증과 스모크 테스트가 sh와 bat에서
// 두 세트(sha256sum / shasum / certutil)를 작성해야 하며, 이것이 바로 가장 실수하면 안 되는 부분——하나로 교체
// 실행되지 않는 바이너리를 데몬이 충실히 반복 기동하여, 사용자가 머신에 접속해 수동으로 복구할 수밖에 없음.
//
// 완전한 한 번의 업그레이드는 세 번의 프로세스 시작을 거침:
//
//	① 구버전 server가 수신 /api/update/apply → 다운로드 검증 → 임시 저장 artex.new → exit 75
//	② 스크립트가 구버전을 다시 띄움 → Bootstrap 발견 artex.new → 검증+스모크 → 교체 → exit 75
//	③ 스크립트가 재기동, 이때는 이미 신버전 → Bootstrap 시도 1회 기록 → 시작 성공 후 마커 제거
//
// 어느 단계라도 실패하면 구버전으로 되돌림:② 검증 실패 시 스테이징 파일을 삭제하고 구버전으로 계속 실행;③ 연속 3회 동안 ~까지 살아남지 못함
// 마커 제거(안 뜨면 크래시) 시 자동으로 artex.old를 되돌림.
package selfupdate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ExitRestart 임"데몬 프로세스가 나를 다시 띄우도록 요청"의 종료 코드(EX_TEMPFAIL). 시작 스크립트가 이를 감지
// 즉시 재실행, 크래시 백오프에 포함하지 않음. 0 은 사용자 정상 중지(스크립트가 루프 종료)를 의미, 나머지는 모두 크래시로 간주.
const ExitRestart = 75

// maxAttempts 교체 후 허용되는 시작 시도 횟수. 신버전은 매 시작마다 카운트 +1, 다음을 넘겨 생존
// settleDelay 그러면 플래그 제거; maxAttempts회 연속 크래시는 신버전이 아예 기동 불가함을 의미하므로 자동 롤백.
const maxAttempts = 3

// Paths 한 번의 업그레이드에 관련된 모든 파일, 다음에 통합하여 걸림**실행 파일이 위치한 디렉터리**하에서.
// 의도적으로 CWD 미사용: 서비스로 실행 시 작업 디렉터리가 / 또는 임의 경로일 수 있어, CWD를 쓰면 임시 파일이 떨어지는 곳이
// 다른 곳이면 교체 로직이 바로 무효화됨.
type Paths struct {
	Dir     string // 실행 파일이 위치한 디렉터리
	Current string // 현재 실행 중인 바이너리        artex      / artex.exe
	New     string // 스테이징된 새 버전            artex.new  / artex.new.exe
	Sum     string // 신버전의 sha256(hex)  artex.new.sha256 / artex.new.exe.sha256
	Old     string // 교체 전 백업한 구버전      artex.old  / artex.old.exe
	Marker  string // 업그레이드 상태 마커            artex.upgrade.json
}

// ResolvePaths 현재 실행 파일을 기준으로 모든 업그레이드 경로를 도출.
//
// Windows 에서 .new/.old도 반드시 .exe 접미사를 가져야 함, 그렇지 않으면 스모크 테스트와 교체 후 실행이 모두 실패,
// 그래서 먼저 접미사를 떼고 조합해야 두 플랫폼의 명명이 대칭됨.
func ResolvePaths() (Paths, error) {
	exe, err := os.Executable()
	if err != nil {
		return Paths{}, fmt.Errorf("실행 파일 위치 확인 실패: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	dir := filepath.Dir(exe)
	name := filepath.Base(exe)
	ext := filepath.Ext(name) // Windows 에서는 ".exe", Unix 에서 보통 비어 있음
	stem := strings.TrimSuffix(name, ext)

	join := func(suffix string) string { return filepath.Join(dir, stem+suffix+ext) }
	return Paths{
		Dir:     dir,
		Current: exe,
		New:     join(".new"),
		Sum:     join(".new") + ".sha256",
		Old:     join(".old"),
		Marker:  filepath.Join(dir, stem+".upgrade.json"),
	}, nil
}

// marker 한 번의 교체 진행 상황 기록, 신버전이 기동 실패할 때 자동 롤백을 트리거하는 데 사용.
type marker struct {
	From     string `json:"from"`     // 업그레이드 전 버전
	To       string `json:"to"`       // 대상 버전
	Attempts int    `json:"attempts"` // 교체 설치 후 시작을 시도한 횟수
	StagedAt int64  `json:"staged_at"`
}

func readMarker(path string) (marker, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return marker{}, false
	}
	var m marker
	if json.Unmarshal(b, &m) != nil {
		return marker{}, false
	}
	return m, true
}

func writeMarker(path string, m marker) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// cleanStaged 임시 파일 정리. 교체 성공, 검증 실패, 사용자 취소 모두 이것을 거쳐 잔여물을 방지
// artex.new 다음 시작 시 재시도됨.
func cleanStaged(p Paths) {
	_ = os.Remove(p.New)
	_ = os.Remove(p.Sum)
}

// CompareVersions 두 버전 번호를 비교, 반환 -1/0/1(a<b / a==b / a>b).
// ok=false 최소 한쪽이 비교 가능한 버전 번호가 아님을 의미(예: 로컬 개발 빌드의 "dev" 또는
// git describe 산출된 "0.3.7-2-gabc1234-dirty"), 이때 호출자는 원클릭 업데이트를 비활성화해야 함,
// 그렇지 않으면 개발 중인 빌드를"업그레이드"정식 버전으로, 커밋되지 않은 변경을 덮어씀.
func CompareVersions(a, b string) (int, bool) {
	av, aok := parseVersion(a)
	bv, bok := parseVersion(b)
	if !aok || !bok {
		return 0, false
	}
	for i := range 3 {
		if av[i] != bv[i] {
			if av[i] < bv[i] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

// parseVersion 파싱 "v0.3.7" / "0.3.7" 형식의 버전 번호는 [3]int.
//
// 깔끔한 3 분할 형식만 허용: build.sh 가 비 tag 빌드 시 git describe 로 생성
// "0.3.7-2-gabc1234" 이런 접미사 붙은 버전, 이들은 비교 불가로 판정해야 하며
// 0.3.7 —— 아니면 개발 빌드가 다음으로 오판됨"이미 최신"또는 정식 버전에 덮어쓰임.
func parseVersion(s string) ([3]int, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return [3]int{}, false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

// InDocker 프로세스가 컨테이너 안에서 실행 중인지 보고. Docker 환경에서는 교체 설치가 컨테이너 쓰기 가능 레이어에 기록됨,
// `docker compose up -d` 컨테이너를 재구축하면 이미지 기본 버전으로 되돌아감——이는 의도된 동작
// (그때는 사용자가 어차피 새 이미지를 받는 중), 다만 프론트엔드가 이를 근거로 명확히 설명할 수 있어야 함.
func InDocker() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	b, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	s := string(b)
	return strings.Contains(s, "docker") || strings.Contains(s, "containerd")
}
