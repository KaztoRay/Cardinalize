package notify

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

// 이 파일은 관련된 두 가지 강화를 다룬다:
//   ① 전송 주소가 서버를 발판 삼아 내부망 / 클라우드 메타데이터를 치지 못하게 한다(SSRF)
//   ② 주소 검증의 오류 메시지가 주소 안의 자격 증명을 유출하지 못하게 한다
//
// 테스트 환경에 관해: 이 패키지의 많은 용례가 127.0.0.1 의 httptest 가짜 수신단을 쓰는데, 가드가 기본적으로
// 이들을 막는다. 그래서 TestMain 에서 일괄로 AllowLocalTargetsEnv 를 켜고, 아래의 각 SSRF 용례는
// 명시적으로 그것을 비워 **기본 거부** 동작을 단언한다.

func TestMain(m *testing.M) {
	// 일반 용례가 로컬 가짜 수신단에 연결되게 한다; SSRF 용례는 스스로 임시로 비운다.
	_ = os.Setenv(AllowLocalTargetsEnv, "1")
	os.Exit(m.Run())
}

// TestDialGuardRejectsLoopbackByDefault 는 SSRF 방어의 핵심 단언이다:
// 기본 설정에서 루프백 주소로의 전송은 반드시 **연결 계층**에서 거부되어야 한다.
func TestDialGuardRejectsLoopbackByDefault(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		_, _ = io.WriteString(w, `{"errcode":0}`)
	}))
	defer srv.Close()

	t.Setenv(AllowLocalTargetsEnv, "") // 탈출구를 끈다 = 기본 동작
	_, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": srv.URL + "/robot/send"}, Message{Items: []Item{{Severity: "high"}}})
	if err == nil {
		t.Fatal("기본적으로 루프백 주소로의 전송을 허용해서는 안 됩니다")
	}
	if hit {
		t.Fatal("요청이 이미 로컬 서비스에 도달했습니다——가드가 작동하지 않았습니다")
	}
	// 오류 메시지는 사용자가 어떻게 열어주는지 안내할 수 있어야 한다(로컬 SMTP 릴레이는 합법적인 설정).
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("거부 메시지는 명시적으로 여는 방법을 설명해야 합니다: %v", err)
	}
}

// TestDialGuardAllowsLoopbackWhenOptedIn 역방향 용례: 명시적으로 켠 뒤에는 반드시 쓸 수 있어야 하며,
// 그렇지 않으면 로컬 postfix / 내부망 릴레이 같은 합법적인 배포가 일괄로 폐기된다.
func TestDialGuardAllowsLoopbackWhenOptedIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	defer srv.Close()

	t.Setenv(AllowLocalTargetsEnv, "1")
	if _, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": srv.URL + "/robot/send"}, Message{Items: []Item{{Severity: "high"}}}); err != nil {
		t.Fatalf("명시적으로 연 뒤에는 전송할 수 있어야 합니다: %v", err)
	}
}

func TestIsBlockedDialIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.1.2.3", "::1",
		"169.254.169.254", // 클라우드 메타데이터 엔드포인트——이 함수가 존재하는 주된 이유
		"169.254.1.1", "fe80::1",
		"0.0.0.0", "::",
		"224.0.0.1", "ff02::1",
		"::ffff:127.0.0.1", // IPv4-mapped 형식은 복원한 뒤 판정해야 하며, 그렇지 않으면 우회 통로가 된다
		"",
	}
	for _, s := range blocked {
		if !isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s 는 거부되어야 합니다", s)
		}
	}
	// RFC1918 사설망은 **의도적으로 허용**한다: 내부망 자체 구축 Mattermost / SMTP 릴레이는 흔한 합법적 사용법이다.
	// 이 단언은 이 취사선택을 고정한다——장차 누군가 무심코 사설망 판정을 추가하면 여기서 실패하여,
	// 의식적인 결정을 한 번 강제한다(배포 한 무더기를 조용히 폐기하는 대신).
	allowed := []string{"10.0.0.5", "172.16.3.4", "192.168.1.10", "8.8.8.8", "2606:4700::1111"}
	for _, s := range allowed {
		if isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s 는 허용되어야 합니다(사설망은 흔한 합법적 전송 대상)", s)
		}
	}
}

// TestValidateHTTPURLRejectsLiteralPrivateTargets 는 설정 단계의 사전 안내를 다룬다:
// 리터럴 IP 는 저장 시점에 거부되어야 하며, 첫 전송 실패를 기다릴 일이 아니다.
func TestValidateHTTPURLRejectsLiteralPrivateTargets(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	for _, raw := range []string{
		"http://127.0.0.1:8080/hook",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]:8080/hook",
	} {
		if err := validateHTTPURL(raw); err == nil {
			t.Errorf("%s 는 설정 단계에서 거부되어야 합니다", raw)
		}
	}
	// 공인 주소와 사설 주소는 평소대로 통과한다(사설망은 다이얼 단계에 맡기며, 거기서는 막지 않는다).
	for _, raw := range []string{"https://oapi.dingtalk.com/robot/send", "http://10.0.0.9/hook"} {
		if err := validateHTTPURL(raw); err != nil {
			t.Errorf("%s 는 검증을 통과해야 합니다: %v", raw, err)
		}
	}
}

// TestValidateHTTPURLErrorNeverLeaksCredentials 는 감사가 지적한, 지난 회차에 내가 놓친 분기다.
//
// url.Parse 가 **실패**하면 *url.Error 를 반환하는데, 그 Error() 에는 완전한 원본 주소가 들어 있다. 지난 회차에 나는
// http.Client.Do 의 반환 오류만 마스킹하고 여기를 놓쳤다; 당시 보강한 「영구 실패 경로」 용례
// (file://, gopher://, ftp://)는 사실 모두 url.Parse 로 파싱에 성공해 scheme 분기를 타므로,
// 전부 통과해도 이 경로의 안전을 증명하지 못한다——가짜 보증이다.
func TestValidateHTTPURLErrorNeverLeaksCredentials(t *testing.T) {
	cases := []string{
		"http://127.0.0.1/%zz?access_token=" + leakProbeToken,         // 잘못된 퍼센트 이스케이프
		"https://a.example.com:port/x?access_token=" + leakProbeToken, // 포트가 숫자가 아님
		"http://[::1?access_token=" + leakProbeToken,                  // 괄호 짝 안 맞음
	}
	for _, raw := range cases {
		// 먼저 이 입력이 **확실히** url.Parse 를 실패시키는지 확인한다. 이 단계를 하지 않으면 용례가
		// 아무도 모르게 다른 분기를 탈 수 있다(지난 회차의 가짜 보증이 바로 그렇게 생겼다).
		if _, err := url.Parse(raw); err == nil {
			t.Errorf("%q 는 원래 파싱에 실패해야 하며, 그렇지 않으면 이 용례가 대상 분기를 커버하지 못합니다", raw)
			continue
		}
		err := validateHTTPURL(raw)
		if err == nil {
			t.Errorf("%q 는 검증에 실패해야 합니다", raw)
			continue
		}
		assertNoSecret(t, err.Error(), leakProbeToken)
	}
	// 채널 계층의 래핑도 주소를 유출하지 않는지 확인한다.
	t.Setenv(AllowLocalTargetsEnv, "")
	err := (dingTalkChannel{}).Validate(map[string]any{"webhook": cases[0]})
	if err == nil {
		t.Fatal("잘못된 주소는 검증에 실패해야 합니다")
	}
	assertNoSecret(t, err.Error(), leakProbeToken)
}

// TestEmailDialGuardRejectsLoopbackByDefault 는 SMTP 채널의 다이얼 가드를 다룬다.
//
// 이메일 채널은 예전에 맨 net.Dialer 를 썼는데, SSRF 방어 전체에서 유일한 구멍이었다: host 를
// 169.254.169.254 나 127.0.0.1 로 채우면 바로 연결되고, smtp.NewClient 핸드셰이크 실패 시
// 상대가 반환한 그 한 줄을 오류에 담아 last_error 를 거쳐 전송 이력 인터페이스로 되비춘다——바로 다른 채널들이
// 이미 막아 둔 반쯤 눈먼 읽기 원시 기능이다; 「연결 거부 vs 타임아웃」의 소요 시간 차이로 포트를 탐지할 수도 있다.
//
// 이 패키지의 TestMain 은 AllowLocalTargetsEnv 를 전역으로 켜 두므로(많은 용례가 127.0.0.1 의
// 가짜 수신단을 쓴다), 이 용례는 스스로 그것을 비워야 한다——그렇지 않으면 가드가 있든 없든 통과하며,
// 이것이 바로 그 구멍이 당초 어떤 테스트에도 발견되지 않은 이유다.
func TestEmailDialGuardRejectsLoopbackByDefault(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)

	t.Setenv(AllowLocalTargetsEnv, "") // 탈출구를 끈다 = 기본 동작
	_, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil {
		t.Fatal("기본적으로 이메일을 루프백 주소로 전송하도록 허용해서는 안 됩니다")
	}
	// 연결은 애초에 수립되어서는 안 된다: 가드가 Control 훅에서 막아 EHLO 는 영영 나가지 못한다.
	if f.sawCommand("EHLO") || f.sawCommand("HELO") {
		t.Fatal("SMTP 세션이 이미 수립되었습니다——가드가 작동하지 않았습니다")
	}
	// 오류 메시지는 사용자가 어떻게 열어주는지 안내할 수 있어야 한다(로컬 postfix 릴레이는 합법적인 설정).
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("거부 메시지는 명시적으로 여는 방법을 설명해야 합니다: %v", err)
	}
}

// TestEmailDialGuardAllowsLoopbackWhenOptedIn 은 짝이 되는 역방향 용례다: 명시적으로 켠 뒤에는
// 정상적으로 전송할 수 있어야 한다. 내부망 자체 구축 SMTP / 로컬 릴레이는 매우 흔한 배포이므로, 가드가 일괄 처리해서는 안 된다.
func TestEmailDialGuardAllowsLoopbackWhenOptedIn(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)

	t.Setenv(AllowLocalTargetsEnv, "1")
	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("명시적으로 연 뒤에는 로컬 SMTP 로 전송할 수 있어야 합니다: %v", err)
	}
	if !f.sawCommand("EHLO") {
		t.Fatal("EHLO 를 보지 못했습니다——세션이 실제로 수립되지 않았습니다")
	}
}
