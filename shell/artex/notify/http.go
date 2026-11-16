package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

// allowLocalTargets 메시지를 루프백 / 링크-로컬 주소로 전달하는 것을 허용할지 결정.
//
// 기본 거부. 이 주소 대역들은 IM 봇이나 공용망 메일 서버가 나타날 곳이 아니며, 이들은
// 도달하는 대상이 매우 민감함: 동일 머신 내 다른 서비스의 관리 포트, 그리고 클라우드 환경의 메타데이터 엔드포인트
// (169.254.169.254, 인스턴스 자격 증명을 읽어낼 수 있음). 전송 주소는 관리자가 설정하지만, 하나가 XSS/CSRF
// 빌려온 관리 세션이나 동일 JWT를 공유하는 두 번째 사람도 설정을 바꿔 응답 내용을 다시 읽어낼 수 있음
// ——doJSON 4xx/5xx 응답 본문의 앞 200바이트를 last_error에 기록, 그리고 전송 이력 인터페이스
// 그것을 되돌려 표시하게 되는데, 이것이 바로 하나의 반맹목 읽기 원시(primitive)임.
//
// 다만 '로컬 SMTP 릴레이'(127.0.0.1:25의 postfix)는 자체 구축 메일의 흔한 구성임,
// 일률적 처리는 사람을 막히게 함. 그래서 하드코딩 허용 대신 명시적 탈출구를 남김:
// 설정 ARTEX_NOTIFY_ALLOW_LOCAL=1 즉 허용.
//
// AllowLocalTargetsEnv로 내보낸 것은 테스트가 명시적으로 켤 수 있게 하기 위함——이 패키지와 server 패키지의
// 테스트 케이스가 127.0.0.1의 httptest 가짜 수신단을 대량 사용, 열지 않으면 전부 가드에 막힘.
const AllowLocalTargetsEnv = "ARTEX_NOTIFY_ALLOW_LOCAL"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedDialIP 대상 IP가 「기본적으로 전송이 허용되지 않는」 주소 대역에 속하는지 보고.
//
// 루프백, 링크 로컬(클라우드 메타데이터 169.254.169.254 포함), 미지정, 멀티캐스트만 거부.
// **거부 안 함** RFC1918 사설망: 내부망 자체 구축 Mattermost / SMTP 릴레이는 매우 흔한 정당한 용도,
// 이들을 모두 막으면 실제 환경에서 기능이 바로 사용 불가해짐. 이 트레이드오프는 의도적임——
// 보호는 진짜 민감한 대상을 막되, 정상 배포까지 함께 무력화해서는 안 됨.
func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	// IPv4-mapped IPv6(::ffff:127.0.0.1)IPv4로 복원한 뒤 판단해야 함, 그렇지 않으면 검사를 우회.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// blockInternalDial http.Transport 다이얼러의 Control 훅, 다음에서**연결 수립 시**
// 대상 주소 검사.
//
// 저장 설정 시에만 검증하지 않고 다이얼 단계에 둔 이유: 여기가 최종 적용 지점이기 때문.
// 설정 검증을 우회하는 두 가지 상황을 동시에 처리——DNS 리바인딩(검증 시 공인망으로 해석됨 IP,
// 실제 연결 시 내부망으로 해석됨)과 리다이렉트(크로스 호스트 점프는 거부했지만 동일 호스트 점프는
// 여전히 경로를 다른 곳으로 가리킬 수 있음).
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	if allowLocalTargets() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("대상 주소를 해석할 수 없습니다: %q", host)
	}
	if isBlockedDialIP(ip) {
		return fmt.Errorf("로컬 또는 링크 로컬 주소 %s 로는 전송하지 않습니다 (로컬 서비스로 보내야 하면 %s=1 로 설정하세요)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

// notifyTransport 기본 Transport 위에 다이얼 가드 하나만 추가.
// Clone을 사용해 기본의 모든 튜닝 유지(커넥션 풀, HTTP/2, 타임아웃, proxy 등),
// 검사 하나를 추가하려다 다른 동작을 바꾸는 것을 피함.
var notifyTransport = func() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{}
	}
	clone := t.Clone()
	clone.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: blockInternalDial}).DialContext
	return clone
}()

// httpClient 모든 채널 전달이 공유하는 클라이언트.
//
// 의도적**안 함**프로젝트의 전역 아웃바운드 프록시(server 측 GlobalProxy) 재사용: 그 프록시는 침투 테스트용
// 대상 트래픽용, 보통 불안정한 터널, 알림의 가용성이 대상 네트워크의 변동에 종속되어서는 안 됨.
// IM 푸시는 직접 연결로 충분. 타임아웃은 15초로 설정——이보다 느린 상대방은 사실상 이미 장애 상태.
//
// 크로스 호스트 리디렉션 거부: 본 기능의 전송 주소는 모두 「고정된 endpoint 하나」 형태이므로 정상적으로는
// 다른 호스트로 리다이렉트; 이들의 자격증명(딩톡의 access_token, 위챗워크의 key, Telegram의
// bot token)**URL 안에 있음**, 호스트 간 리다이렉트를 따르는 것은 자격 증명을 리다이렉트 대상에 넘기는 것과 같음. 동일 호스트
// 리다이렉트(끝에 슬래시 추가 등)는 여전히 허용.
var httpClient = &http.Client{
	Timeout:   15 * time.Second,
	Transport: notifyTransport,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("리다이렉트가 너무 많습니다")
		}
		if len(via) > 0 && req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("다른 호스트로의 리다이렉트는 허용하지 않습니다 (%s → %s)", via[0].URL.Host, req.URL.Host)
		}
		return nil
	},
}

// respBodyLimit 응답 본문 읽기 크기 제한. 상대 측 이상 시 초대형 내용을 반환할 수 있으나 우리는 일부만 필요
// 에러 코드와 짧은 에러 설명은 전송 이력에 표시하는 데 사용.
const respBodyLimit = 8 << 10

// doJSON 요청을 한 번 보내고 응답 본문을 반환(길이 제한됨).
//
// payload nil일 때 빈 body 전송(GET 또는 플랫폼이 body를 요구하지 않는 경우에 사용)).
// headers 안의 키-값을 그대로 추가하며, 범용 Webhook의 커스텀 헤더에 사용.
//
// 오류 분류가 이 함수의 핵심 책무: 네트워크 계층 실패와 5xx/408/429는 '재시도 가능'으로 분류」,
// 나머지 4xx 는 「영구 실패」로 분류」——403 을 재시도하는 것은 같은 오류를 로그에 3 번 반복할 뿐.
func doJSON(ctx context.Context, method, url string, headers map[string]string, payload any) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			// 직렬화 실패는 로컬 버그(구성 필드 타입 오류), 재시도해도 나아지지 않음.
			return nil, Permanent(fmt.Errorf("요청 본문을 만들지 못했습니다: %w", err))
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		// URL 잘못됨——대부분 사용자가 주소를 잘못 입력한 것으로 영구 실패에 해당.
		// 여기서도 err를 그대로 전달하면 안 됨: url.Parse의 에러 텍스트에 전체 주소가 포함됨.
		return nil, Permanent(fmt.Errorf("요청 주소가 올바르지 않습니다: %s", redactRequestTarget(url)))
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		// 연결 거부, DNS 실패, 타임아웃——대개 일시적 장애이므로 백오프 재시도에 맡김.
		//
		// 에러 텍스트는 민감정보 제거 후 외부로 전달해야 함. 이유: http.Client.Do 가 반환하는 것은 *url.Error,
		// 그것의 Error() 는 `Op "전체URL": 하위 계층 오류`, 그리고 본 기능의 이 몇몇 업체 자격 증명**URL 안에 있음**
		// (DingTalk access_token, WeCom key, Feishu hook id, Telegram /bot<token>/).
		// 마스킹하지 않으면 자격 증명이 이 오류 문자열을 따라 네 곳으로 흘러감: notification_deliveries
		// 의 last_error(평문 DB 저장), 전송 이력 인터페이스의 응답(**채널 설정의 마스킹 우회**),
		// 서버 로그, 그리고 테스트 전송 인터페이스가 프런트에 반환하는 502 텍스트.
		return nil, fmt.Errorf("요청에 실패했습니다: %s", redactTransportError(err))
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, respBodyLimit))
	if readErr != nil {
		return nil, fmt.Errorf("응답을 읽지 못했습니다: %w", readErr)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}
	// 429(속도 제한)과 408(타임아웃)은 재시도할 가치가 있음; 나머지 4xx 는 설정 또는 권한 문제라 재시도 무의미.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return nil, fmt.Errorf("상대 서버가 요청을 제한하거나 응답이 지연되었습니다 (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("상대 서버에 오류가 발생했습니다 (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	return nil, Permanent(fmt.Errorf("상대 서버가 요청을 거부했습니다 (HTTP %d): %s", resp.StatusCode, snippet(raw)))
}

// snippet 응답 본문을 한 줄 짧은 텍스트로 압축, 오류 메시지용. 응답에는 줄바꿈과 대량 공백이 있을 수 있음,
// last_error 에 그대로 넣으면 전달 이력 페이지 레이아웃이 깨짐.
func snippet(raw []byte) string {
	return OneLine(string(raw), 200)
}

// redactRequestTarget 전송 주소를 다음으로 압축「scheme://host/…」, 오류 메시지용.
//
// 이것이 본 패키지의 유일한 주소 마스킹 기준, 의도적으로 다음과 같이 함**충분히 과격함**: scheme 및 ...을 제외하고 host,
// 나머지는 일괄 폐기. 이유는 URL 의 어느 부분이 자격 증명인지 판단할 「범용적이고 안전한」 방식이 없기 때문:
//
//	딩톡   자격증명은 query      /robot/send?access_token=xxx
//	위챗워크 자격 증명 위치 query      /cgi-bin/webhook/send?key=xxx
//	Feishu   자격 증명은 다음에 있음**경로 끝부분** /open-apis/bot/v2/hook/<hook_id>
//	Telegram 자격 증명은 다음에 있음**경로 중간 구간** /bot<token>/sendMessage
//
// '유용한 부분만 남기려' 하면 채널별로 패치해야 하고, 한 곳이라도 빠뜨리면 자격증명 유출이 됨.
// host 유지만으로 문제 진단에 충분함(DNS 해석 불가, 연결 불가, 인증서 불일치 모두 파악 가능),
// 어느 봇인지는 채널 설정의 마스킹 끝자리 힌트로 식별.
//
// 파싱 실패 시 고정 플레이스홀더 반환——원본 문자열을 절대 되돌려 표시하지 않음.
func redactRequestTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(주소를 해석할 수 없음)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// redactTransportError 전송 계층 오류에서 주소를 제거하고 근본 원인만 유지.
//
// *url.Error 의 구조는 {Op, URL, Err}, Error() URL도 함께 출력하게 됨.
// 여기서 Err 필드를 명시적으로 취해 그것의 ...을 우회 Error() ——사후에 문자열 치환하는 것보다 신뢰성 높음,
// 치환이 URL 인코딩/이스케이프 후의 각종 변형을 올바로 처리해야 하므로 누락되기 쉬움.
func redactTransportError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		host := ""
		if u, parseErr := url.Parse(uerr.URL); parseErr == nil {
			host = u.Host
		}
		if uerr.Err != nil {
			return fmt.Sprintf("%s %s: %s", uerr.Op, host, uerr.Err)
		}
		return fmt.Sprintf("%s %s: 알 수 없는 오류", uerr.Op, host)
	}
	// 비(non-) *url.Error(리다이렉트 정책이 반환하는 오류 등)도 주소를 포함할 수 있어 일괄 마스킹 처리.
	return redactURLsInText(err.Error())
}

// redactURLsInText 텍스트에 나타난 http(s) 주소를 마스킹된 형태로 치환.
//
// 구조화 필드를 얻을 수 없는 오류의 폴백용(리다이렉트 정책 오류, 서드파티 라이브러리의 커스텀 오류).
// http/https 접두사만 인식, 공백과 따옴표로 분할——주소에는 이 두 종류의 문자가 포함되지 않음.
func redactURLsInText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
			end := len(rest)
			if j := strings.IndexAny(rest, " \t\n\"'"); j >= 0 {
				end = j
			}
			b.WriteString(redactRequestTarget(rest[:end]))
			i += end
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
