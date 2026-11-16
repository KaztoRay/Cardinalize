package notify

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// emailDialTimeout / emailSessionTimeout 연결 수립과 전체 SMTP 세션을 각각 제약.
// net/smtp 자체에 어떤 타임아웃 메커니즘도 없음, 이 두 개를 설정하지 않으면 멈춘 상대 측이
// 전송 goroutine 이 그 자리에 영구히 멈춤——그리고 dispatcher 는 단일 goroutine 으로 직렬 처리됨,
// 곧 전체 알림 시스템이 멈춤.
const (
	emailDialTimeout    = 10 * time.Second
	emailSessionTimeout = 45 * time.Second
)

// emailChannel SMTP 이메일 전달 구현.
type emailChannel struct{}

func (emailChannel) Kind() string { return KindEmail }

// 이메일은 플랫폼 레이트 리밋이 없지만 도배에 쓰면 안 됨; 느슨한 기본값 부여.
func (emailChannel) DefaultRatePerMin() int { return 60 }

// 비밀번호만 마스킹. SMTP 호스트, 계정, 수신자는 비밀이 아니므로 마스킹하면 편집만 번거로워짐.
func (emailChannel) SecretKeys() []string { return []string{"password"} }

// host/port 비밀번호를 어느 서버에 넘길지 결정; tls는 암호화 전송 여부 결정. 셋 중 하나라도 변하면
// 비밀번호 재표명 요구——덤으로 「TLS 끄기」 단계가 자격증명을 명시적으로 동반하게 함, 손가는 대로 바꾸는 게 아님.
func (emailChannel) DestinationKeys() []string { return []string{"host", "port", "tls"} }

func (emailChannel) Validate(cfg map[string]any) error {
	if cfgString(cfg, "host") == "" {
		return errors.New("SMTP 서버 주소가 없습니다")
	}
	port := cfgInt(cfg, "port")
	if port <= 0 || port > 65535 {
		return errors.New("SMTP 포트가 올바르지 않습니다 (1-65535 범위여야 합니다)")
	}
	if cfgString(cfg, "from") == "" {
		return errors.New("발신자 주소가 없습니다")
	}
	if len(cfgStrings(cfg, "to")) == 0 {
		return errors.New("수신자 주소가 최소 하나 필요합니다")
	}
	return nil
}

func (c emailChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	host := cfgString(cfg, "host")
	port := cfgInt(cfg, "port")
	from := cfgString(cfg, "from")
	to := cfgStrings(cfg, "to")
	username := cfgString(cfg, "username")
	password := cfgString(cfg, "password")
	implicitTLS := cfgBool(cfg, "tls")

	msg, err := buildEmailMessage(from, to, m)
	if err != nil {
		return 0, Permanent(err)
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	client, err := emailDial(ctx, addr, host, implicitTLS)
	if err != nil {
		return 0, err
	}
	defer client.Close()

	// STARTTLS: 상대 측이 지원하면 업그레이드. 평문 세션에서는 자격 증명 전송 불가(아래 auth 설명 참조).
	if !implicitTLS {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				return 0, fmt.Errorf("STARTTLS 실패: %w", err)
			}
		}
	}
	if username != "" {
		if err := client.Auth(smtp.PlainAuth("", username, password, host)); err != nil {
			// smtp.PlainAuth 미암호화 연결에서 자격 증명 전송을 거부함(대상이 다음이 아닌 한 localhost).
			// 이것은**올바름**의 보안 동작으로 우회할 수 없으나, 원인을 명확히 설명할 필요가 있음——
			// 그렇지 않으면 사용자는 'unencrypted connection'만 보고 어찌할 바를 모름.
			if strings.Contains(err.Error(), "unencrypted connection") {
				return 0, Permanent(fmt.Errorf("자격 증명 전송을 거부했습니다: 연결이 암호화되지 않았습니다. TLS 를 켜거나, 465 포트(암시적 TLS)를 사용하거나, 「TLS 사용」을 체크하세요 (%w)", err))
			}
			return 0, Permanent(fmt.Errorf("SMTP 인증 실패: %w", err))
		}
	}
	if err := client.Mail(from); err != nil {
		return 0, smtpStageError(fmt.Sprintf("발신자 %s 주소가 거부되었습니다", from), err)
	}
	for _, rcpt := range to {
		if err := client.Rcpt(rcpt); err != nil {
			return 0, smtpStageError(fmt.Sprintf("수신자 %s 주소가 거부되었습니다", rcpt), err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return 0, fmt.Errorf("SMTP DATA 실패: %w", err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return 0, fmt.Errorf("메일 본문 쓰기 실패: %w", err)
	}
	if err := w.Close(); err != nil {
		return 0, fmt.Errorf("메일 제출 실패: %w", err)
	}
	// Quit 실패해도 「이메일이 서버에 수신됨」이라는 사실에 영향 없으므로 그 에러를 무시.
	_ = client.Quit()
	// 메일은 길이 절단 없음(HTML 본문 전체 전송), 배치 전체를 도달로 간주.
	return len(m.Items), nil
}

// emailDial SMTP 연결 수립.
//
// implicitTLS=true 465 같은 '연결 즉시 TLS' 방식 사용; false는 25/587 평문 연결 수립 후 다시
// STARTTLS. 둘을 섞으면 안 됨: 465 포트에 평문 greeting을 보내면 바로 연결이 끊김.
//
// 세션 유효 기간은 다음에**연결 수립 지점**미리 설정함(사후 보정이 아님), net/smtp의 Client가 하위 계층을
// 연결은 내보내지 않은 필드에 숨겨져 외부가 얻을 수 없음; 연결이 일단 넘겨지면 미리 설정한 것에만 의존 가능 deadline
// 폴백. 이것으로 핸드셰이크 단계의 블로킹도 덤으로 처리.
// Control blockInternalDial 장착으로 HTTP 계열 채널과 동일 가드 공유. 장착하지 않으면 SMTP
// 이것이 전체 SSRF 보호의 허점: host에 169.254.169.254나 127.0.0.1을 넣으면 바로 연결됨,
// 그리고 smtp.NewClient 핸드셰이크 실패 시 상대가 반환한 그 한 줄을 오류에 담아 거침 last_error
// 전송 이력 인터페이스가 에코하여 세미 블라인드 읽기 프리미티브를 구성; '연결 거부 vs 타임아웃'의 소요 시간 차이로도 다음 가능
// 포트 탐지에 사용. 다이얼 단계가 최종 적용 지점이며 DNS 리바인딩도 커버.
func emailDial(ctx context.Context, addr, host string, implicitTLS bool) (*smtp.Client, error) {
	d := &net.Dialer{Timeout: emailDialTimeout, Control: blockInternalDial}
	var conn net.Conn
	var err error
	if implicitTLS {
		conn, err = tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("SMTP 서버 연결 실패: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(emailSessionTimeout))
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("SMTP 핸드셰이크 실패: %w", err)
	}
	return client, nil
}

// smtpStageError SMTP 응답 코드로 특정 단계의 실패를 '재시도 가능'과 '영구 실패'로 분류」.
//
// 구분해야 하는 이유: SMTP 의 4xx 와 5xx 는 의미가 완전히 다름——
//   - 4xx(450 그레이리스트, 451 로컬 오류, 452 저장 공간 부족)는**임시**거부,
//     정석은 나중에 재시도; 특히 그레이리스트는 거의 매 첫 전송마다 마주침.
//   - 5xx(550 사용자 없음, 553 주소 불법)은 영구 거부로 재시도가 무의미.
//
// 일률적으로 영구 실패로 판정하면, 그레이리스트를 켠 메일 서버가 다음을 유발**각 항목**푸시는 모두 첫 번째에
// 시도 후 떨어짐 failed——이런 유형의 실패가 바로 자동 재시도가 가장 효과를 발휘해야 할 상황.
// 응답 코드는 오류 텍스트의 앞 세 자리 숫자를 사용; 코드를 못 얻으면 재시도 가능으로 처리(차라리 한 번 더 시도,
// 파싱이 안 된다고 해서 발생 가능한 일시적 장애를 사망 판정하지 말 것).
func smtpStageError(what string, err error) error {
	code := smtpReplyCode(err.Error())
	if code >= 500 && code < 600 {
		return Permanent(fmt.Errorf("%s: %w", what, err))
	}
	return fmt.Errorf("%s: %w", what, err)
}

// smtpReplyCode SMTP 오류 텍스트에서 선두 3자리 응답 코드를 가져옴, 가져오지 못하면 반환 0.
// net/smtp 에러 코드 필드를 노출하지 않아 텍스트에서만 추출 가능; 포맷은「450 4.7.1 ...」.
func smtpReplyCode(text string) int {
	if len(text) < 3 {
		return 0
	}
	n, err := strconv.Atoi(text[:3])
	if err != nil {
		return 0
	}
	return n
}

// buildEmailMessage 완전한 RFC 5322 이메일 조립.
//
// 본문을 base64로 인코딩하는 이유 두 가지: 첫째 SMTP가 한 줄 1000바이트 초과 금지를 규정, 그리고 HTML
// 본문(특히 요약 메일)은 초장문 줄이 쉽게 나타남; 둘째로 base64 는 본래 로 시작하는 줄이 안 나타남 "." 시작 부분
// 의 행, SMTP 점 이스케이프 번거로움을 덜어줌.
func buildEmailMessage(from string, to []string, m Message) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	// 중국어 제목은 RFC 2047 인코딩을 해야 함, 아니면 클라이언트에서 깨져 표시됨.
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", htmlTitle(m)))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	// 이메일은 길이 하드 상한이 없으므로 본문을 자르지 않음.
	b.WriteString("\r\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(htmlBody(m, 0)))
	// base64 76자마다 줄바꿈, 다음에 부합 RFC 2045.
	for len(encoded) > 76 {
		b.WriteString(encoded[:76] + "\r\n")
		encoded = encoded[76:]
	}
	b.WriteString(encoded + "\r\n")
	return b.String(), nil
}
