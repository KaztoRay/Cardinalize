package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"
)

// dingTalkChannel DingTalk 커스텀 봇 구현.
//
// 플랫폼 특성(여기 구현 트레이드오프를 결정):
//   - 봇 하나당 레이트 리밋 20건/분, 초과 전송은 조용히 폐기됨(HTTP는 여전히 가능) 200),
//     따라서 속도 제한은 반드시 클라이언트에서 해야 함, 참조: DefaultRatePerMin.
//   - 보안 설정 세 가지 중 택일: 서명 / 커스텀 키워드 / IP 화이트리스트. 서명만이 유일하게 ...에 의존하지 않음
//     메시지 내용의 방식이므로, 서명만 지원(셋 다 끄는 순수 상태도 지원 webhook).
//   - 성공/실패 모두 HTTP 200 반환, body 의 errcode 로 구분——검사 안 함 errcode
//     전송 실패를 성공으로 기록하게 됨.
type dingTalkChannel struct{}

func (dingTalkChannel) Kind() string { return KindDingTalk }

func (dingTalkChannel) DefaultRatePerMin() int { return 20 }

// DingTalk의 Webhook 주소에 access_token이 포함되어 그 자체가 자격 증명이므로 전체 마스킹.
func (dingTalkChannel) SecretKeys() []string { return []string{"webhook", "secret"} }

// 대상은 DingTalk Webhook 주소 자체; 주소 변경 시 새 주소에 대해 서명 키도 재확인해야 함.
func (dingTalkChannel) DestinationKeys() []string { return []string{"webhook"} }

func (dingTalkChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("Webhook 주소가 없습니다")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("Webhook 주소가 올바르지 않습니다: %w", err)
	}
	return nil
}

// Send 메시지를 한 번 전송. 역링크가 있고 단일 항목일 때는 ActionCard(버튼 포함) 사용, 그 외에는 markdown.
func (c dingTalkChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	hook := cfgString(cfg, "webhook")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := dingTalkSignedURL(hook, cfgString(cfg, "secret"), time.Now())
	if err != nil {
		return 0, Permanent(err)
	}

	title := markdownTitle(m)
	// 딩톡 markdown 본문에 명확한 바이트 상한은 없으나, 증거 필드의 비정상 팽창을 막기 위해 상한 보호를 둠.
	text, kept := markdownBody(m, 20000)

	var payload any
	if !m.Batch && len(m.Items) == 1 && m.Items[0].DetailURL != "" {
		payload = map[string]any{
			"msgtype": "actionCard",
			"actionCard": map[string]any{
				"title":          title,
				"text":           text,
				"btnOrientation": "0",
				"singleTitle":    "상세 보기",
				"singleURL":      m.Items[0].DetailURL,
			},
		}
	} else {
		payload = map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]any{"title": title, "text": text},
		}
	}

	raw, err := doJSON(ctx, "POST", endpoint, nil, payload)
	if err != nil {
		return 0, err
	}
	// 딩톡은 비즈니스 에러를 200 응답 안에 숨김.
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("DingTalk 응답을 해석하지 못했습니다: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// 301000 는 서명 검증 실패, 310000 은 키워드 불일치——모두 구성 오류,
		// 재시도로 자가 복구되지 않음.
		return 0, Permanent(fmt.Errorf("DingTalk에서 오류가 발생했습니다 (%d): %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}

// dingTalkSignedURL 공식 서명 규칙에 따라 webhook에 timestamp와 sign 파라미터 추가.
//
// 규칙: 서명 대상 문자열 = timestamp + "\n" + secret, HMAC-SHA256 의**비밀 키도 secret**,
// 결과를 base64 후 URL 인코딩. timestamp는 밀리초. secret이 비면 원본 그대로 반환,
// 서명을 켜지 않은 봇을 지원하기 위함.
func dingTalkSignedURL(hook, secret string, now time.Time) (string, error) {
	if secret == "" {
		return hook, nil
	}
	ts := strconv.FormatInt(now.UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "\n" + secret))
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	u, err := url.Parse(hook)
	if err != nil {
		// err 를 투과 전달하지 않음: url.Parse 의 오류 텍스트에 전체 주소가 포함됨(포함 access_token).
		return "", fmt.Errorf("Webhook 주소를 해석하지 못했습니다: %s", redactRequestTarget(hook))
	}
	q := u.Query()
	q.Set("timestamp", ts)
	q.Set("sign", sign)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// validateHTTPURL 주소 사용 가능 여부·프로토콜 지원 여부 검증, 리터럴 IP 대상에 대해 내부망 판정 수행.
//
// 두 가지 유의점:
//
//  1. **오류 메시지는 반드시 마스킹 처리**. url.Parse 스스로 반환하는 것 *url.Error, 그것의 Error() 는 ~를 포함
//     **전체 원본 주소**, 이 기능의 이들 서비스 주소에는 자격 증명이 내장되어 있음(딩톡 access_token,
//     위챗워크 key, Telegram 의 bot token, 페이슈 hook id). 예전엔 여기서 바로 `return err`,
//     그 결과 「주소 형식 불법」 오류가 자격 증명을 노출하여 테스트 인터페이스의 400 응답으로 흘러감,
//     매 전송마다 DB에 기록되는 last_error, 서버 로그 및 전송 이력 인터페이스.
//
//  2. **리터럴 IP는 바로 내부망으로 판단**, 도메인은 다이얼 단계 판정에 맡김(blockInternalDial이 최종)
//     적용 지점이며, DNS 리바인딩도 커버할 수 있음). 여기서 한 번 하는 것은 설정 저장 시 바로 안내를 받기 위함,
//     첫 전달 실패를 기다리는 대신.
//
// 프로토콜 제한은 방어적임: file:///gopher:// 같은 것은 http.Client 가 예상치 못한 동작을 하게 함
// 동작(이미 scheme 검사로 차단되지만, 이 면을 열어둘 이유가 없음).
func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("주소를 해석할 수 없습니다 (%s)", redactRequestTarget(raw))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("http 또는 https 만 지원합니다. 받은 값: %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("호스트 이름이 없습니다")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && isBlockedDialIP(ip) && !allowLocalTargets() {
		return fmt.Errorf("로컬 또는 링크 로컬 주소 %s 로는 전송하지 않습니다 (로컬 서비스로 보내야 하면 %s=1 로 설정하세요)", ip, AllowLocalTargetsEnv)
	}
	return nil
}
