package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// feishuChannel 페이슈(Lark 포함) 커스텀 봇 구현, 인터랙티브 카드 사용.
//
// 플랫폼 특성:
//   - 서명 알고리즘은 딩톡과**다름**, 그리고 틀리기 매우 쉬움, feishuSign 주석 참조.
//   - DingTalk과 마찬가지로 업무 오류를 HTTP 200의 body 안에 넣음(code != 0).
//   - 카드 header는 컬러 템플릿 지원, 등급 매핑으로 배색하여 메시지 목록에서 심각도를 한눈에 파악.
type feishuChannel struct{}

func (feishuChannel) Kind() string { return KindFeishu }

// Feishu 커스텀 봇은 약 초당 5회, 분당 100회에 해당.
func (feishuChannel) DefaultRatePerMin() int { return 100 }

// Webhook 주소 마지막 구간이 봇 고유 식별자이며 자격증명에 속함.
func (feishuChannel) SecretKeys() []string { return []string{"webhook", "secret"} }

// 마찬가지: Webhook 주소 변경 시 새 주소에 대해 서명 키를 다시 표명해야 함.
func (feishuChannel) DestinationKeys() []string { return []string{"webhook"} }

func (feishuChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("Webhook 주소가 없습니다")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("Webhook 주소가 올바르지 않습니다: %w", err)
	}
	return nil
}

func (c feishuChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	card, kept := feishuCard(m)
	payload := map[string]any{
		"msg_type": "interactive",
		"card":     card,
	}
	// 서명 파라미터는 메시지와 동일 계층, secret 이 설정된 경우에만 나타남.
	if secret := cfgString(cfg, "secret"); secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		payload["timestamp"] = ts
		payload["sign"] = feishuSign(ts, secret)
	}
	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		// 일부 버전의 Feishu hook 은 이 필드명 세트를 사용, 함께 호환.
		StatusCode    int    `json:"StatusCode"`
		StatusMessage string `json:"StatusMessage"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("Feishu 응답을 해석하지 못했습니다: %w (%s)", err, snippet(raw))
	}
	if res.Code != 0 {
		return 0, Permanent(fmt.Errorf("Feishu에서 오류가 발생했습니다 (%d): %s", res.Code, res.Msg))
	}
	if res.StatusCode != 0 {
		return 0, Permanent(fmt.Errorf("Feishu에서 오류가 발생했습니다 (%d): %s", res.StatusCode, res.StatusMessage))
	}
	return kept, nil
}

// feishuSign Feishu 공식 규칙으로 서명 계산.
//
// 여기는 특히 함정에 빠지기 쉬움: 공식 예시는
//
//	hmac.new(string_to_sign.encode(), digestmod=sha256)
//
// 즉 **key = timestamp + "\n" + secret, message 비어 있음**, 직관적인 ~이 아니라
// 「key=secret, message=stringToSign」——그것이 바로 딩톡의 알고리즘. 양쪽 알고리즘이 정확히 반대임,
// 다른 서비스의 구현을 따라 작성하면 반드시 서명 검증에 실패함(에러 19021).
func feishuSign(timestamp, secret string) string {
	stringToSign := timestamp + "\n" + secret
	mac := hmac.New(sha256.New, []byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// feishuSeverityTemplate 취약점 등급을 카드 header 색상 템플릿에 매핑.
// 알 수 없는 레벨은 grey——blue를 쓰지 않음, low와 혼동 방지.
func feishuSeverityTemplate(severity string) string {
	switch severity {
	case "critical":
		return "red"
	case "high":
		return "orange"
	case "medium":
		return "yellow"
	case "low":
		return "blue"
	default:
		return "grey"
	}
}

// feishuMaxCardBytes 카드 내용의 보수적 상한. Feishu는 카드에 용량 제한이 있어 초과하면 전체가 거부됨;
// 공식 상한보다 명확히 낮은 값을 취함, JSON 래핑 오버헤드도 포함.
const feishuMaxCardBytes = 24000

// feishuCard 인터랙티브 카드를 구성하여 카드와 ~를 반환**실제로 기록된 항목 수**.
// kept 용도는 markdownBody와 동일: 실제로 카드에 들어간 항목만 전달됨으로 표시해야 함.
func feishuCard(m Message) (map[string]any, int) {
	elements := []any{}
	kept := 0
	if m.Batch {
		// 먼저 전체를 묶은 후 헤더를 붙임: 헤더에는 「나머지 N 개는 다음 메시지에서 이어짐」을 기록」,
		// N 실제로 담긴 건수에서 와야 함.
		kept = packItemCount(m.Items, feishuMaxCardBytes, markdownReservedBytes, "", byteSize, func(it Item, idx int) string {
			return feishuBatchLine(it, idx+1)
		})
		items := m.Items[:kept]
		elements = append(elements, feishuMarkdownDiv(markdownBatchIntro(m, items, len(m.Items))))
		for i, it := range items {
			elements = append(elements, feishuMarkdownDiv(feishuBatchLine(it, i+1)))
		}
		if m.HomeURL != "" {
			elements = append(elements, feishuButton("플랫폼에서 전체 보기", m.HomeURL))
		}
	} else if len(m.Items) > 0 {
		kept = 1
		it := m.Items[0]
		elements = append(elements, feishuMarkdownDiv(feishuItemLines(it)))
		if it.DetailURL != "" {
			elements = append(elements, feishuButton("상세 보기", it.DetailURL))
		}
	}

	card := map[string]any{
		"config":   map[string]any{"wide_screen_mode": true},
		"header":   map[string]any{"title": map[string]any{"tag": "plain_text", "content": markdownTitle(m)}},
		"elements": elements,
	}
	if len(m.Items) > 0 {
		card["header"].(map[string]any)["template"] = feishuSeverityTemplate(m.Items[0].Severity)
	}
	return card, kept
}

func feishuMarkdownDiv(content string) map[string]any {
	return map[string]any{"tag": "div", "text": map[string]any{"tag": "lark_md", "content": content}}
}

func feishuButton(label, url string) map[string]any {
	return map[string]any{
		"tag": "action",
		"actions": []any{map[string]any{
			"tag":  "button",
			"text": map[string]any{"tag": "lark_md", "content": label},
			"url":  url,
			"type": "primary",
		}},
	}
}

// feishuItemLines 단일 취약점의 lark_md 본문 렌더링.
//
// lark_md markdown과 동족인 텍스트 포맷, 마찬가지로 링크와 강조를 파싱하므로 외부에서 온
// 의 필드는 모두 markdownText를 거침(한 줄화 + 이스케이프)——그렇지 않으면 취약점 제목 하나만으로도 다음에서
// Feishu에서 클릭 가능한 외부 링크로 변환됨.
func feishuItemLines(it Item) string {
	out := fmt.Sprintf("**%s · %s**", SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if it.IsStatusChange() {
		out += fmt.Sprintf("\n**상태 변경**: %s → %s",
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		out += fmt.Sprintf("\n**유형**: %s", markdownText(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		out += fmt.Sprintf("\n**자산**: %s", markdownText(a, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			out += fmt.Sprintf("\n**개요**: %s", s)
		}
	}
	return out
}

// feishuBatchLine 요약 카드의 한 항목 렌더링.
func feishuBatchLine(it Item, index int) string {
	line := fmt.Sprintf("**%d. %s · %s**", index, SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		line += " — " + markdownText(a, 0)
	}
	return line
}
