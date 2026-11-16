package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// telegramTextLimit Telegram sendMessage의 text 필드 상한(문자 수).
const telegramTextLimit = 4096

// telegramChannel 구현 Telegram Bot API.
//
// 플랫폼 특성:
//   - 인증이 전부 URL path 안에 있음(/bot<token>/sendMessage), 서명 불필요.
//   - MarkdownV2 대신 HTML 파싱 모드 사용: MarkdownV2는 이스케이프 요구 `_*[]()~`>#+-=|{}.!`
//     총 18자이며 하나라도 빠지면 메시지 전체가 거부됨; HTML은 이스케이프만 하면 됨 & < > 세 개.
//   - 비즈니스 오류도 마찬가지로 HTTP 200 안에 숨어 있어, ok 필드로 판단.
type telegramChannel struct{}

func (telegramChannel) Kind() string { return KindTelegram }

// Telegram 1:1 채팅 약 1건/초, 그룹 20건/분. 보수적 값 채택.
func (telegramChannel) DefaultRatePerMin() int { return 20 }

// Bot Token 는 완전한 자격 증명; chat_id 는 단지 수신자일 뿐 비밀이 아님(이를 얻어도 Token 없이는 메시지를 못 보냄).
func (telegramChannel) SecretKeys() []string { return []string{"bot_token"} }

// base_url Token 이 어느 API 엔드포인트로 전송될지 결정(자체 리버스 프록시 등), 변경 시 반드시 재표명해야 함 Token.
func (telegramChannel) DestinationKeys() []string { return []string{"base_url"} }

func (telegramChannel) Validate(cfg map[string]any) error {
	if cfgString(cfg, "bot_token") == "" {
		return errors.New("Bot Token이 없습니다")
	}
	if cfgString(cfg, "chat_id") == "" {
		return errors.New("Chat ID가 없습니다")
	}
	if base := cfgString(cfg, "base_url"); base != "" {
		if err := validateHTTPURL(base); err != nil {
			return fmt.Errorf("API 주소가 올바르지 않습니다: %w", err)
		}
	}
	return nil
}

func (c telegramChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := telegramEndpoint(cfg)
	if err != nil {
		return 0, Permanent(err)
	}
	text, kept := telegramHTML(m)
	payload := map[string]any{
		"chat_id":                  cfgString(cfg, "chat_id"),
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": false,
	}
	raw, err := doJSON(ctx, "POST", endpoint, nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		OK          bool   `json:"ok"`
		ErrorCode   int    `json:"error_code"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("Telegram 응답을 해석하지 못했습니다: %w (%s)", err, snippet(raw))
	}
	if res.OK {
		return kept, nil
	}
	// 429 레이트 리밋이면 백오프 후 재시도 유효; 나머지(400 파라미터 오류, 401 token 오류, 403 차단됨,
	// 404 chat 존재하지 않음)은 모두 설정 문제, 재시도로 자가 복구 안 됨.
	if res.ErrorCode == 429 {
		return 0, fmt.Errorf("Telegram 요청 제한에 걸렸습니다: %s", res.Description)
	}
	return 0, Permanent(fmt.Errorf("Telegram 응답 오류 %d: %s", res.ErrorCode, res.Description))
}

// telegramEndpoint sendMessage 주소를 조합. base_url이 비어 있으면 공식 사용 API,
// 비어 있지 않을 때 자체 구축 Bot API 리버스 프록시에 사용(국내망 환경의 흔한 요구)).
func telegramEndpoint(cfg map[string]any) (string, error) {
	base := cfgString(cfg, "base_url")
	if base == "" {
		base = "https://api.telegram.org"
	}
	base = strings.TrimSuffix(base, "/")
	token := cfgString(cfg, "bot_token")
	raw := base + "/bot" + token + "/sendMessage"
	u, err := url.Parse(raw)
	if err != nil {
		// err를 그대로 전달하지 않음: 주소에 Bot Token이 포함되어 있고, 이때는 addr조차 표시해서는 안 됨.
		return "", fmt.Errorf("API 주소를 조합하지 못했습니다 (API 주소: %s)", redactRequestTarget(base))
	}
	return u.String(), nil
}

// telegramHTML HTML 본문 렌더링, 본문과 실제 기록된 항목 수를 반환(참조 Channel.Send).
func telegramHTML(m Message) (string, int) {
	var b strings.Builder
	b.WriteString("<b>" + telegramEscape(markdownTitle(m)) + "</b>\n")
	if m.Batch {
		// Telegram 의 상한은**문자 수**, 따라서 패킹도 문자 단위로 계량(runeSize).
		footer := ""
		if m.HomeURL != "" {
			footer = fmt.Sprintf("\n\n<a href=\"%s\">플랫폼에서 전체 보기</a>", telegramEscapeAttr(m.HomeURL))
		}
		kept := packItemCount(m.Items, telegramTextLimit, telegramReservedRunes, footer, runeSize, func(it Item, idx int) string {
			return telegramBatchLine(it, idx+1)
		})
		items := m.Items[:kept]
		b.Reset()
		b.WriteString("<b>" + telegramEscape(telegramBatchTitle(m, items, len(m.Items))) + "</b>")
		for i, it := range items {
			b.WriteString("\n" + telegramEscape(telegramBatchLine(it, i+1)))
		}
		b.WriteString(footer)
		return TruncateHTML(b.String(), telegramTextLimit), kept
	}
	if len(m.Items) == 0 {
		return b.String(), 0
	}
	it := m.Items[0]
	if it.IsStatusChange() {
		b.WriteString(fmt.Sprintf("\n<b>상태 변경</b>: %s → %s",
			telegramEscape(StatusLabel(it.FromStatus)), telegramEscape(StatusLabel(it.ToStatus))))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		b.WriteString("\n<b>유형</b>: " + telegramEscape(it.VulnClass))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		b.WriteString("\n<b>자산</b>: " + telegramEscape(a))
	}
	if s := OneLine(it.Summary, maxSummaryRunes); s != "" {
		b.WriteString("\n<b>개요</b>: " + telegramEscape(s))
	}
	if it.DetailURL != "" {
		b.WriteString(fmt.Sprintf("\n\n<a href=\"%s\">상세 보기</a>", telegramEscapeAttr(it.DetailURL)))
	}
	return TruncateHTML(b.String(), telegramTextLimit), 1
}

// telegramReservedRunes 메시지 제목과 발생 가능한 절단 알림을 위해 예약(문자 단위 계산).
const telegramReservedRunes = 160

// telegramBatchLine 요약 중 한 항목을 렌더링(이스케이프하지 않음, 호출자가 일괄 이스케이프).
func telegramBatchLine(it Item, idx int) string {
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		return fmt.Sprintf("%d. %s · %s — %s", idx, SeverityLabel(it.Severity), it.Title(), a)
	}
	return fmt.Sprintf("%d. %s · %s", idx, SeverityLabel(it.Severity), it.Title())
}

// telegramBatchTitle 요약 메시지의 제목 행 렌더링. 건수로 사용하는 것은**이 항목이 실제 포함하는 것**의 건수,
// 이번 배치 총수가 아님——그렇지 않으면 독자가 메시지 헤더에 적힌 숫자가 전부라고 오해함.
func telegramBatchTitle(m Message, items []Item, total int) string {
	title := fmt.Sprintf("취약점 요약 · 총 %d건", total)
	if extra := total - len(items); extra > 0 {
		title += fmt.Sprintf(" (앞 %d건만 표시, 나머지 %d건은 다음 메시지에서 이어집니다)", len(items), extra)
	}
	if m.WindowMinutes > 0 {
		title = fmt.Sprintf("최근 %d분간 · %s", m.WindowMinutes, title)
	}
	return title
}

// telegramEscape HTML 텍스트 내용 이스케이프.
// Telegram 이 세 가지 엔티티만 인식, 이스케이프 후 &amp; 같은 기존 엔티티가 이중 이스케이프됨——이것이 바로
// 기대 동작: 우리가 표시하려는 것은 원본 문자이지 사용자가 주입하게 하는 것이 아님 HTML.
func telegramEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// telegramEscapeAttr HTML 속성 값 이스케이프. 텍스트 이스케이프 외에 따옴표도 처리해야 함——
// URL 에 따옴표가 있으면 href 속성을 조기에 닫아 뒤 내용을 주입 지점으로 만듦.
func telegramEscapeAttr(s string) string {
	s = telegramEscape(s)
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}
