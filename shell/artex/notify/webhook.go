package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"text/template"
	"time"
)

// webhookChannel 범용 Webhook 어댑터: 사용자가 URL, 메서드, 요청 헤더, JSON 템플릿 정의。
// 이것이 존재함으로써 본 기능이 Slack / Mattermost / Discord / 자체 구축 시스템마다 개별 구현을 작성하지 않아도 됨——
// 그 플랫폼들은 설정 가능한 템플릿 하나로 커버 가능。
type webhookChannel struct{}

func (webhookChannel) Kind() string { return KindWebhook }

// 범용 Webhook 은 공식 제한이 없음, 0 반환은 기본적으로 속도 제한 없음을 의미하며, 사용자가 상대 측 능력에 따라 커스텀。
func (webhookChannel) DefaultRatePerMin() int { return 0 }

// url 과 headers 마스킹: 대상 주소 자체에 token 이 자주 포함되고, 커스텀 헤더에는 보통 인증 자격증명이 들어 있음，
// 둘 다 인터페이스 응답에 나타나므로 모두 차단해야 함。
// 대가로 편집 시 헤더 중 하나를 수정하려면 전체 헤더 그룹을 다시 채워야 함(마스크 값은 '기존 값 유지'로 해석됨」）——
// 이 트레이드오프는 의도적임: 한 번 더 입력하더라도 자격 증명을 브라우저에 다시 표시하지 않음。
func (webhookChannel) SecretKeys() []string { return []string{"url", "headers"} }

// 목적지는 url. url 변경 시 반드시 재확인(동의)해야 함 headers —— 그렇지 않으면 원본 Authorization 헤더
// 원본 그대로 새 주소로 전송됨, 이것이 바로 마스킹 우회의 주 경로임。
func (webhookChannel) DestinationKeys() []string { return []string{"url"} }

// webhookDefaultTemplate 템플릿 미입력 시의 폴백 요청 본문: 단순한 JSON 구조，
// 「JSON 한 건 받아 저장」하는 대부분의 자체 수신단 처리。
const webhookDefaultTemplate = `{
  "title": {{json .Title}},
  "batch": {{.Batch}},
  "count": {{.Count}},
  "items": [
{{- range $i, $it := .Items}}
{{- if $i}},{{end}}
    {
      "finding_id": {{$it.FindingID}},
      "name": {{json $it.Name}},
      "vulnclass": {{json $it.VulnClass}},
      "severity": {{json $it.Severity}},
      "summary": {{json $it.Summary}},
      "assets": {{json $it.Assets}},
      "detail_url": {{json $it.DetailURL}}
    }
{{- end}}
  ]
}`

// webhookTemplateData 사용자 템플릿에 노출되는 컨텍스트。
type webhookTemplateData struct {
	Title   string
	Batch   bool
	Count   int
	Items   []webhookItem
	HomeURL string
	// SentAt 이번 전송 시각(RFC3339), 수신 측 기록용。
	SentAt string
}

type webhookItem struct {
	FindingID     int64
	Name          string
	VulnClass     string
	Severity      string
	SeverityLabel string
	Summary       string
	Assets        []string
	DetailURL     string
	FromStatus    string
	ToStatus      string
	// StatusLabel 상태 변경의 가독 설명, 예 '대기 중' → 이미 수정됨'; 상태 변경이 아닐 때는 비움。
	StatusLabel string
}

func (webhookChannel) Validate(cfg map[string]any) error {
	raw := cfgString(cfg, "url")
	if raw == "" {
		return errors.New("대상 URL이 없습니다")
	}
	if err := validateHTTPURL(raw); err != nil {
		return fmt.Errorf("대상 URL이 올바르지 않습니다: %w", err)
	}
	if m := strings.ToUpper(cfgString(cfg, "method")); m != "" && m != http.MethodGet && m != http.MethodPost && m != http.MethodPut && m != http.MethodPatch {
		return fmt.Errorf("지원하지 않는 메서드입니다: %s (GET/POST/PUT/PATCH 중에서 선택하세요)", m)
	}
	if tpl := cfgString(cfg, "body_template"); tpl != "" {
		if _, err := parseWebhookTemplate(tpl); err != nil {
			return fmt.Errorf("요청 본문 템플릿 문법이 올바르지 않습니다: %w", err)
		}
	}
	return nil
}

func (c webhookChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	method := strings.ToUpper(cfgString(cfg, "method"))
	if method == "" {
		method = http.MethodPost
	}

	// GET 요청 본문 없음: 내용을 query에 넣는 것은 템플릿 능력 범위를 벗어나며 GET 시맨틱에도 부합하지 않음，
	// 따라서 GET은 '적중 시 훅 트리거' 유형의 수신 측에만 적합。
	var payload any
	if method != http.MethodGet {
		body, err := renderWebhookBody(cfgString(cfg, "body_template"), m)
		if err != nil {
			return 0, Permanent(err)
		}
		// 템플릿이 렌더링한 것은 문자열 형태의 JSON, 여기서 json.RawMessage 로 변환하여 그대로 전송，
		// 이중 이스케이프가 사용자가 공들여 구성한 구조를 하나의 JSON 문자열 안에 가두는 것 방지。
		if !json.Valid([]byte(body)) {
			return 0, Permanent(errors.New("요청 본문 템플릿의 렌더링 결과가 올바른 JSON이 아닙니다"))
		}
		payload = json.RawMessage(body)
	}

	headers := cfgMap(cfg, "headers")
	if ct := cfgString(cfg, "content_type"); ct != "" {
		// 재정의 허용, 단 headers 뒤에 적용하여 명시적 구성 우선 보장。
		if headers == nil {
			headers = map[string]string{}
		}
		headers["Content-Type"] = ct
	}
	if _, err := doJSON(ctx, method, cfgString(cfg, "url"), headers, payload); err != nil {
		return 0, err
	}
	// 범용 Webhook은 본문을 절단하지 않음(수신 측은 사용자 자신의 서비스, 크기는 body_template로 결정），
	// 따라서 전체 묶음을 전달된 것으로 간주。
	return len(m.Items), nil
}

// renderWebhookBody 사용자 템플릿(또는 기본 템플릿)으로 요청 본문 렌더링。
func renderWebhookBody(tpl string, m Message) (string, error) {
	if strings.TrimSpace(tpl) == "" {
		tpl = webhookDefaultTemplate
	}
	t, err := parseWebhookTemplate(tpl)
	if err != nil {
		return "", fmt.Errorf("요청 본문 템플릿 문법이 올바르지 않습니다: %w", err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, newWebhookTemplateData(m)); err != nil {
		return "", fmt.Errorf("요청 본문 템플릿을 렌더링하지 못했습니다: %w", err)
	}
	return buf.String(), nil
}

// parseWebhookTemplate 템플릿 파싱。
//
// missingkey=zero 누락된 map 키를 오류 대신 영값으로 렌더링——그러나 이 파일의 컨텍스트는 구조체，
// .Items 가 비어 있을 때 range 가 오류 나지 않게 하는 것이 주 목적. 실제로 막아야 하는 것은 .Items 가 nil。
func parseWebhookTemplate(tpl string) (*template.Template, error) {
	return template.New("body").Funcs(webhookTemplateFuncs).Option("missingkey=zero").Parse(tpl)
}

// webhookTemplateFuncs 템플릿에 노출되는 헬퍼 함수。
var webhookTemplateFuncs = template.FuncMap{
	// json 임의 값을 다음으로 직렬화 JSON。
	//
	// 이 함수는 장식이 아니라 필수임: 생략하면 사용자는 쓸 수밖에 {{.Title}} 직접 보간，
	// 그런데 취약점 제목에 따옴표나 줄바꿈이 있으면 요청 본문 전체가 더 이상 유효하지 않게 됨 JSON——수신 측이
	// 거부하고, 에러 메시지가 「JSON 파싱 실패」를 가리켜, 제목에 따옴표가 있다는 것을 전혀 연상할 수 없음。
	"json": func(v any) (string, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	},
	// jsons JSON 조각을 다른 JSON 문자열 값 내부에 삽입하는 데 사용(한 번 문자열 이스케이프 적용）。
	"jsons": func(v any) (string, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		quoted, err := json.Marshal(string(raw))
		if err != nil {
			return "", err
		}
		// 바깥쪽 따옴표 제거: 따옴표 추가 여부는 호출자가 결정。
		return string(quoted[1 : len(quoted)-1]), nil
	},
}

func newWebhookTemplateData(m Message) webhookTemplateData {
	d := webhookTemplateData{
		Title:   markdownTitle(m),
		Batch:   m.Batch,
		Count:   len(m.Items),
		HomeURL: m.HomeURL,
		SentAt:  time.Now().Format(time.RFC3339),
		Items:   make([]webhookItem, 0, len(m.Items)),
	}
	for _, it := range m.Items {
		wi := webhookItem{
			FindingID:     it.FindingID,
			Name:          it.Name,
			VulnClass:     it.VulnClass,
			Severity:      it.Severity,
			SeverityLabel: SeverityLabel(it.Severity),
			Summary:       it.Summary,
			Assets:        append([]string{}, it.Assets...),
			DetailURL:     it.DetailURL,
			FromStatus:    it.FromStatus,
			ToStatus:      it.ToStatus,
		}
		if it.IsStatusChange() {
			wi.StatusLabel = StatusLabel(it.FromStatus) + " → " + StatusLabel(it.ToStatus)
		}
		d.Items = append(d.Items, wi)
	}
	return d
}
