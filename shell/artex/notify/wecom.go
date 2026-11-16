package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// weComMarkdownLimit WeChat Work 그룹 봇 markdown content의 하드 상한(바이트, 문자 아님).
// 이는 전체 여섯 채널 중 가장 빡빡한 제한이자 TruncateBytes가 존재하는 주요 이유.
const weComMarkdownLimit = 4096

// weComChannel 위챗 워크 그룹 봇 구현.
//
// 플랫폼 특성:
//   - URL 의 key 로만 인증, 서명은 미지원——따라서 webhook 주소 자체가 전체 자격 증명임.
//   - markdown content 상한 4096 **바이트**, 너무 길면 전체가 거부됨(절단 아님). 중국어는 3바이트/자,
//     본문에 쓸 수 있는 글자가 천여 자뿐임을 의미하므로 반드시 클라이언트에서 잘라야 함.
//   - 레이트 리밋 20건/분, 마찬가지로 클라이언트 측 레이트 리밋으로 커버.
type weComChannel struct{}

func (weComChannel) Kind() string { return KindWeCom }

func (weComChannel) DefaultRatePerMin() int { return 20 }

// WeChat Work는 Webhook 한 곳에만 자격 증명(URL의 key)이 있으며, 서명 추가를 지원하지 않음——
// 주소 전체가 곧 모든 자격증명이며, 마스킹이 필요한 다른 필드는 없음.
func (weComChannel) SecretKeys() []string { return []string{"webhook"} }

// 위챗 워크는 Webhook 필드 하나뿐이며, 목적지이자 자격 증명이므로 「주소 변경 후 잔여 자격 증명」이 있을 수 없음.
func (weComChannel) DestinationKeys() []string { return []string{"webhook"} }

func (weComChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("Webhook 주소가 없습니다")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("Webhook 주소가 올바르지 않습니다: %w", err)
	}
	return nil
}

func (c weComChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	// 요약 배치가 매우 길 수 있음(50 건 × 항목당 한 줄 + 접두사), 4096 바이트를 쉽게 초과함.
	// 절단은 여기서 함, 플랫폼 에러에 의존하지 않음: 거부는 이 배치 전체 손실을 의미, 절단은 적어도 앞의 몇 건은 전달.
	content, kept := markdownBody(m, weComMarkdownLimit)
	payload := map[string]any{
		"msgtype":  "markdown",
		"markdown": map[string]any{"content": content},
	}
	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("WeCom 응답을 해석하지 못했습니다: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// 45009 API 호출이 한도를 초과함——플랫폼의 레이트 리밋 윈도는 롤링되므로, 백오프 후 재시도가 유효함,
		// 따라서 명시적으로 재시도 가능으로 분류. 여기까지 왔다는 것은 클라이언트 rate_per_min이 지나치게 공격적으로 설정됐음을 의미,
		// 재시도는 폴백일 뿐, 진짜 해결책은 해당 채널의 레이트 리밋 값을 낮추는 것.
		if res.ErrCode == 45009 {
			return 0, fmt.Errorf("WeCom 요청이 제한되었습니다 (%d): %s", res.ErrCode, res.ErrMsg)
		}
		// 93000 webhook key 가 무효함——영구 실패, 재시도로 자가 복구 안 됨.
		return 0, Permanent(fmt.Errorf("WeCom에서 오류가 발생했습니다 (%d): %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}
