package notify

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// Channel 알림 채널의 어댑터. 구현은 반드시**무상태**: 동일 인스턴스가 여러 채널에
// 설정을 동시에 재사용하며, 자격 증명은 모두 cfg 파라미터로 전달.
type Channel interface {
	// Kind 채널 유형 식별자를 반환, 레지스트리 키와 일치해야 함.
	Kind() string
	// Validate 설정 저장 시 호출, 필수 필드와 형식을 검증. 반환된 에러는 바로 표시됨
	// 설정자, 그래서 문구는 「어느 필드가 빠졌는지」를 설명해야지 두루뭉술한 「설정 무효」가 아님」.
	Validate(cfg map[string]any) error
	// Send 메시지 1회 전달, 반환**실제 전달된 항목 수**오류와.
	//
	// 왜 건수를 반환하는가: 각 플랫폼은 메시지 길이 상한이 있어 요약 메시지에 전체 배치가 안 담기면 잘림.
	// 호출자가 무조건 전체 배치를 전송 완료로 표시하면, 잘려 나간 항목들은 사라짐——메시지에서 보이지 않음,
	// 전달 이력에도 성공으로 표시되어, 취약점이 전송된 적 없음을 어디서도 발견할 수 없음. kept 반환 후,
	// 호출자는 앞의 kept 건만 표시, 나머지는 다음 배치로 미룸.
	//
	// 오류 반환은 전달 실패를 의미, 그중 *PermanentError 재시도하지 말아야 함을 의미.
	// 실패 시 kept는 의미 없으므로 호출자는 무시해야 함.
	Send(ctx context.Context, cfg map[string]any, m Message) (int, error)
	// DefaultRatePerMin 해당 채널의 공식 권장 분당 전송 상한을 반환, 신규 채널 인스턴스의 기준
	// 일 때의 기본 속도 제한 값. 0을 반환하면 알려진 제한이 없음을 의미.
	DefaultRatePerMin() int
	// SecretKeys 해당 채널 설정에서 자격증명에 속하는 키명을 반환. API 에코 시 이 키들의 값은 마스킹됨,
	// 업데이트 시 마스킹 값을 받으면 DB 의 원래 값을 유지. 어떤 필드가 자격 증명인지는 구현만이 앎
	// (위챗워크는 Webhook 주소 전체가 자격증명이고, 딩톡은 그중 일부일 뿐 secret),
	// 따라서 이 지식은 채널이 제공해야 하며 상위 계층이 추측해서는 안 됨.
	SecretKeys() []string
	// DestinationKeys 해당 채널 설정에서 '메시지를 어디로 보낼지' 결정하는 키명 반환.
	//
	// SecretKeys와 마찬가지로 보안 관련 항목임: 대상 주소와 자격 증명은 별개의 두 필드 집합,
	// '주소만 변경하고 자격 증명은 그대로 유지'를 허용하면, 채널 설정을 변경할 수 있는 누구나 DB의 실제 자격 증명을
	// 자신이 제어하는 서버로 보내면 채널 설정의 마스킹은 완전히 의미를 잃음.
	// 자세히는 PrepareConfigUpdate.
	DestinationKeys() []string
}

// registry 채널 레지스트리. 의도적으로 init() 자가 등록 대신 명시적 리터럴 사용: 이렇게 「어떤 채널이 있는지」」
// 한 곳에서 전체를 볼 수 있고, 채널 추가 시 누락이 컴파일 시점에 드러남, 런타임 부작용에 의존하지 않음.
var registry = map[string]Channel{
	KindDingTalk: dingTalkChannel{},
	KindFeishu:   feishuChannel{},
	KindWeCom:    weComChannel{},
	KindWebhook:  webhookChannel{},
	KindTelegram: telegramChannel{},
	KindEmail:    emailChannel{},
}

// Get 유형별로 채널 구현 가져오기.
func Get(kind string) (Channel, bool) {
	c, ok := registry[kind]
	return c, ok
}

// ValidKind kind가 지원되는 채널 타입인지 보고.
func ValidKind(kind string) bool {
	_, ok := registry[kind]
	return ok
}

// Kinds 지원되는 모든 채널 유형을 사전순으로 정렬하여 반환(UI 드롭다운의 안정적 표시용).
func Kinds() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// PermanentError 재시도하면 안 되는 전송 실패를 표시: 자격 증명 오류, 대상 거부, 요청 본문 부정 등.
// 재시도는 일시적 장애(네트워크 흔들림, 속도 제한, 상대방 5xx)에만 의미가 있음; 영구 실패에 반복적으로 백오프 재시도하면
// 성공하지도 않으면서 진짜 오류를 재시도 로그 속에 묻어버림.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// Permanent err 를 영구 실패로 표시. err 가 nil 일 때 반환 nil,
// ~로 작성하기 편함 `return Permanent(someCheck())`.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &PermanentError{Err: err}
}

// IsPermanent err 체인에 영구 실패 표시가 있는지 보고.
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// ---- 설정 읽기helper ----
//
// 채널 설정은 데이터베이스의 JSONB 컬럼에서 오며, encoding/json으로 역직렬화하면 map[string]any,
// 수치는 모두 float64, 배열은 []any. 아래 helper들이 이 레이어의 변환을 통일하며 사용자의 ~를 허용
// UI에서 비워둬 발생하는 타입 불일치(예: 포트를 문자열로 입력).

// cfgString 문자열 설정 항목 취득, 앞뒤 공백은 일괄 제거——웹 폼에서 복붙하면 쉽게 딸려 들어옴.
func cfgString(cfg map[string]any, key string) string {
	v, ok := cfg[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

// cfgInt 정수 구성 항목 가져오기, float64(JSON 기본)와 문자열 두 소스 호환.
func cfgInt(cfg map[string]any, key string) int {
	switch v := cfg[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0
		}
		return n
	default:
		return 0
	}
}

// cfgBool 불리언 설정 항목 가져옴, 문자열 호환 "true"/"1".
func cfgBool(cfg map[string]any, key string) bool {
	switch v := cfg[key].(type) {
	case bool:
		return v
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		return s == "true" || s == "1" || s == "yes"
	default:
		return false
	}
}

// cfgStrings 문자열 배열 설정 항목을 가져와 자동으로 공백을 제거하고 빈 문자열을 버림.
func cfgStrings(cfg map[string]any, key string) []string {
	raw, ok := cfg[key].([]any)
	if !ok {
		// 단일 문자열도 허용, 값이 하나뿐일 때 폼 제출 편의.
		if s := cfgString(cfg, key); s != "" {
			return []string{s}
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		if !ok {
			continue
		}
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// cfgMap 문자열 맵 설정 항목(예: 커스텀 HTTP 헤더) 추출, 키와 값의 공백을 제거하고 빈 키는 폐기.
func cfgMap(cfg map[string]any, key string) map[string]string {
	raw, ok := cfg[key].(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		s, ok := v.(string)
		if !ok {
			continue
		}
		out[k] = s
	}
	return out
}
