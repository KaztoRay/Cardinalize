// Package notify 취약점 발견의 IM / 이메일 푸시 채널 어댑터 레이어 구현.
//
// 계층 분리: 본 패키지는**리프 패키지**, 표준 라이브러리에만 의존. 데이터베이스도 server 도 모름. 채널 설정
// 으로 map[string]any 전달(notification_channels.config라는 JSONB 열에 대응),
// 푸시 대기 내용은 Message로 전달됨. 이렇게 분리하는 이점은 서명 계산, UTF-8 자르기, 필터 매칭 등을
// 정말 오류 나기 쉬운 부분은 PostgreSQL 없이 단위 테스트 가능, 호스트는 server 측에서 오케스트레이션만 하면 됨.
//
// 동시성 규약: Channel의 구현은 반드시**무상태**. 동일 Channel 인스턴스가 여러 채널 설정에 쓰임
// (동일 채널의 여러 봇 인스턴스까지) 동시 재사용, 모든 자격 증명은 일괄 cfg 파라미터로 전달,
// webhook URL 같은 것을 구현체 자신의 필드에 캐시하는 것을 허용 안 함.
package notify

// 채널 유형 식별자. 값은 동시에 notification_channels.kind 의 유효 집합이며, server 측이
// 화이트리스트 검증(findings.status와 동일, DB CHECK 미사용, 이후 채널 추가 편의).
const (
	KindDingTalk = "dingtalk" // DingTalk 커스텀 봇
	KindFeishu   = "feishu"   // Feishu(Lark 포함) 커스텀 봇
	KindWeCom    = "wecom"    // WeChat Work 그룹 봇
	KindWebhook  = "webhook"  // 범용 Webhook: 커스텀 메서드/헤더/JSON 템플릿
	KindTelegram = "telegram" // Telegram Bot API
	KindEmail    = "email"    // SMTP 이메일
)

// 이벤트 유형, 대응 notification_events.kind.
const (
	EventFindingCreated       = "finding_created"
	EventFindingStatusChanged = "finding_status_changed"
)

// InitKind config 에서 비어 있는 kind 의 폴백 값.
const InitKind = KindDingTalk

// severityRank 취약점 등급을 비교 가능한 서수로 매핑. 알 수 없는 등급은 0 반환, 따라서 어떤
// min_severity 설정은 모두 알 수 없는 레벨을 바깥에서 막음——의심스러울 때는 푸시 안 함, 오탐 도배 방지.
var severityRank = map[string]int{
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// SeverityRank 레벨의 서수 반환; 알 수 없는 레벨은 ~를 반환 0.
func SeverityRank(severity string) int { return severityRank[severity] }

// SeverityLabel emoji가 포함된 레벨명을 반환, 메시지 제목과 카드 색상에 사용.
// 알 수 없는 레벨은 그대로 반환, 임의 생성 안 함.
func SeverityLabel(severity string) string {
	switch severity {
	case "critical":
		return "🔴 심각"
	case "high":
		return "🟠 높음"
	case "medium":
		return "🟡 중간"
	case "low":
		return "🔵 낮음"
	default:
		return severity
	}
}

// StatusLabel 처리 상태를 한국어로 번역, 상태 변경 메시지에 사용.
func StatusLabel(status string) string {
	switch status {
	case "pending":
		return "처리 대기"
	case "in_progress":
		return "처리 중"
	case "confirmed":
		return "확인됨"
	case "resolved":
		return "처리됨"
	case "fixed":
		return "수정됨"
	case "false_positive":
		return "오탐"
	case "ignored":
		return "무시"
	case "duplicate":
		return "중복"
	case "risk_accepted":
		return "위험 수용"
	default:
		return status
	}
}

// AtLeast severity 가 min 임계치에 도달했는지 판정. min 이 비면 임계치 없음을 의미, 일괄 통과.
// 알 수 없는 severity의 서수는 0, 비어있지 않은 어떤 min에도 거부됨(severityRank 주석 참조).
func AtLeast(severity, min string) bool {
	if min == "" {
		return true
	}
	return SeverityRank(severity) >= SeverityRank(min)
}
