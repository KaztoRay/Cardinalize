package notify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Filter notification_channels.filter 이 JSONB 열의 계약: 채널 인스턴스의 필터 조건.
// 모든 필드는 선택, 생략하면 「필터 안 함」」——이것이 바로 비정상 구성의 폴백 의미, 참조 ParseFilter.
type Filter struct {
	// MinSeverity 최저 등급 임계값(low/medium/high/critical), 빈 값=문턱을 두지 않음.
	MinSeverity string `json:"min_severity"`
	// TaskIDs / AssetIDs 빈 배열은 제한 없음을 의미; 비어 있지 않으면 이벤트가 그것과 교집합을 가질 것을 요구.
	TaskIDs  []int64 `json:"task_ids"`
	AssetIDs []int64 `json:"asset_ids"`
	// VulnClassInclude 비어 있으면 전부 수신; 비어 있지 않으면 vulnclass가 그중 어느 키워드든 매칭되도록 요구.
	// VulnClassExclude 키워드 중 하나라도 일치하면 제외(제외가 포함보다 우선).
	// 매칭 방식은 대소문자 구분 없는 부분 문자열——정규식보다 안전: 사용자가 정규식을 잘못 설정해도 채널이 조용히 실효되지 않음.
	VulnClassInclude []string `json:"vulnclass_include"`
	VulnClassExclude []string `json:"vulnclass_exclude"`
	// OnStatusChange 해당 채널이 취약점 상태 변경 이벤트를 수신할지 결정(realtime 모드에서만 의미 있음).
	OnStatusChange bool `json:"on_status_change"`
}

// ParseFilter 채널 필터 구성 파싱.
//
// **절대 반환하지 않음 error.** 이는 의도적 설계 선택: 필터 조건 설정이 비정상이면 일괄적으로 제로값으로 폴백
// Filter(= 필터링 안 함 = 전부 적중), 취약점 알림 시스템 입장에서는,**한 건 더 푸시하는 것이 훨씬 나음, 다음보다
// 조용히 고위험 항목 하나를 누락**. 파싱 실패를 '푸시 안 함'으로 만드는 것은 사용자에게 설정된 것처럼 보이는 상태를 주는 것과 같음,
// 실제로 아무것도 푸시하지 않는 채널——이것이 최악의 실패 모드.
func ParseFilter(raw []byte) Filter {
	var f Filter
	if len(raw) == 0 {
		return f
	}
	// 파싱 실패 시 f 는 제로값 유지, 즉 필터링 안 함.
	_ = json.Unmarshal(raw, &f)
	return f
}

// ValidMinSeverity s가 유효한 등급 임계값인지 보고(빈 문자열은 임계값 없음을 의미).
func ValidMinSeverity(s string) bool {
	if s == "" {
		return true
	}
	_, ok := severityRank[s]
	return ok
}

// Validate 필터 설정의 검증**값 범위 제한**의 필드, 채널 저장 시 호출용.
//
// 왜 쓰기 시점에 막아야 하는가: Match가 미지 임계값에 대해 내리는 판정은 `rank >= 0`, 항상 참——
// 즉 min_severity 에 오타 하나만 나도("hgih"), 필터가**조용한 실패**변환됨
// 「전부 푸시'. 이는 본 패키지의 '누락보다 과다 푸시가 낫다'는 트레이드오프 방향과 일치(누락 없음)),
// 하지만 그 결과 사용자는 등급별 푸시를 하고 있다고 생각하지만 실제로는 모든 취약점을 그룹에 쏟아붓게 됨,
// 게다가 설정이 잘못됐다는 어떤 신호도 없음. 이런 '조용한 다운그레이드'는 바로 입구에서 막아야 함.
//
// 주의: Validate 는 에만 사용됨**쓰기**경로. 읽기 경로는 여전히 ParseFilter 의 관대한 의미를 따름,
// 이렇게 하면 과거 데이터에 이미 존재하는 잘못된 값이 채널 전체를 읽을 수 없게 만들지 않음.
func (f Filter) Validate() error {
	if !ValidMinSeverity(f.MinSeverity) {
		return fmt.Errorf("올바르지 않은 최소 심각도입니다: %q. low / medium / high / critical 중에서 선택하거나, 비워 두면 제한하지 않습니다", f.MinSeverity)
	}
	return nil
}

// Match 이벤트가 해당 필터 조건을 가진 채널로 전달되어야 하는지 판정.
//
// **절대 반환하지 않음 error**, 이유는 ParseFilter와 동일: 모든 내부 예외는 '히트'로 처리.
// 판정 순서: 이벤트 유형 → 레벨 임계값 → 태스크/자산 범위 → 취약점 유형 키워드.
func Match(f Filter, s Snapshot) bool {
	// 상태 변경 이벤트는 명시적으로 켠 채널만 수신. 기본 꺼짐, 대다수 사용자가
	// '푸시'는 '새 취약점 발견'을 의미하길 기대, 모든 상태 전이를 일지처럼 따라가는 것이 아님.
	if s.Kind == EventFindingStatusChanged && !f.OnStatusChange {
		return false
	}
	if !AtLeast(s.Severity, f.MinSeverity) {
		return false
	}
	if len(f.TaskIDs) > 0 && !slices.Contains(f.TaskIDs, s.TaskID) {
		return false
	}
	if len(f.AssetIDs) > 0 && !intersectsInt(f.AssetIDs, s.AssetIDs) {
		return false
	}
	// 제외 우선: 제외 키워드 중 하나라도 적중하면 탈락, 포함 목록도 동시에 적중하더라도.
	if len(f.VulnClassExclude) > 0 && containsAnyFold(s.VulnClass, f.VulnClassExclude) {
		return false
	}
	if len(f.VulnClassInclude) > 0 && !containsAnyFold(s.VulnClass, f.VulnClassInclude) {
		return false
	}
	return true
}

func intersectsInt(a, b []int64) bool {
	// 소규모 집합은 선형 스캔으로 충분; 양쪽 모두 '사람이 체크한 수십 개' 규모」,
	// map을 만드는 비용이 이득보다 큼.
	for _, v := range b {
		if slices.Contains(a, v) {
			return true
		}
	}
	return false
}

// containsAnyFold s가 keywords 중 하나라도 포함하는지 보고(대소문자 구분 없음).
func containsAnyFold(s string, keywords []string) bool {
	lower := strings.ToLower(s)
	for _, kw := range keywords {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if kw != "" && strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
