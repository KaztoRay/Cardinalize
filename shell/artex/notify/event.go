package notify

// Snapshot notification_events.snapshot JSONB 컬럼의 계약. 쓰는 쪽은 db 계층의
// 취약점 DB 기록 트랜잭션, 읽는 쪽은 server 레이어의 전송 엔진과 필터 매칭. 정의를 이 패키지에 둔 이유는
// 「알림 도메인'의 페이로드: db는 직렬화만 담당하고 필드 의미는 이해하지 않음.
//
// 왜 취약점 필드를 중복 저장하고 렌더링 시 재조회하지 않는가: 취약점은 사후에 이름/등급/상태가 변경됨,
// 그리고 푸시 내용은 ~를 반영해야 함**사건 발생 당시**의 결론——재조회 시 「사후에 low 로 변경된」 결과를 얻게 됨
// 위험한 오해 유발. 또한 fan-out 과 렌더링은 이로써 findings/tasks/assets 세 테이블을 JOIN 할 필요 없음.
type Snapshot struct {
	// 이벤트 유형: finding_created / finding_status_changed
	Kind      string  `json:"kind"`
	FindingID int64   `json:"finding_id"`
	TaskID    int64   `json:"task_id"`
	VulnClass string  `json:"vulnclass"`
	Name      string  `json:"name"`
	Severity  string  `json:"severity"`
	Summary   string  `json:"summary"`
	AssetIDs  []int64 `json:"asset_ids"`
	// ~만 kind=finding_status_changed 일 때 비어 있지 않음.
	FromStatus string `json:"from_status,omitempty"`
	ToStatus   string `json:"to_status,omitempty"`
}

// Item 푸시 대기 중인 취약점으로, 채널 렌더링용.
type Item struct {
	FindingID int64
	Name      string
	VulnClass string
	Severity  string
	Summary   string
	// Assets 파싱된 자산 표시명(예: 도메인/IP). server 계층에서 채움——
	// 본 패키지는 데이터베이스를 건드리지 않아 이름을 얻을 수 없음.
	Assets []string
	// DetailURL 취약점 상세 백링크; 비면 public_base_url 미설정을 의미, 렌더링 시 생략.
	DetailURL string
	// 상태 변경 이벤트 전용; 두 항목이 모두 비어 있지 않을 때 「처리 대기」로 렌더링 → 수정됨」.
	FromStatus string
	ToStatus   string
}

// IsStatusChange 해당 항목이 상태 변경 이벤트인지 보고.
func (i Item) IsStatusChange() bool { return i.FromStatus != "" || i.ToStatus != "" }

// Title 반환 항목의 표시 제목: 수동 지정 name 우선, 취약점 유형으로 폴백 vulnclass,
// 둘 다 비어있을 때 플레이스홀더 하나 사용——빈 제목은 절대 출력하지 않음.
func (i Item) Title() string {
	if i.Name != "" {
		return i.Name
	}
	if i.VulnClass != "" {
		return i.VulnClass
	}
	return "(이름 없는 취약점)"
}

// Message 한 번의 채널 전송의 전체 내용.
type Message struct {
	// 단일 푸시일 때 길이는 1; 집계 푸시(digest)일 때는 전체 배치.
	// 빈 슬라이스는 비정상, 호출 측이 최소 한 건을 보장해야 함.
	Items []Item
	// Batch=true 시 요약 메시지로 렌더링(제목 교체, 시간 창과 항목 수 포함).
	Batch bool
	// WindowMinutes 는 요약 주기(분), 다만 Batch=true 문구 「최근 N 분」에 사용」.
	// 의도적으로 설정에서 명시 전달, 렌더링 시 time.Since 계산 안 함: 렌더링의 결정성을 유지해야 테스트하기 좋음.
	WindowMinutes int
	// HomeURL 플랫폼 패널 주소(전역 public_base_url); 비어 있으면 패널 진입점 미포함.
	HomeURL string
}
