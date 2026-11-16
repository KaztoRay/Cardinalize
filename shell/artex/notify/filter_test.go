package notify

import "testing"

func TestParseFilterMalformedFallsBackToMatchAll(t *testing.T) {
	// 변형된 JSON, 빈 입력, 타입이 맞지 않는 필드 —— 전부 반드시 제로값 Filter 로 퇴화해야 한다,
	// 즉 「필터링하지 않음」. 이 불변식은 「많이 푸시할지언정 놓쳐서는 안 된다」의 귀착점이다:
	// 여기서 오류를 내거나 반쯤 파싱하도록 바꾸면, 사용자가 한 글자만 잘못 설정해도 모든 고위험 알림을 조용히 잃는다.
	cases := []struct {
		name string
		raw  string
	}{
		{"빈 입력", ""},
		{"비정상 JSON", `{not json`},
		{"잘린 JSON", `{"min_severity":`},
		{"타입 불일치", `{"min_severity": 123, "task_ids": "abc"}`},
		{"최상위가 배열", `[1,2,3]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := ParseFilter([]byte(tc.raw))
			if f.MinSeverity != "" || len(f.TaskIDs) != 0 || len(f.AssetIDs) != 0 {
				t.Fatalf("변형된 설정은 제로값 Filter 로 퇴화해야 함, 획득 %+v", f)
			}
			// 제로값 Filter 는 반드시 임의의 이벤트에 명중해야 한다.
			ev := Snapshot{Kind: EventFindingCreated, Severity: "low", VulnClass: "XSS"}
			if !Match(f, ev) {
				t.Fatal("제로값 Filter 는 모든 이벤트에 명중해야 함")
			}
		})
	}
}

func TestMatchSeverityThreshold(t *testing.T) {
	ev := func(sev string) Snapshot {
		return Snapshot{Kind: EventFindingCreated, Severity: sev}
	}
	cases := []struct {
		min    string
		sev    string
		expect bool
	}{
		{"", "low", true},
		{"", "critical", true},
		{"high", "critical", true},
		{"high", "high", true},
		{"high", "medium", false},
		{"high", "low", false},
		{"critical", "high", false},
		{"critical", "critical", true},
		// 알 수 없는 등급은 서수가 0 이므로, 비어 있지 않은 어떤 임계값에도 막혀야 한다(의심스러우면 푸시하지 않음).
		{"low", "", false},
		{"low", "unknown", false},
		{"", "", true},
	}
	for _, tc := range cases {
		got := Match(Filter{MinSeverity: tc.min}, ev(tc.sev))
		if got != tc.expect {
			t.Errorf("min=%q sev=%q: 기대 %v 획득 %v", tc.min, tc.sev, tc.expect, got)
		}
	}
}

func TestMatchScopeRestrictions(t *testing.T) {
	ev := Snapshot{
		Kind:      EventFindingCreated,
		Severity:  "high",
		TaskID:    7,
		AssetIDs:  []int64{10, 20},
		VulnClass: "SQL 인젝션",
	}
	cases := []struct {
		name   string
		filter Filter
		expect bool
	}{
		{"빈 범위=제한 없음", Filter{}, true},
		{"작업 명중", Filter{TaskIDs: []int64{7}}, true},
		{"작업 미명중", Filter{TaskIDs: []int64{8}}, false},
		{"작업 다중 선택에 명중 포함", Filter{TaskIDs: []int64{8, 7}}, true},
		{"자산 교집합 있음", Filter{AssetIDs: []int64{20, 99}}, true},
		{"자산 교집합 없음", Filter{AssetIDs: []int64{99}}, false},
		{"작업과 자산 동시 명중", Filter{TaskIDs: []int64{7}, AssetIDs: []int64{10}}, true},
		{"작업은 명중하나 자산 미명중", Filter{TaskIDs: []int64{7}, AssetIDs: []int64{99}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Match(tc.filter, ev); got != tc.expect {
				t.Errorf("기대 %v 획득 %v", tc.expect, got)
			}
		})
	}
}

func TestMatchVulnClassKeywords(t *testing.T) {
	ev := func(class string) Snapshot {
		return Snapshot{Kind: EventFindingCreated, Severity: "high", VulnClass: class}
	}
	cases := []struct {
		name   string
		filter Filter
		class  string
		expect bool
	}{
		{"include 가 비어 있음=전부 수용", Filter{}, "임의 유형", true},
		{"include 명중", Filter{VulnClassInclude: []string{"SQL"}}, "SQL 인젝션", true},
		{"include 미명중", Filter{VulnClassInclude: []string{"명령 실행"}}, "SQL 인젝션", false},
		{"include 여러 단어 중 하나 명중", Filter{VulnClassInclude: []string{"명령 실행", "SQL"}}, "SQL 인젝션", true},
		{"대소문자 구분 안 함", Filter{VulnClassInclude: []string{"sql"}}, "SQL 인젝션", true},
		{"exclude 명중 시 즉시 제외", Filter{VulnClassExclude: []string{"정보 유출"}}, "정보 유출", false},
		{"exclude 미명중 시 통과", Filter{VulnClassExclude: []string{"정보 유출"}}, "SQL 인젝션", true},
		// 제외가 포함보다 우선: 동시에 명중하면 탈락해야 한다.
		{"제외가 포함보다 우선", Filter{
			VulnClassInclude: []string{"SQL"},
			VulnClassExclude: []string{"인젝션"},
		}, "SQL 인젝션", false},
		// 순수 공백 키워드는 무시되어야 한다, 그러지 않으면 「공백을 포함한 모든 문자열에 매칭」으로 퇴화한다.
		{"공백 키워드 무시됨", Filter{VulnClassInclude: []string{"", "  "}}, "SQL 인젝션", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Match(tc.filter, ev(tc.class)); got != tc.expect {
				t.Errorf("기대 %v 획득 %v", tc.expect, got)
			}
		})
	}
}

func TestMatchStatusChangeRequiresOptIn(t *testing.T) {
	ev := Snapshot{Kind: EventFindingStatusChanged, Severity: "critical", FromStatus: "pending", ToStatus: "fixed"}
	// 기본 꺼짐: 대부분의 사람이 말하는 「취약점 푸시」는 새 취약점 발견을 뜻하지, 상태 변경 기록이 아니다.
	if Match(Filter{MinSeverity: "low"}, ev) {
		t.Fatal("상태 변경 이벤트는 활성화되지 않았을 때 건너뛰어야 함")
	}
	if !Match(Filter{OnStatusChange: true}, ev) {
		t.Fatal("on_status_change 활성화 후 상태 변경 이벤트는 명중해야 함")
	}
	// 생성 이벤트는 on_status_change 의 영향을 받지 않는다.
	created := Snapshot{Kind: EventFindingCreated, Severity: "critical"}
	if !Match(Filter{MinSeverity: "low"}, created) {
		t.Fatal("생성 이벤트는 on_status_change 에 의존해서는 안 됨")
	}
}
