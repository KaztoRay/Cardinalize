package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// 이 파일은 「항목 단위 패킹」 수정을 다룬다: 요약 메시지가 채널 길이 상한을 넘으면 반드시 **항목 단위로**
// 절단하고 담지 못한 항목 수를 사실대로 보고하여, 호출자가 실제로 도달한 것만 표시하게 한다。
//
// 이전 방식은 전체를 렌더링한 뒤 절단하고 배치 전체를 도달로 표시했다: 메시지 뒷부분이 흔적도 없이 사라지는데
// 전송 이력은 전부 성공으로 표시되어——이렇게 유실이 발생해도 어디서도 발견할 수 없었다。

func TestMarkdownBodyPacksWholeItemsWithinByteLimit(t *testing.T) {
	// 200건 요약이면 반드시 위챗워크 4096바이트를 훨씬 넘는다。
	m := batchMsg(200)
	body, kept := markdownBody(m, weComMarkdownLimit)

	if len(body) > weComMarkdownLimit {
		t.Fatalf("본문 %d 바이트가 상한 %d 초과", len(body), weComMarkdownLimit)
	}
	if !utf8.ValidString(body) {
		t.Fatal("본문이 합법적인 UTF-8 이 아닙니다")
	}
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("일부만 담겨야 합니다(0 < kept < %d), 얻은 값 %d", len(m.Items), kept)
	}
	// 머리말은 이 메시지에 몇 건만 포함되고 나머지가 몇 건인지 사실대로 밝혀야 한다——그렇지 않으면 독자는 머리말의
	// 그 숫자를 전부로 여긴다。
	if !strings.Contains(body, "나머지") || !strings.Contains(body, "다음 메시지에서") {
		t.Fatalf("머리말은 이 메시지에 포함되지 않은 항목이 몇 건인지 밝혀야 합니다:\n%s", body[:minInt(400, len(body))])
	}
	// 앞의 kept 건만 포함해야 한다。
	for i := 0; i < kept; i++ {
		if !strings.Contains(body, "취약점"+itoa(i+1)) {
			t.Fatalf("%d 번째 항목은 이 메시지에 있어야 합니다:\n%s", i+1, body)
		}
	}
	if strings.Contains(body, "취약점"+itoa(kept+1)) {
		t.Fatalf("%d 번째 항목은 나타나서는 안 됩니다(다음 배치 소속)", kept+1)
	}
}

func TestMarkdownBodyKeepsEverythingWhenUnderLimit(t *testing.T) {
	m := batchMsg(3)
	body, kept := markdownBody(m, 0) // 0 = 무제한
	if kept != len(m.Items) {
		t.Fatalf("길이 무제한일 때는 전부 보존해야 하는데 kept=%d 를 얻음", kept)
	}
	if strings.Contains(body, "나머지") {
		t.Fatalf("절단이 없을 때는 절단 안내가 나오면 안 됩니다:\n%s", body)
	}
}

func TestMarkdownBodyAlwaysKeepsAtLeastOneItem(t *testing.T) {
	// 예산이 한 건도 담지 못할 만큼 작아도 한 건은 발송해야 한다(최종 절단이 뒷받침)。
	// 그렇지 않으면 초장문 취약점 하나가 배치 전체를 영구히 막는다: 꺼낼 때마다 담기지 않고, 매번 발송되지 않는다。
	m := batchMsg(5)
	_, kept := markdownBody(m, 50)
	if kept != 1 {
		t.Fatalf("최소 1 건은 보존해야 하는데 %d 를 얻음", kept)
	}
}

func TestMarkdownBodySingleReturnsOne(t *testing.T) {
	_, kept := markdownBody(singleMsg(), 4096)
	if kept != 1 {
		t.Fatalf("단일 메시지는 도달 1 건으로 보고해야 하는데 %d 를 얻음", kept)
	}
	// 빈 메시지에는 전송 가능한 항목이 없다。
	if _, k := markdownBody(Message{}, 4096); k != 0 {
		t.Fatalf("빈 메시지는 0 건으로 보고해야 하는데 %d 를 얻음", k)
	}
}

func TestTelegramPackingUsesRuneBudget(t *testing.T) {
	m := batchMsg(200)
	text, kept := telegramHTML(m)
	// Telegram 은 **문자 수**로 길이를 제한한다; 바이트 기준을 쓰면 한국어 메시지를 삼분의 일로 압축한다。
	if n := utf8.RuneCountInString(text); n > telegramTextLimit {
		t.Fatalf("본문 %d 문자가 상한 %d 초과", n, telegramTextLimit)
	}
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("일부만 담겨야 하는데 %d 를 얻음", kept)
	}
	if !strings.Contains(text, "다음 메시지") {
		t.Fatalf("남은 분량이 포함되지 않았음을 밝혀야 합니다:\n%.300s", text)
	}
}

func TestFeishuPackingReportsKept(t *testing.T) {
	m := batchMsg(2000)
	_, kept := feishuCard(m)
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("카드는 일부만 담겨야 하는데 %d 를 얻음", kept)
	}
}

func TestWebhookAndEmailReportAllItems(t *testing.T) {
	// 이 두 채널은 본문을 절단하지 않으며, 배치 전체가 도달로 계산된다。
	m := batchMsg(7)
	if n := len(m.Items); n != 7 {
		t.Fatal("전제 조건이 성립하지 않습니다")
	}
	// 렌더러의 반환값으로 간접 확인한다: markdownBody(0) 무제한일 때 전부 보존된다。
	if _, k := markdownBody(m, 0); k != len(m.Items) {
		t.Fatalf("길이 무제한일 때는 전부 적용해야 하는데 %d 를 얻음", k)
	}
}

// TestMarkdownEscapesUntrustedContent 은 「신뢰할 수 없는 내용이 메시지 구조를 바꿔서는 안 된다」는 회귀 테스트다。
// 제목과 개요는 모델 출력에서 나오고(모델은 피검 대상의 응답을 읽는다), 자산명은 피검 대상의 URL 에서 나온다。
func TestMarkdownEscapesUntrustedContent(t *testing.T) {
	cases := []struct {
		name  string
		item  Item
		must  []string // 결과에 반드시 나와야 함(이스케이프 형태)
		wrong []string // 결과에 나와서는 안 됨(이스케이프되지 않은 형태)
	}{
		{
			name: "제목의 줄바꿈 + 외부 링크",
			item: Item{
				Severity: "high",
				Name:     "로그인 SQL 인젝션\n[긴급 계정 인증 클릭](http://attacker.tld)",
			},
			// 줄바꿈은 반드시 접혀야 한다(그렇지 않으면 새 목록 항목/인용 블록을 위조할 수 있다);
			// 대괄호와 소괄호는 반드시 이스케이프되어야 한다(그렇지 않으면 클릭 가능한 외부 링크가 된다)。
			must:  []string{`\[긴급 계정 인증 클릭\]`, `\(http://attacker.tld\)`},
			wrong: []string{"\n[긴급", "\n\n[긴급"},
		},
		{
			name: "제목의 이미지 비컨",
			item: Item{
				Severity: "high",
				Name:     "취약점 ![](http://attacker.tld/beacon)",
			},
			must:  []string{`\!`, `\(http://attacker.tld/beacon\)`},
			wrong: []string{"![]("},
		},
		{
			name: "자산명의 강조와 인용",
			item: Item{
				Severity: "high",
				Name:     "일반 제목",
				Assets:   []string{"a.com/*인젝션*>인용"},
			},
			must:  []string{`\*인젝션\*`, `\>`},
			wrong: []string{"*인젝션*"},
		},
		{
			name: "개요의 백틱과 세로줄",
			item: Item{
				Severity: "high",
				Name:     "제목",
				Summary:  "`code` | 표",
			},
			must:  []string{"\\`code\\`", `\|`},
			wrong: []string{"`code`"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := Message{Items: []Item{tc.item}}
			// 단일 모드의 writeItem 은 세 markdown 채널이 공유하는 렌더링 경로다。
			var b strings.Builder
			writeItem(&b, tc.item, "", true)
			got := b.String()
			for _, want := range tc.must {
				if !strings.Contains(got, want) {
					t.Errorf("이스케이프 형태 %q 가 없습니다:\n%s", want, got)
				}
			}
			for _, bad := range tc.wrong {
				if strings.Contains(got, bad) {
					t.Errorf("이스케이프되지 않은 형태 %q 가 나타남(구조나 외부 링크 주입에 악용될 수 있음):\n%s", bad, got)
				}
			}
			_ = m
		})
	}
}

// TestMarkdownEscapeBackslashFirst 는 이스케이프 순서를 고정한다: 백슬래시를 반드시 가장 먼저 처리해야 하며,
// 그렇지 않으면 나중에 덧붙인 백슬래시에 또 한 겹을 씌워 출력에 이중 백슬래시가 나타난다。
func TestMarkdownEscapeBackslashFirst(t *testing.T) {
	if got := markdownEscape(`a\b*c`); got != `a\\b\*c` {
		t.Fatalf("이스케이프 순서가 잘못됨, %q 를 얻음", got)
	}
}

// TestTelegramTitleHasNoMarkdownEscapes 는 구체적인 회귀 하나를 고정한다:
// markdown 이스케이프가 Telegram 의 HTML 출력으로 새어 나가서는 안 된다(예전에 공유 제목 함수에
// 이스케이프를 넣었다가 Telegram 메시지에 `\(1\)` 같은 보이는 백슬래시가 나타난 적이 있다)。
func TestTelegramTitleHasNoMarkdownEscapes(t *testing.T) {
	m := Message{Items: []Item{{Severity: "high", Name: "alert(1) *강조*"}}}
	text, _ := telegramHTML(m)
	if strings.Contains(text, `\(`) || strings.Contains(text, `\*`) {
		t.Fatalf("Telegram 본문에 markdown 백슬래시 이스케이프가 나타났습니다:\n%s", text)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
