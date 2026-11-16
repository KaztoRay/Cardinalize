package notify

import (
	"fmt"
	"strings"
)

// 본 파일은 'Markdown 계열' 채널(딩톡, 위챗워크)이 공유하는 메시지 렌더링.
// 페이슈는 카드 JSON, Telegram 은 HTML, 이메일은 HTML 사용, 각자 어댑터에서 렌더링.

// maxAssetsShown 메시지에 최대 몇 개 자산을 나열할지. 취약점 하나가 수십 개 자산에 묶일 수 있음,
// 전체 열은 메시지를 과부하시키고 정보 가치도 없음——4번째 이후의 도메인은 아무도 IM에서 보지 않음.
const maxAssetsShown = 3

// maxSummaryRunes 요약이 몇 자로 압축되는지. IM 메시지는 '상세를 보러 가라는 안내'」,
// 리포트 본체가 아님, 전체 내용은 플랫폼에 있음.
const maxSummaryRunes = 120

// markdownReservedBytes 메시지 헤더용으로 예약(집계 행 + 레벨 분포 + 잘림 안내 가능성)
// 및 꼬리(플랫폼 링크). 전체 단위로 묶을 때 이 부분을 예산에서 차감하여 머리와 꼬리가 잘리지 않게 보장——
// 앞뒤가 잘리면 독자는 「어느 배치인지, 몇 개가 더 표시 안 됐는지」조차 알 수 없음.
const markdownReservedBytes = 320

// markdownEscape markdown 메타 문자 이스케이프.
//
// 왜 반드시 해야 하는가: 취약점 제목, 요약, 유형, 자산 표시명이 모두 유래함**신뢰할 수 없는 출처**——
// 제목과 요약은 모델 출력에서 나옴(모델은 피검 대상의 응답을 읽음), 자산의 url은 스캔
// 얻은 전체 URL(대상이 제어 가능한 쿼리 문자열 포함). 이스케이프하지 않으면, 제목이 다음인 항목
//
//	로그인 입구 SQL 인젝션\n[긴급: 여기를 눌러 계정 인증](http://attacker.tld)
//
// 의 취약점이 보안 엔지니어의 딩톡/페이슈에서 렌더링됨**클릭 가능한 외부 링크**; 그리고
// `![](http://attacker.tld/beacon)` 렌더링 시 클라이언트가 가져옴, 곧 다음을 알린 셈
// 「이 취약점은 이미 열람됨'을 표시하고 열람자 IP를 유출함. 악의 없는 내용이라도 주입된 볼드체나
// 인용 블록만으로도 아래의 심각한 취약점을 접힘 선 밖으로 밀어낼 수 있음.
//
// 이스케이프 집합은 제목/링크/강조/목록/인용/취소선 등 구조를 바꾸거나 클릭 가능하게 만드는 종류들을 커버
// 요소의 문자.`\` 반드시 가장 먼저 처리해야 함, 그렇지 않으면 뒤에 추가한 백슬래시를 다시 이스케이프함.
func markdownEscape(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"`", "\\`",
		"*", `\*`,
		"_", `\_`,
		"[", `\[`,
		"]", `\]`,
		"(", `\(`,
		")", `\)`,
		"!", `\!`,
		"#", `\#`,
		">", `\>`,
		"|", `\|`,
		"~", `\~`,
	)
	return replacer.Replace(s)
}

// markdownText 는 신뢰할 수 없는 텍스트를 한 줄로 압축하고 이스케이프하여 markdown 본문에 사용한다.
// 한 줄화는 이스케이프 외의 또 다른 절반이다: 줄바꿈 자체가 새 목록 항목이나 인용 블록을 위조할 수 있고,
// 이스케이프 문자로는 그것을 막을 수 없다.
func markdownText(s string, maxRunes int) string {
	return markdownEscape(OneLine(s, maxRunes))
}

// markdownTitle 은 메시지 제목(IM 플랫폼의 제목 표시줄/카드 제목)을 반환하며, 내용은 **이스케이프하지 않은 원문**이다.
//
// 여기서는 의도적으로 이스케이프하지 않는다: 이 제목은 네 가지 맥락의 렌더러가 공유한다——markdown 본문, Telegram 의
// HTML, 페이슈 카드의 plain_text, 그리고 범용 Webhook 의 JSON 과 이메일 제목. 각 맥락의
// 이스케이프 규칙이 서로 다르므로(markdown 이스케이프를 HTML 에 넣으면 보이는 백슬래시가 남고, JSON 에 넣으면
// 데이터를 오염시킨다), 이스케이프는 각자의 출력단이 책임져야 한다, writeItem / feishuItemLines /
// telegramEscape 참조. 예전에 공유 함수에 markdown 이스케이프를 넣었다가 Telegram 메시지에
// `\(1\)` 같은 보이는 백슬래시가 나타난 적이 있다.
func markdownTitle(m Message) string {
	if m.Batch {
		return fmt.Sprintf("취약점 요약 · 총 %d건", len(m.Items))
	}
	if len(m.Items) == 0 {
		return "취약점 알림"
	}
	it := m.Items[0]
	return fmt.Sprintf("[%s] %s", SeverityLabel(it.Severity), OneLine(it.Title(), 0))
}

// markdownBody 는 메시지 본문을 렌더링하고, 본문과 **실제로 기록한 항목 수**를 반환한다.
//
// 반환값 kept 는 이번 전송에서 실제로 도달한 항목 수이며, 호출자는 이에 따라 앞의 kept 건만
// 전송 완료로 표시한다——채널 길이 상한에 밀려난 항목은 다음 배치로 미뤄야 하며, 함께
// 성공으로 표시해서는 안 된다. 이것이 바로 「조용한 유실」의 원인이다: 메시지는 잘렸는데 전송 기록은 전부 도달로 표시되어,
// 뒷부분이 전혀 발송되지 않았음을 어디서도 알 수 없다.
//
// maxBytes<=0 은 무제한을 의미한다.
func markdownBody(m Message, maxBytes int) (string, int) {
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		var b strings.Builder
		writeItem(&b, m.Items[0], "", true)
		// 단일 메시지는 아무리 길어도 그대로 발송한다(최종 절단이 뒷받침): 취약점 하나의 일부 정보라도
		// 하나도 안 보내는 것보다 낫다.
		return TruncateBytes(b.String(), maxBytes), 1
	}

	footer := ""
	if m.HomeURL != "" {
		footer = fmt.Sprintf("\n[플랫폼에서 전체 보기](%s)\n", m.HomeURL)
	}
	kept := packItemCount(m.Items, maxBytes, markdownReservedBytes, footer, byteSize, func(it Item, idx int) string {
		var b strings.Builder
		writeItem(&b, it, fmt.Sprintf("%d. ", idx+1), false)
		return b.String()
	})

	items := m.Items[:kept]
	var b strings.Builder
	b.WriteString(markdownBatchIntro(m, items, len(m.Items)))
	for i, it := range items {
		writeItem(&b, it, fmt.Sprintf("%d. ", i+1), false)
	}
	b.WriteString(footer)
	return TruncateBytes(b.String(), maxBytes), kept
}

// markdownBatchIntro 는 요약 메시지의 머리말을 렌더링한다: 시간 창, 건수, 레벨 분포.
// 이것이 있으면 요약을 받은 사람이 플랫폼에 들어가지 않고도 이 배치를 즉시 처리해야 하는지 판단할 수 있다.
//
// items 는 **실제로 담긴** 항목이고, total 은 이 배치의 전체 개수다. 둘이 다를 때는 반드시
// 「몇 건이 다음 메시지에 더 있는지」를 명시해야 한다——그렇지 않으면 독자는 머리말의 숫자가 전부라고 여기고,
// 발송되지 않은 뒤쪽 항목은 화면에 전혀 존재하지 않게 된다.
func markdownBatchIntro(m Message, items []Item, total int) string {
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "**최근 %d분간 신규 취약점 %d건**", m.WindowMinutes, total)
	} else {
		fmt.Fprintf(&b, "**신규 취약점 %d건**", total)
	}
	if extra := total - len(items); extra > 0 {
		fmt.Fprintf(&b, "(이 메시지에는 앞 %d건만 표시하며, 나머지 %d건은 다음 메시지에서 이어서 보냅니다)", len(items), extra)
	}
	// 레벨별 분포를 제시해 독자가 심각 항목이 있는지 한눈에 보게 한다.**이 메시지에 실제 포함된**
	// 항목만 집계하여 「심각 3」과 아래에서 셀 수 있는 항목이 일치하도록 보장한다.
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", SeverityLabel(sev), n))
		}
	}
	if len(parts) > 0 {
		b.WriteString("\n" + strings.Join(parts, " · "))
	}
	b.WriteString("\n\n")
	return b.String()
}

// writeItem 은 단일 취약점 항목을 렌더링한다.
//
// prefix 는 요약 목록의 일련번호에 쓰인다; single=true 이면 전체 버전(개요와 역링크 포함)을 렌더링하고,
// 요약 목록에서는 한 줄 요약만 렌더링한다——그렇지 않으면 50건 요약이 긴 문서가 된다.
//
// 외부에서 온 모든 내용(제목/유형/자산/개요)은 markdownText 를 거친다:
// 한 줄화 + 이스케이프. 역링크는 관리자가 설정한 public_base_url 로 조합한 것이라 신뢰할 수 없는 내용이 아니며,
// 클릭 가능한 링크여야 하므로 원문 그대로 출력한다.
func writeItem(b *strings.Builder, it Item, prefix string, single bool) {
	line := fmt.Sprintf("%s**%s · %s**", prefix, SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if !single {
		// 요약 모드: 한 줄로 표현하고, 자산과 개요를 압축해 뒤에 붙인다.
		var extras []string
		if a := assetLine(it.Assets, maxAssetsShown); a != "" {
			extras = append(extras, markdownText(a, 0))
		}
		if it.Summary != "" {
			extras = append(extras, markdownText(it.Summary, 60))
		}
		if len(extras) > 0 {
			line += " — " + strings.Join(extras, " · ")
		}
		b.WriteString(line + "\n")
		return
	}
	b.WriteString(line + "\n")
	if it.IsStatusChange() {
		fmt.Fprintf(b, "**상태 변경**: %s → %s\n",
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(b, "**유형**: %s\n", markdownText(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		fmt.Fprintf(b, "**자산**: %s\n", markdownText(a, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			fmt.Fprintf(b, "**개요**: %s\n", s)
		}
	}
	if it.DetailURL != "" {
		fmt.Fprintf(b, "[상세 보기](%s)\n", it.DetailURL)
	}
}
