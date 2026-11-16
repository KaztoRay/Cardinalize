package notify

import (
	"strings"
	"unicode/utf8"
)

const ellipsis = "…"

// TruncateBytes s를 max 바이트 이하로 자르되, 결과가 유효한 UTF-8이고 문자가 잘리지 않도록 보장.
//
// 왜 문자 경계로 잘라야 하는가: WeCom 그룹 봇의 markdown에는 4096 **바이트**하드 상한(~이 아님
// 문자 수), 그런데 한자 한 글자는 3바이트. 바이트로 바로 자르면 한 글자가 반으로 쪼개져 비정상 ...을 생성
// UTF-8——플랫폼 측에서 전체를 거부하거나 깨진 사각형으로 표시함. 여기서는 먼저 예산 위치에서
// 가장 가까운 rune 시작 바이트로 역행(utf8.RuneStart 로 연속 바이트 판정 0b10xxxxxx).
//
// max<=0 제한 없음을 의미. 자른 뒤 말줄임표 추가, 단 max 가 말줄임표도 못 담을 만큼 작은 경우 제외.
func TruncateBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	budget := max - len(ellipsis)
	suffix := ellipsis
	if budget < 0 {
		// max 말줄임표보다 짧음: 말줄임표를 포기하고 순수 절단, 결과가 오히려 초과되는 것을 방지 max.
		budget = max
		suffix = ""
	}
	cut := budget
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// OneLine 여러 줄 텍스트를 한 줄로 압축: 모든 공백을 접고 문자 수 기준으로 자름.
// IM 메시지의 제목 행에 사용——요약에는 줄바꿈이 자주 있어, 표/제목에 그대로 넣으면 레이아웃이 깨짐.
// max<=0 길이 제한 없음을 의미.
func OneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	return TruncateRunes(s, max)
}

// TruncateRunes s 를 max 글자(바이트 아님) 이하로 잘라냄, 초과 시 말줄임표 추가.
// max<=0 제한 없음을 의미.
//
// TruncateBytes 와의 차이는 플랫폼 기준: 위챗워크는 바이트로 길이 제한, Telegram 은 문자 수로 길이 제한.
// 기준 단위를 잘못 쓰면 오류는 안 나고 메시지만 예상보다 훨씬 짧게 잘림(중국어 1자 = 3 바이트,
// 바이트로 4096 자르면 약 1365자만 남음), 그래서 두 함수 모두 보존하고 채널별로 선택 사용해야 함.
func TruncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 1 {
		return string(runes[:max])
	}
	return string(runes[:max-1]) + ellipsis
}

// TruncateHTML 문자 수 기준으로 HTML 조각을 자르되 잘린 태그가 생기지 않도록 보장.
//
// HTML에 직접 문자 절단을 하면 잘려 나오는 것 `<a href="htt` 이런 불완전한 태그는 플랫폼 파서가 둘 중 하나로
// 오류로 전체를 거부하거나, 뒤따르는 본문을 속성값으로 삼켜버림. 여기서의 방식은: 먼저 문자 단위로 자름,
// 끝부분에 닫히지 않은 것이 있는지 다시 확인 `<`, 있으면 그 앞으로 물러남.
//
// 태그 균형 맞춤(보완) 안 함 </b> 같은 것): Telegram의 HTML 파서는 닫히지 않은 태그를 자동으로 닫음,
// 직접 균형을 맞추려면 속성 내 따옴표, 주석, 자가 닫힘 태그를 처리해야 하는데 복잡도 대비 이득이 맞지 않음.
func TruncateHTML(s string, max int) string {
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	cut := TruncateRunes(s, max)
	// 말미가 다음인 경우 `<` 로 시작하는 조각(마지막 출현 `<` 이후 없음 `>`), 되돌림 `<` 이전.
	if lt := strings.LastIndex(cut, "<"); lt >= 0 && !strings.Contains(cut[lt:], ">") {
		cut = cut[:lt]
	}
	// 끝이 잘린 HTML 엔티티인 경우(예 `&amp;` 다음으로 잘림 `&amp`), 마찬가지로 되돌려야 함.
	// 엔티티 조각이 엔티티만 인식하는 파서에서 유발할 수 있는 것**전체 메시지**거부됨——한 항목이 초과
	// 길이 상한의 요약 메시지는 원래 흔하므로, 이를 위해 통지 전체를 버릴 가치는 없음.
	if amp := strings.LastIndex(cut, "&"); amp >= 0 && !strings.Contains(cut[amp:], ";") {
		cut = cut[:amp]
	}
	return cut
}

// packItemCount 예산 내에서 가능한 양 계산**전체**몇 건을 넣을지, 요약 메시지가 건 단위로 패키징하도록 제공.
//
// 왜 한 항목 단위로 하고 전체를 렌더링한 뒤 자르지 않는가: 자르면 후반부 항목이 통째로 사라짐,
// 그런데 그것들의 전송 기록은 여전히 전송 완료로 표시됨——메시지에서도 보이지 않고, 전송 이력에서도 보이지 않음,
// 취약점이 그렇게 사라짐. 전체 단위로 묶은 후 담기지 않는 항목은 DB에 남아 다음 배치가 됨,
// 호출자가 얻는 kept 가 이 메시지가 실제로 전달된 항목 수.
//
// 파라미터: maxSize<=0 무제한을 의미; reserve 는 메시지 헤더/푸터용 예약량;
// size 계량 담당(플랫폼마다 기준 다름: 위챗워크/딩톡은 바이트, Telegram 은 문자 수——
// 기준을 잘못 쓰면 에러는 안 나지만 중국어 메시지가 상한보다 훨씬 작게 압축됨);
// render idx번째 항목을 실제 텍스트로 렌더링——길이는 내용에 따라 달라지므로 추정에 의존할 수 없음.
//
// 최소 1을 반환(항목이 남아 있는 한). 단일 항목이 극단적으로 길어도 이 하나는 보내며, 호출자의
// 최종 절단 폴백, 그렇지 않으면 초장문 취약점 하나가 전체 배치를 제자리에 영구히 막음.
func packItemCount(items []Item, maxSize, reserve int, footer string, size func(string) int, render func(Item, int) string) int {
	if maxSize <= 0 {
		return len(items)
	}
	budget := maxSize - reserve - size(footer)
	if budget < 0 {
		budget = 0
	}
	used := 0
	for i, it := range items {
		used += size(render(it, i))
		if used > budget && i > 0 {
			return i
		}
	}
	return len(items)
}

// byteSize / runeSize packItemCount 의 두 가지 계측 기준, 명명하여 호출부의
// 노출된 func(s string) int 클로저가 나타남, 아니면 어느 기준을 쓰는지 한눈에 파악하기 어려움.
func byteSize(s string) int { return len(s) }
func runeSize(s string) int { return utf8.RuneCountInString(s) }

// assetLine 자산 목록을 한 줄 표시 텍스트로 렌더링, limit 개 초과 시 나머지 생략하고 총 개수 표기.
// 한 취약점이 수십 개 자산을 앵커링할 수 있음, 전부 나열하면 메시지가 넘침.
func assetLine(assets []string, limit int) string {
	if len(assets) == 0 {
		return ""
	}
	if limit <= 0 || len(assets) <= limit {
		return strings.Join(assets, ", ")
	}
	return strings.Join(assets[:limit], ", ") + " 등 " + itoa(len(assets)) + "개"
}

// itoa strconv.Itoa의 짧은 별칭으로, 표시 텍스트 조합에만 사용하여 곳곳에서 피함 import strconv.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
