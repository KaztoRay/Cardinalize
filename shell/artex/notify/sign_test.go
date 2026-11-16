package notify

import (
	"net/url"
	"testing"
	"time"
)

// 서명 기준값은 OpenSSL 로 독립 산출한 것으로, 본 패키지 자체 구현으로 생성한 것이 아니다——
// 그렇지 않으면 「코드가 안 바뀜」만 증명할 뿐, 「알고리즘이 맞음」은 증명하지 못한다.
//
//	TS=1700000000000, SECRET=SECtest123
//	DingTalk: printf '%s\n%s' "$TS" "$SECRET" | openssl dgst -sha256 -hmac "$SECRET" -binary | openssl base64 -A
//	      -> w3RMHXzixTMdzr8OHJUmVLS4IoPJVdu+Ut1LE48MePE=
//	Feishu: printf '' | openssl dgst -sha256 -hmac "$(printf '%s\n%s' "$TS" "$SECRET")" -binary | openssl base64 -A
//	      -> Hd4xFWQU6R6ad4nzy4ETIznzlqebqH7xcTFVmONTudo=
const (
	signTestTSMillis = int64(1700000000000)
	signTestSecret   = "SECtest123"
	dingTalkExpected = "w3RMHXzixTMdzr8OHJUmVLS4IoPJVdu+Ut1LE48MePE="
	feishuExpected   = "Hd4xFWQU6R6ad4nzy4ETIznzlqebqH7xcTFVmONTudo="
)

func TestDingTalkSignMatchesReference(t *testing.T) {
	got, err := dingTalkSignedURL("https://oapi.dingtalk.com/robot/send?access_token=tok", signTestSecret, time.UnixMilli(signTestTSMillis))
	if err != nil {
		t.Fatalf("서명 실패: %v", err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("산출 주소를 파싱할 수 없음: %v", err)
	}
	q := u.Query()
	if q.Get("sign") != dingTalkExpected {
		t.Errorf("서명 불일치\n기대 %s\n실제 %s", dingTalkExpected, q.Get("sign"))
	}
	if q.Get("timestamp") != "1700000000000" {
		t.Errorf("타임스탬프는 밀리초이며 원본 그대로 포함되어야 함, 실제 %q", q.Get("timestamp"))
	}
	// 기존 query 파라미터(access_token)는 서명에 덮어쓰이면 안 된다.
	if q.Get("access_token") != "tok" {
		t.Errorf("기존 query 파라미터 누락, 실제 %q", q.Get("access_token"))
	}
}

func TestFeishuSignMatchesReference(t *testing.T) {
	got := feishuSign("1700000000000", signTestSecret)
	if got != feishuExpected {
		t.Errorf("서명 불일치\n기대 %s\n실제 %s", feishuExpected, got)
	}
}

// TestSignAlgorithmsDiffer 양사의 알고리즘 차이를 고정한다. 둘은 서로 상대의 파라미터 순서라서
// (DingTalk key=secret, Feishu key=서명 대상 문자열), 한쪽을 다른 쪽에서 베끼면 반드시 검증 실패하며,
// 이 케이스는 향후 리팩터링에서 둘을 같은 함수로 합치지 않도록 보장한다.
func TestSignAlgorithmsDiffer(t *testing.T) {
	ts := "1700000000000"
	dingURL, err := dingTalkSignedURL("https://example.com/hook", signTestSecret, time.UnixMilli(signTestTSMillis))
	if err != nil {
		t.Fatal(err)
	}
	dq, _ := url.Parse(dingURL)
	if dq.Query().Get("sign") == feishuSign(ts, signTestSecret) {
		t.Fatal("DingTalk 와 Feishu 서명이 동일함, 즉 둘 중 한쪽의 알고리즘 구현이 틀림")
	}
}

func TestDingTalkNoSecretLeavesURLUntouched(t *testing.T) {
	// 서명 미설정 봇: timestamp/sign 파라미터를 함부로 추가하면 안 된다.
	const hook = "https://oapi.dingtalk.com/robot/send?access_token=tok"
	got, err := dingTalkSignedURL(hook, "", time.UnixMilli(signTestTSMillis))
	if err != nil {
		t.Fatal(err)
	}
	if got != hook {
		t.Fatalf("secret 미설정 시 주소를 변경하면 안 됨, 실제 %q", got)
	}
}

func TestValidateHTTPURL(t *testing.T) {
	ok := []string{"https://example.com/hook", "http://10.0.0.1:8080/x?y=1"}
	for _, s := range ok {
		if err := validateHTTPURL(s); err != nil {
			t.Errorf("%q 는 허용되어야 함: %v", s, err)
		}
	}
	// file:// 같은 것은 통과시키면 안 됨——http.Client 의 처리가 예상 범위를 벗어난다.
	bad := []string{"", "file:///etc/passwd", "ftp://example.com", "https://", "gopher://x"}
	for _, s := range bad {
		if err := validateHTTPURL(s); err == nil {
			t.Errorf("%q 는 거부되어야 함", s)
		}
	}
}
