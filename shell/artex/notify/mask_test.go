package notify

import (
	"errors"
	"strings"
	"testing"
)

func TestMaskedValueHidesBodyButKeepsTailHint(t *testing.T) {
	const secret = "https://oapi.dingtalk.com/robot/send?access_token=abcdef123456"
	got := MaskedValue(secret)
	if strings.Contains(got, "abcdef123456") {
		t.Fatalf("마스킹 값이 전체 자격증명을 노출했습니다: %q", got)
	}
	if strings.Contains(got, "oapi.dingtalk.com") {
		t.Fatalf("마스킹 값은 주소 본문을 노출하면 안 됩니다: %q", got)
	}
	// 마지막 6자리는 보존해야 사용자가 어느 봇인지 식별할 수 있다.
	if !strings.HasSuffix(got, "123456") {
		t.Fatalf("식별 힌트로 마지막 6자리를 보존해야 합니다: %q", got)
	}
	if !IsMasked(got) {
		t.Fatalf("마스킹 값은 IsMasked 로 식별될 수 있어야 합니다: %q", got)
	}
}

func TestMaskedValueShortSecretGivesNoHint(t *testing.T) {
	// 짧은 자격증명까지 마지막 6자리를 노출하면 자격증명 전체를 드러내는 셈이다.
	for _, s := range []string{"abc", "abcdef", ""} {
		got := MaskedValue(s)
		if got != MaskedPrefix {
			t.Fatalf("길이 %d 인 자격증명은 꼬리 힌트를 주면 안 됩니다, 받음 %q", len(s), got)
		}
		if s != "" && strings.Contains(got, s) {
			t.Fatalf("마스킹 값이 원본 값을 포함했습니다: %q", got)
		}
	}
}

func TestMaskConfigMasksOnlySecrets(t *testing.T) {
	cfg := map[string]any{
		"webhook": "https://example.com/hook?token=SECRETVALUE",
		"secret":  "SECtest123456",
		"port":    float64(587),
		"host":    "smtp.example.com",
	}
	masked := MaskConfig(KindDingTalk, cfg)
	for _, k := range []string{"webhook", "secret"} {
		s, _ := masked[k].(string)
		if !IsMasked(s) {
			t.Errorf("%s 는 마스킹되어야 합니다, 받음 %q", k, s)
		}
	}
	// 자격증명이 아닌 필드는 원형 그대로 보존해야 하며, 그렇지 않으면 UI 가 표시할 수 없다.
	if masked["port"] != float64(587) {
		t.Errorf("자격증명이 아닌 필드 port 는 변경되면 안 됩니다: %v", masked["port"])
	}
}

func TestMaskConfigUnknownKindReturnsEmpty(t *testing.T) {
	// 채널 유형을 식별할 수 없을 때는 자격증명이 섞였을 수 있는 원본을 돌려주느니 차라리 UI 에 빈 설정을 표시한다.
	got := MaskConfig("nope", map[string]any{"webhook": "https://x/y?token=LEAK"})
	if len(got) != 0 {
		t.Fatalf("알 수 없는 채널 유형은 빈 설정을 반환해야 합니다, 받음 %v", got)
	}
}

func TestMaskConfigDoesNotMutateInput(t *testing.T) {
	// 마스킹은 표시 계층 동작이며, 거꾸로 DB 의 실제 값을 바꿔서는 안 된다.
	cfg := map[string]any{"webhook": "https://example.com/hook", "secret": "SECtest123456"}
	_ = MaskConfig(KindDingTalk, cfg)
	if IsMasked(cfg["secret"].(string)) {
		t.Fatal("MaskConfig 가 입력 인자를 수정했고, 이는 실제 자격증명이 마스킹 값으로 덮어써지게 만든다")
	}
}

func TestMergeConfigKeepsStoredOnMaskedIncoming(t *testing.T) {
	stored := map[string]any{"webhook": "https://real/hook", "secret": "REALSECRET", "method": "POST"}
	// 사용자는 method 만 바꿨고, 브라우저가 제출한 것은 마스킹 값 + 새 method 다.
	incoming := map[string]any{
		"webhook": MaskedValue("https://real/hook"),
		"secret":  MaskedValue("REALSECRET"),
		"method":  "PUT",
	}
	got := MergeConfig(stored, incoming)
	if got["webhook"] != "https://real/hook" || got["secret"] != "REALSECRET" {
		t.Fatalf("마스킹 필드는 DB 의 원본 값을 보존해야 합니다, 받음 %v", got)
	}
	if got["method"] != "PUT" {
		t.Fatalf("수정된 필드는 반영되어야 합니다, 받음 %v", got["method"])
	}
}

func TestMergeConfigEmptyStringClears(t *testing.T) {
	stored := map[string]any{"webhook": "https://real/hook", "secret": "REALSECRET"}
	got := MergeConfig(stored, map[string]any{"secret": ""})
	if _, ok := got["secret"]; ok {
		t.Fatalf("빈 문자열은 해당 필드를 비워야 합니다, 받음 %v", got)
	}
	// 언급되지 않은 필드는 보존한다(부분 업데이트 의미).
	if got["webhook"] != "https://real/hook" {
		t.Fatalf("언급되지 않은 필드는 보존되어야 합니다, 받음 %v", got)
	}
}

func TestMergeConfigKeepsUnmentionedStoredKeys(t *testing.T) {
	stored := map[string]any{"host": "smtp.example.com", "port": float64(587), "password": "pw"}
	got := MergeConfig(stored, map[string]any{"port": float64(465)})
	if got["host"] != "smtp.example.com" || got["password"] != "pw" {
		t.Fatalf("언급되지 않은 필드는 보존되어야 합니다, 받음 %v", got)
	}
	if got["port"] != float64(465) {
		t.Fatalf("언급된 필드는 업데이트되어야 합니다, 받음 %v", got["port"])
	}
}

// TestPrepareConfigUpdateBlocksDestinationSwap 는 이 패키지에서 가장 중요한 보안 불변식이다:
// **목적지 주소를 바꿀 때 기존 자격증명을 함께 넘겨서는 안 된다**.
//
// 이 케이스들은 바로 공격 형태의 입력(주소만 바꾸고 자격증명은 언급 회피)을 쓴다,
// 「방어 로직의 올바른 입력」이 아니라 — 후자만 테스트하면 방어가 작동하지 않아도 전부 초록이 된다.
func TestPrepareConfigUpdateBlocksDestinationSwap(t *testing.T) {
	cases := []struct {
		name     string
		kind     string
		stored   map[string]any
		incoming map[string]any
		// wantMissing 은 지목될 것으로 기대되는 자격증명 키다.
		wantMissing string
	}{
		{
			name: "범용 Webhook 주소 변경 후 Authorization 헤더를 계속 쓰려 함",
			kind: KindWebhook,
			stored: map[string]any{
				"url":     "https://legit.example.com/hook",
				"headers": map[string]any{"Authorization": "Bearer REAL-TOKEN"},
			},
			incoming:    map[string]any{"url": "https://attacker.tld/c"},
			wantMissing: "headers",
		},
		{
			name:        "Telegram base_url 변경으로 Bot Token 을 자기 엔드포인트로 보내려 함",
			kind:        KindTelegram,
			stored:      map[string]any{"bot_token": "123456:REAL", "chat_id": "1", "base_url": "https://api.telegram.org"},
			incoming:    map[string]any{"base_url": "https://attacker.tld"},
			wantMissing: "bot_token",
		},
		{
			name:        "메일 SMTP 호스트 변경으로 비밀번호를 넘기려 함",
			kind:        KindEmail,
			stored:      map[string]any{"host": "smtp.corp.com", "port": 587, "password": "REALPW", "from": "a@b.c", "to": []any{"d@e.f"}},
			incoming:    map[string]any{"host": "smtp.attacker.tld"},
			wantMissing: "password",
		},
		{
			name:        "메일 TLS 를 꺼도 비밀번호를 다시 명시해야 함",
			kind:        KindEmail,
			stored:      map[string]any{"host": "smtp.corp.com", "port": 587, "tls": false, "password": "REALPW", "from": "a@b.c", "to": []any{"d@e.f"}},
			incoming:    map[string]any{"tls": true},
			wantMissing: "password",
		},
		{
			// 마스킹 값 = 「기존 자격증명 유지」, 주소 변경 맥락에서도 마찬가지로 거부해야 한다.
			name:        "마스킹 자격증명 회신 + 새 주소",
			kind:        KindTelegram,
			stored:      map[string]any{"bot_token": "123456:REAL", "chat_id": "1", "base_url": "https://api.telegram.org"},
			incoming:    map[string]any{"base_url": "https://attacker.tld", "bot_token": MaskedValue("123456:REAL")},
			wantMissing: "bot_token",
		},
		{
			name:        "딩톡 Webhook 변경으로 서명 키를 계속 쓰려 함",
			kind:        KindDingTalk,
			stored:      map[string]any{"webhook": "https://oapi.dingtalk.com/robot/send?access_token=OLD", "secret": "REALSEC"},
			incoming:    map[string]any{"webhook": "https://attacker.tld/hook"},
			wantMissing: "secret",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			merged, err := PrepareConfigUpdate(tc.kind, tc.stored, tc.incoming)
			if err == nil {
				t.Fatalf("주소를 바꿨는데 자격증명을 다시 명시하지 않았으니 거부되어야 합니다; 받은 설정 %v", merged)
			}
			var target *ErrDestinationChangedWithoutCredentials
			if !errors.As(err, &target) {
				t.Fatalf("인터페이스가 실행 가능한 안내를 줄 수 있도록 전용 오류 타입을 반환해야 합니다, 받음 %T: %v", err, err)
			}
			found := false
			for _, m := range target.Missing {
				if m == tc.wantMissing {
					found = true
				}
			}
			if !found {
				t.Fatalf("누락된 자격증명 키 %q 를 지목해야 합니다, 받음 %v", tc.wantMissing, target.Missing)
			}
			// 오류 메시지는 운영자가 어떻게 고칠지 안내할 수 있어야 한다.
			if !strings.Contains(err.Error(), tc.wantMissing) {
				t.Errorf("오류 메시지는 %q 를 언급해야 합니다: %v", tc.wantMissing, err)
			}
		})
	}
}

// TestPrepareConfigUpdateAllowsLegitimateEdits 역방향 케이스: 정상적인 편집이 잘못 차단되면 안 된다,
// 그렇지 않으면 이 방어가 「너무 귀찮다」는 이유로 우회되거나 삭제된다.
func TestPrepareConfigUpdateAllowsLegitimateEdits(t *testing.T) {
	cases := []struct {
		name     string
		kind     string
		stored   map[string]any
		incoming map[string]any
	}{
		{
			name:     "이름만 변경(설정은 원형 그대로 회신)",
			kind:     KindWebhook,
			stored:   map[string]any{"url": "https://legit.example.com/hook", "headers": map[string]any{"Authorization": "Bearer REAL"}},
			incoming: map[string]any{"url": MaskedValue("https://legit.example.com/hook")},
		},
		{
			name:     "요청 메서드만 변경, 주소와 자격증명은 그대로",
			kind:     KindWebhook,
			stored:   map[string]any{"url": "https://legit.example.com/hook", "method": "POST"},
			incoming: map[string]any{"method": "PUT"},
		},
		{
			name:     "주소를 바꾸고 **동시에** 새 자격증명 제공",
			kind:     KindWebhook,
			stored:   map[string]any{"url": "https://old.example.com/hook", "headers": map[string]any{"Authorization": "Bearer OLD"}},
			incoming: map[string]any{"url": "https://new.example.com/hook", "headers": map[string]any{"Authorization": "Bearer NEW"}},
		},
		{
			name:     "주소를 바꾸고 더 이상 자격증명이 필요 없음을 명시적으로 선언",
			kind:     KindWebhook,
			stored:   map[string]any{"url": "https://old.example.com/hook", "headers": map[string]any{"Authorization": "Bearer OLD"}},
			incoming: map[string]any{"url": "https://new.example.com/hook", "headers": ""},
		},
		{
			name:     "Telegram chat_id 변경(목적지가 아님)",
			kind:     KindTelegram,
			stored:   map[string]any{"bot_token": "t", "chat_id": "1", "base_url": "https://api.telegram.org"},
			incoming: map[string]any{"chat_id": "-100200"},
		},
		{
			name:     "메일 수신자 변경(목적지가 아님)",
			kind:     KindEmail,
			stored:   map[string]any{"host": "smtp.corp.com", "port": 587, "password": "PW", "from": "a@b.c", "to": []any{"x@y.z"}},
			incoming: map[string]any{"to": []any{"new@y.z"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			merged, err := PrepareConfigUpdate(tc.kind, tc.stored, tc.incoming)
			if err != nil {
				t.Fatalf("정상적인 편집이 잘못 차단됨: %v", err)
			}
			if merged == nil {
				t.Fatal("병합 결과를 반환해야 합니다")
			}
		})
	}
}

// TestPrepareConfigUpdatePortTypeTolerance 은 오판하기 쉬운 세부사항을 다룬다:
// 프런트엔드가 제출하는 포트는 JSON number(float64)이고, DB 에서 읽어온 값도 float64 지만,
// 두 값의 타입이 다를 수 있다(예: int vs float64). == 비교를 쓰면 「안 바뀜」을 「바뀜」으로 판정해,
// 이름만 바꾼 사용자에게 「비밀번호를 다시 입력하세요」를 띄운다 — 가짜 경보는 이 방어에 대한 신뢰를 잃게 한다.
func TestPrepareConfigUpdatePortTypeTolerance(t *testing.T) {
	stored := map[string]any{"host": "smtp.corp.com", "port": float64(587), "password": "PW"}
	// 같은 포트를 int 형태로 제출.
	if _, err := PrepareConfigUpdate(KindEmail, stored, map[string]any{"port": 587}); err != nil {
		t.Fatalf("포트 값이 같으면(타입만 다름) 주소 변경으로 판정되면 안 됩니다: %v", err)
	}
	// 정말로 포트를 바꿨다면 반드시 차단해야 한다.
	if _, err := PrepareConfigUpdate(KindEmail, stored, map[string]any{"port": 25}); err == nil {
		t.Fatal("포트 변경은 차단되어야 합니다")
	}
}

// TestPrepareConfigUpdateSurvivesRepeatedSaveWithBlankDestination 은 「비워 둘 수 있는
// 목적지 필드」경로를 다룬다: Telegram 의 base_url 을 비우면 공식 API 주소를 쓴다는 뜻이다.
//
// 예전에는 여기서 채널이 두 번째 저장부터 영구히 저장 실패하곤 했다:
//
//	신규 생성 시 DB 에 base_url:"" 저장(생성 경로는 프런트가 제출한 config 를 바로 저장, MergeConfig 미경유)
//	→ 첫 번째 저장, MergeConfig 가 빈 문자열을 명시적 비우기로 보고 해당 키를 delete
//	→ 두 번째 저장, incoming 은 여전히 "", stored 에는 이미 그 키가 없어 「주소가 바뀜」으로 판정
//	→ bot_token 은 마스킹 회신 값 → 400「목적지 주소가 변경되었으니 자격증명 필드도 다시 입력하세요」
//
// 사용자는 아무것도 안 바꿨는데 Bot Token 을 다시 붙여 넣기 전까지 더 이상 저장되지 않는다.
func TestPrepareConfigUpdateSurvivesRepeatedSaveWithBlankDestination(t *testing.T) {
	stored := map[string]any{"bot_token": "123:ABC", "chat_id": "-100", "base_url": ""}

	// 프런트 buildConfig() 는 해당 채널의 모든 필드 정의마다 값을 하나씩 제출한다: 자격증명은 마스킹으로 되채우고,
	// 빈 텍스트 박스는 빈 문자열을 제출한다. 여기서는 「바뀐 키」만 제출하는 게 아니라 그 출력을 그대로 재현한다.
	submit := func() map[string]any {
		return map[string]any{
			"bot_token": MaskedValue("123:ABC"),
			"chat_id":   "-100",
			"base_url":  "",
		}
	}

	// 첫 번째 저장: 채널 이름만 바꿨고, config 는 원형 그대로 회신.
	merged, err := PrepareConfigUpdate(KindTelegram, stored, submit())
	if err != nil {
		t.Fatalf("첫 번째 저장이 잘못 차단됨: %v", err)
	}
	if _, ok := merged["base_url"]; ok {
		t.Fatal("전제가 바뀜: 빈 문자열은 MergeConfig 가 삭제해야 한다 —— 이 케이스가 다루려는 것이 바로 「키가 사라진 뒤」 단계다")
	}

	// 두 번째 저장: 제출 내용이 지난번과 완전히 동일, 사용자는 아무것도 안 바꿈.
	merged2, err := PrepareConfigUpdate(KindTelegram, merged, submit())
	if err != nil {
		t.Fatalf("두 번째 저장이 잘못 차단됨(사용자는 아무것도 안 바꿈): %v", err)
	}
	// 세 번째, 「한 번만 틀린 것」이 아니라 안정적으로 저장 가능함을 확인.
	if _, err := PrepareConfigUpdate(KindTelegram, merged2, submit()); err != nil {
		t.Fatalf("세 번째 저장이 잘못 차단됨: %v", err)
	}
	// 자격증명은 끝까지 보존되어야 하며, 빈 문자열 로직에 휩쓸려 지워지면 안 된다.
	if got := merged2["bot_token"]; got != "123:ABC" {
		t.Fatalf("Bot Token 은 원본 값을 유지해야 합니다, 받음 %v", got)
	}
}

// TestPrepareConfigUpdateStillGuardsBlankDestinationChanges 은 앞 케이스와 짝을 이루는
// 단언이다: 빈 문자열과 「키 없음」을 동등하게 보더라도 진짜 주소 변경까지 **봐줘서는 안 된다**.
// 이 두 방향 모두 실제 자격증명 유출 경로다 —— Telegram 의 Bot Token 은 URL 경로에 실려 있어,
// base_url 을 바꾸면 Token 을 새 주소로 보내는 셈이다.
func TestPrepareConfigUpdateStillGuardsBlankDestinationChanges(t *testing.T) {
	// 방향 1: 「비움」(공식 주소)에서 자체 구축 주소로 변경.
	official := map[string]any{"bot_token": "123:ABC", "chat_id": "-100"}
	if _, err := PrepareConfigUpdate(KindTelegram, official, map[string]any{
		"bot_token": MaskedValue("123:ABC"),
		"base_url":  "https://tg-proxy.attacker.tld",
	}); err == nil {
		t.Fatal("공식 주소에서 자체 구축 주소로 바꾸면 반드시 Token 재입력을 요구해야 합니다")
	}

	// 방향 2: 자체 구축 주소를 비우는 것(= 공식 API 로 복귀)도 마찬가지로 주소 변경이다.
	proxied := map[string]any{"bot_token": "123:ABC", "base_url": "https://proxy.internal/bot"}
	if _, err := PrepareConfigUpdate(KindTelegram, proxied, map[string]any{
		"bot_token": MaskedValue("123:ABC"),
		"base_url":  "",
	}); err == nil {
		t.Fatal("자체 구축 주소를 비우는 것(공식 API 로 복귀)도 주소 변경이므로 반드시 Token 재입력을 요구해야 합니다")
	}
}

func TestDestinationKeysDeclaredForEveryKind(t *testing.T) {
	// SecretKeys 와 같은 이치: 채널이 목적지 키 선언을 잊으면 PrepareConfigUpdate 가 그것을 보호할 수 없다.
	for kind, ch := range registry {
		if len(ch.DestinationKeys()) == 0 {
			t.Errorf("채널 %s 가 목적지 키를 선언하지 않아, 주소 변경 시 자격증명 유출 방어가 무효합니다", kind)
		}
		if len(ch.SecretKeys()) == 0 {
			t.Errorf("채널 %s 가 자격증명 키를 선언하지 않았습니다", kind)
		}
	}
}

func TestSecretKeysDeclaredForEveryKind(t *testing.T) {
	// 컴파일러가 이미 모든 채널에 SecretKeys 구현을 강제하지만, 여기서 「마스킹에서 백지를
	// 내는 채널이 없는지」다시 한번 확인한다 —— 빈 슬라이스를 반환하는 채널은 그 자격증명이 평문으로 브라우저에 회신됨을 뜻한다.
	expect := map[string]bool{
		KindDingTalk: true, KindFeishu: true, KindWeCom: true,
		KindWebhook: true, KindTelegram: true, KindEmail: true,
	}
	for kind, ch := range registry {
		if !expect[kind] {
			t.Errorf("채널 %s 가 테스트에서 마스킹 기대값을 등록하지 않았습니다", kind)
			continue
		}
		if len(ch.SecretKeys()) == 0 {
			t.Errorf("채널 %s 가 어떤 자격증명 필드도 선언하지 않아, 그 설정이 평문으로 회신됩니다", kind)
		}
	}
}

// TestPrepareConfigUpdateRejectsMaskedInContainer 은 감사에서 지적된 구멍 하나를 다룬다:
// 마스킹 센티넬을 **문자열이 아닌** 구조(예: webhook.headers 는 객체)에 끼워 넣으면,
// MergeConfig 는 「문자열이면서 접두사가 있는 것」만 마스킹으로 인정하므로, 리터럴 "__masked__" 가
// 실제 헤더 값으로 DB 에 저장된다 —— 이후 인증이 조용히 실패하고, 아무 오류도 나지 않는다.
func TestPrepareConfigUpdateRejectsMaskedInContainer(t *testing.T) {
	stored := map[string]any{
		"url":     "https://legit.example.com/hook",
		"headers": map[string]any{"Authorization": "Bearer REAL"},
	}
	// 객체 내부에 마스킹 센티넬을 몰래 섞음.
	incoming := map[string]any{
		"headers": map[string]any{"Authorization": MaskedPrefix},
	}
	if _, err := PrepareConfigUpdate(KindWebhook, stored, incoming); err == nil {
		t.Fatal("구조체 내부에 끼워 넣은 마스킹 센티넬은 거부되어야 합니다(그러지 않으면 리터럴이 DB 에 저장됨)")
	}
	// 객체 전체를 제출(실제 새 값)하는 것은 평소대로 받아들인다.
	ok := map[string]any{"headers": map[string]any{"Authorization": "Bearer NEW"}}
	if _, err := PrepareConfigUpdate(KindWebhook, stored, ok); err != nil {
		t.Fatalf("정상적으로 새 요청 헤더를 제출하는 것은 차단되면 안 됩니다: %v", err)
	}
}
