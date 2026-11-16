package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// 전역 설정 키(settings 키-값 테이블에 저장되며 테이블 생성 불필요).
const (
	// settingNotifyEnabled 푸시 마스터 스위치. 기본 켜짐: 유지보수 기간 원클릭 차단에 사용,
	// 기능의 활성화 조건이 아니라——진짜 활성화 조건은 '채널을 설정했는지 여부'임」.
	settingNotifyEnabled = "notify_enabled"
	// settingNotifyPublicBaseURL 취약점 상세 역링크 생성용 외부 접근 주소
	// (예: https://artex.example.com). 비우면 메시지에 되돌아가기 링크 버튼이 없음.
	// 프로젝트에 재사용 가능한 외부 주소 구성이 없어 여기서 항목 하나 추가.
	settingNotifyPublicBaseURL = "notify_public_base_url"
	// settingNotifyDigestMinutes 요약 모드의 주기(분).
	settingNotifyDigestMinutes = "notify_digest_interval_min"
)

const (
	// notifyTick 전달 엔진의 폴링 간격. 3초는 해당 엔진 실시간성의 상한,
	// '취약점 DB 저장'에서 '메시지의 IM 도달'까지의 주요 지연 원인이기도 함.
	notifyTick = 3 * time.Second
	// notifyBackgroundDisabledEnv 가 설정되면 서버가 백그라운드 투전달 루프
	// (newNotifier(s).Run)를 띄우지 않는다. 통합 테스트는 stepRealtime·stepDigest 를
	// 직접 호출해 분배 결과를 결정론적으로 검증하는데, 3 초 주기의 백그라운드 루프가
	// 같은 채널을 동시에 처리하면 집계가 타이밍에 따라 흔들린다. 이를 막기 위한
	// 테스트 전용 스위치이며, 변수가 없으면 평소대로 기동한다(프로덕션 동작 불변).
	notifyBackgroundDisabledEnv = "ARTEX_NOTIFY_BACKGROUND_DISABLED"
	// notifyLease 전달을 수령할 때의 리스 기간. 단일 전달의 최악 소요 시간보다 현저히 커야 함
	// (notify 패키지의 HTTP 클라이언트 타임아웃 15 초), 그렇지 않으면 동일 행이 두 개에
	// dispatcher 동시 전송.
	notifyLease = 3 * time.Minute
	// notifyFanOutPerTick 라운드당 디스패치 이벤트 수 제한, 채널 최초 활성화 시 방지
	// 과거 적체분을 한 번에 전부 전송 작업으로 펼침.
	notifyFanOutPerTick = 200
	// notifyDefaultDigestMinutes 요약 주기의 기본값.
	notifyDefaultDigestMinutes = 30
	// notifyUnlimitedBurstPerTick 채널에 레이트 리밋이 설정되지 않았을 때의 라운드별 전송 상한.
	// 존재 의의는 「한 채널이 속도 제한 없음으로 설정됨 + 한 번에 수천 건의 취약점 발견」이 ~를 막는 것
	// 단일 루프가 장시간 블로킹으로 늘어짐.
	notifyUnlimitedBurstPerTick = 50
	// notifyMaxSendsPerChannelPerTick 단일 채널이 라운드당 최대 몇 개를 전달하는지.
	//
	// 이 상한은 ~에 의해**리스 기간**역산: 수령 시 행에 찍는 것은 리스(notifyLease = 3 분),
	// 한 라운드에서 직렬 전송 건수가 너무 많아 최악의 소요 시간이 리스를 초과하면, 뒤 몇 건을 다 보내기 전에 리스가 만료됨.
	// 단일 프로세스 내에서는 상관없음(Run은 단일 goroutine이 직렬로 실행되어 tick이 재진입하지 않음), 하지만**두 개
	// 프로세스가 동일한 DB 에 연결**일 때, 상대측이 리스 만료된 행을 다시 가져가 중복 전송하고, 또한
	// attempts 이중 증가, 원 프로세스가 아직 전달 중일 때 실패로 판정됨.
	//
	// 값: 3분 리스 / 30초 단일 타임아웃 = 6 임**리스를 정확히 꽉 채워 사용**, 여유 없음,
	// 취할 수 없음; 5를 취하면 최악의 소요 시간 150초에 30초 여유를 남김. 이 관계는
	// TestNotifyTickBudgetFitsWithinLease 고정——변경 notifyLease,
	// notifySendTimeout 또는 이 값 중 어느 하나라도 그 단언을 실패하게 함.
	notifyMaxSendsPerChannelPerTick = 5
	// notifySendTimeout 단일 전달의 타임아웃. 동시에 위 상수의 값을 결정함,
	// 둘의 곱이 notifyLease를 초과할 수 없음, 참조 TestNotifyTickBudgetFitsWithinLease.
	notifySendTimeout = 30 * time.Second
)

// notifyBackoff 실패 재시도의 백오프 시퀀스, 인덱스는 이미 시도한 횟수.
// 3 번의 기회(첫 회 포함)로 db.MaxNotifyAttempts에 대응, 둘은 반드시 함께 변경해야 함.
var notifyBackoff = []time.Duration{
	time.Second,
	5 * time.Second,
	30 * time.Second,
}

// 전달 실패·지연 사유. notification_deliveries.last_error 에 저장되어
// notify_api.go 의 전달 이력 응답을 거쳐 알림 페이지 「전달 기록」 표(delivery-list.tsx)에
// 그대로 표시된다. 따라서 사용자 노출 문구라 한국어로 둔다(진단 로그 log.Printf 는 원문 보존, Z2).
const (
	errDeliveryChannelKindUnregistered = "등록되지 않은 채널 유형입니다: %q"
	errDeliverySnapshotUnrenderable    = "이벤트 스냅샷을 해석하지 못해 이 취약점을 메시지로 만들지 못했습니다"
	errDeliveryChannelLengthCapped     = "이 메시지가 채널 길이 상한에 도달해 앞의 %d건만 전송했고, 나머지는 다음 배치로 미룹니다"
	errDeliveryNoDeliveredCount        = "채널이 전송 건수를 보고하지 않았습니다(delivered=%d)"
	errDeliveryRetryExhausted          = "%d회 재시도 후에도 실패했습니다: %s"
	errDeliverySnapshotEmpty           = "전달 항목 #%d 의 이벤트 스냅샷이 비어 있습니다"
	errDeliverySnapshotParse           = "전달 항목 #%d 의 이벤트 스냅샷을 해석하지 못했습니다: %w"
	errDeliveryBatchAllUnparseable     = "요약 배치의 전달 %d건을 모두 해석하지 못했습니다"
)

// Notifier 취약점 푸시의 전송 엔진.
//
// Scheduler와 나란히 독립 goroutine으로 실행(server.New 참조). 의도적으로 재사용하지 않음
// Scheduler 의 tick: 푸시의 실시간성 요구(3 초)와 트리거의 비즈니스 리듬이 다름,
// 그리고 둘의 실패는 서로 연루되지 않음——푸시 지연이 agent 트리거에 영향을 주면 안 됨.
type Notifier struct {
	s  *Server
	pg *db.DB

	// mu buckets 보호. 채널 수가 적고 경쟁이 낮아 뮤텍스 하나로 충분,
	// 이것을 위해 더 세분화된 구조를 도입할 가치는 없음.
	mu      sync.Mutex
	buckets map[int64]*notifyBucket
}

// notifyBucket 단일 채널의 토큰 버킷.
//
// '분당 카운트 후 리셋'하는 슬라이딩 윈도 대신 토큰 버킷을 쓰는 이유는 후자의 경계 효과가 매우 나쁘기 때문:
// 윈도우 끝에서 20건을 꽉 채워 보내고 다음 순간 또 20건을 보내면, 플랫폼 입장에서는 1초 내 40건,
// 레이트 리밋에 걸림; 토큰 버킷은 일정 속도로 보충되어 이런 버스트를 자연스럽게 피함.
type notifyBucket struct {
	tokens   float64
	lastFill time.Time
}

func newNotifier(s *Server) *Notifier {
	return &Notifier{s: s, pg: s.m.pg, buckets: map[int64]*notifyBucket{}}
}

// Run ctx 가 끝날 때까지 루프. server.New 가 한 번 시작.
func (n *Notifier) Run(ctx context.Context) {
	if n.pg == nil {
		return
	}
	t := time.NewTicker(notifyTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.step(ctx)
		}
	}
}

// step 한 라운드 실행: 먼저 새 이벤트 분배, 그 다음 만기된 작업 전송.
//
// 어느 단계가 실패해도 로그만 기록, 루프 중단 안 함——알림 시스템의 장애가 결코 프로세스 레벨 문제로 확대되어서는 안 됨.
// 각 tick은 독립적이며 다음 라운드에서 자연스럽게 재시도.
func (n *Notifier) step(ctx context.Context) {
	if !n.enabled() {
		return
	}
	if _, _, err := n.pg.FanOutPendingEvents(ctx, notifyFanOutPerTick); err != nil {
		log.Printf("[notify] 이벤트 디스패치 실패: %v", err)
		return
	}
	channels, err := n.pg.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("[notify] 채널 읽기 실패: %v", err)
		return
	}
	baseURL := n.publicBaseURL()
	for _, ch := range channels {
		if !ch.IsEnabled() {
			continue
		}
		// 토큰 버킷의 계량 단위는**메시지 개수**(HTTP 요청 수와 동등), 취약점 건수가 아님.
		// 실시간 모드에서는 둘이 동일(취약점 1건당 메시지 1건); 집계 모드에서는 한 배치 전체 취약점을 합성
		// 메시지 하나, 그래서 토큰 하나만 소비.
		//
		// 두 모드 모두 먼저 토큰 버킷에 묻고 그다음 쿼터에 따라 획득——순서를 바꾸면 안 됨, 그렇지 않으면 레이트 리밋에 막힌 것
		// 전송이 이미 재시도 횟수를 소비함.
		now := time.Now()
		if ch.Mode == db.NotifyModeDigest {
			tokens, claimLimit := digestTickPlan()
			if n.takeTokens(ch.ID, ch.RatePerMin, tokens, now) <= 0 {
				continue
			}
			n.stepDigest(ctx, ch, claimLimit, baseURL)
			continue
		}
		allow := n.takeTokens(ch.ID, ch.RatePerMin, notifyMaxSendsPerChannelPerTick, now)
		if allow <= 0 {
			continue
		}
		n.stepRealtime(ctx, ch, allow, baseURL)
	}
}

// digestTickPlan 요약 채널의 이번 라운드 토큰 소비량과 배치 크기 상한을 반환.
//
// 두 반환값은**서로 다른 두 척도**, 이것이 바로 별도 함수로 분리한 이유:
//
//   - tokens 메시지 건수임. 취약점 한 배치를 메시지 하나로 합쳐 HTTP 요청 한 번 발송, 그래서 항상 1.
//     rate_per_min 따라서 여전히 digest에 적용됨(분당 최대 이만큼의 요약 메시지).
//   - claimLimit 이 배치에 최대 몇 건의 취약점을 담는가. 메모리 상한에만 제약되며 요청 예산과 무관.
//
// 예전에 rate_per_min을 digest에 적용하기 위해 매 라운드 요청 예산을
// (notifyMaxSendsPerChannelPerTick, 리스로부터 역산)하여 그대로 배치 크기로 전달.
// 결과는 rate_per_min=20 채널이 3 초 tick 동안 토큰을 1 개만 채워, 요약마다
// 메시지에 취약점 1건만 담음——digest '요약 문구가 달린 실시간 푸시'로 폴백됨, 수신자가 받는 것은 일련의
// 「최근 30분간 취약점 1개 추가', 그리고 db.MaxDigestBatchSize에는 영원히 도달하지 못함.
//
// 이 증상은 종단 간 테스트에서 발견하기 어려움(기존 케이스는 모두 충분히 큰 limit을 수동으로 전달)
// stepDigest, step 안의 할당량 계산을 우회함), 따라서 결정을 여기로 모아서
// TestDigestTickPlanDecouplesBatchSizeFromSendBudget 바로 고정.
func digestTickPlan() (tokens, claimLimit int) {
	return 1, db.MaxDigestBatchSize
}

// stepRealtime 특정 채널의 실시간 태스크를 수령하여 전달, 취약점 하나당 메시지 하나.
func (n *Notifier) stepRealtime(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) {
	deliveries, err := n.pg.ClaimRealtimeDeliveries(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] 실시간 전송 수령 실패 channel=%d: %v", ch.ID, err)
		return
	}
	if len(deliveries) == 0 {
		return
	}
	channel, cfg, ok := n.adapt(ch)
	if !ok {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), fmt.Sprintf(errDeliveryChannelKindUnregistered, ch.Kind))
		return
	}
	for _, dl := range deliveries {
		msg, err := n.renderSingle(ctx, dl, baseURL)
		if err != nil {
			// 렌더링 실패는 로컬 데이터 문제, 재시도해도 나아지지 않음.
			_ = n.pg.FailDeliveries(ctx, []int64{dl.ID}, err.Error())
			continue
		}
		n.send(ctx, channel, cfg, msg, []*db.NotificationDelivery{dl})
	}
}

// stepDigest 배치 만료 시 특정 채널의 발송 대기 전송분을 메시지 하나로 모아 발송.
func (n *Notifier) stepDigest(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) {
	window := n.digestInterval()
	due, err := n.pg.DigestBatchDue(ctx, ch.ID, window)
	if err != nil {
		log.Printf("[notify] 요약 배치 실패 판단 channel=%d: %v", ch.ID, err)
		return
	}
	if !due {
		return
	}
	deliveries, err := n.pg.ClaimDigestBatch(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] 요약 배치 할당 실패 channel=%d: %v", ch.ID, err)
		return
	}
	if len(deliveries) == 0 {
		return
	}
	channel, cfg, ok := n.adapt(ch)
	if !ok {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), fmt.Sprintf(errDeliveryChannelKindUnregistered, ch.Kind))
		return
	}
	msg, included, err := n.renderBatch(ctx, deliveries, baseURL, int(window.Minutes()))
	if err != nil {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), err.Error())
		return
	}
	// 스냅샷이 손상되어 메시지에 들어가지 못한 전송들은 명시적으로 실패 판정해야 함. 그렇게 하지 않으면 그것들이 ~에 남게 됨
	// included 그 외, 메시지에도 실패 목록에도 들어가지 않음——전송 성공 시 그것들의 상태가
	// 이후의 일괄 표시를 누락해 리스 만료로 반복 수령될 때까지 영원히 sending 에 머묾.
	if skipped := excludeDeliveries(deliveries, included); len(skipped) > 0 {
		reason := errDeliverySnapshotUnrenderable
		if fErr := n.pg.FailDeliveries(ctx, deliveryIDs(skipped), reason); fErr != nil {
			log.Printf("[notify] 손상된 스냅샷을 전달 실패로 표시 channel=%s ids=%v: %v", ch.Kind, deliveryIDs(skipped), fErr)
		}
		log.Printf("[notify] 스냅샷을 파싱할 수 없는 전송 %d건 건너뜀 channel=%d", len(skipped), ch.ID)
	}
	// 메시지에 들어간 것들만 다음에 전달 send: included[i] 및 msg.Items[i] 엄격히 대응,
	// send 이 대응 관계에 의존하여 「채널이 앞 K건을 담았다고 회신」을 올바른 전송 행에 반영.
	n.send(ctx, channel, cfg, msg, included)
}

// send 전달하고 결과에 따라 상태 전이.
//
// 동일 배치 전달(요약 모드에서는 수십 개 가능)이 하나의 전송 결과를 공유: 전달되거나, 배치 전체 재시도.
// 건별 재시도는 안 함——집계 메시지는 한 건, 그중 일부만 재전송하면 배치 의미가 어긋남.
//
// 유일한 예외는**채널 길이 상한으로 인한 분할**: 채널이 실제로는 앞 K건만 담았다고 회신,
// 그러면 K+1번째부터는 반드시 다음 배치로 미뤄야 하며, 함께 성공으로 표시되면 안 됨. 그렇지 않으면 잘려 나간
// 그 취약점들은 메시지에도 실패 목록에도 없이 완전히 사라짐.
func (n *Notifier) send(ctx context.Context, channel notify.Channel, cfg map[string]any, msg notify.Message, deliveries []*db.NotificationDelivery) {
	// 단일 전달에 상한을 두어, 특정 채널이 막혀 이 라운드의 나머지 채널 전체를 지연시키는 것을 방지.
	sendCtx, cancel := context.WithTimeout(ctx, notifySendTimeout)
	defer cancel()
	delivered, err := channel.Send(sendCtx, cfg, msg)
	if err == nil && delivered > 0 {
		if delivered > len(deliveries) {
			// 채널이 보고한 건수가 전송 수를 초과할 수 없음; 실제 발생했다면 렌더링 계층의 계산 오류,
			// 전부 전달된 것으로 처리하고 문제를 기록하는 편이 기록을 엉망으로 쓰는 것보다 나음.
			log.Printf("[notify] 채널이 보고한 전달 건수 %d가 전송 수를 초과 %d channel=%s, 전부 전달된 것으로 처리",
				delivered, len(deliveries), channel.Kind())
			delivered = len(deliveries)
		}
		sent, rest := deliveries[:delivered], deliveries[delivered:]
		if err := n.pg.MarkDeliveriesSent(ctx, deliveryIDs(sent)); err != nil {
			log.Printf("[notify] 전송 완료 실패로 표시 channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(sent), err)
		}
		if len(rest) > 0 {
			// 이 메시지가 채널 길이 상한에 도달함: 나머지는 즉시 큐로 되돌려 다음 tick이 이어서 전송.
			// DeferDeliveries를 사용, ...이 아님 RescheduleDeliveries —— 이것은 실패가 아님,
			// 재시도 예산을 소모하면 안 됨(수령 시 이미 낙관적으로 +1 했고, 거기서 다시 뺌).
			if err := n.pg.DeferDeliveries(ctx, deliveryIDs(rest),
				fmt.Sprintf(errDeliveryChannelLengthCapped, delivered)); err != nil {
				log.Printf("[notify] 분할 연속 전송 큐잉 실패 channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(rest), err)
			}
		}
		return
	}
	if err == nil {
		// 채널이 에러도 안 내고 몇 건 전달했는지도 안 알림. 실패로 처리(백오프 적용),
		// 이 전달이 반복해서 획득되면서도 영원히 마킹되지 않는 것을 방지.
		err = fmt.Errorf(errDeliveryNoDeliveredCount, delivered)
	}

	// 실패 처리**항목별로**로 결정, 전체 배치의 최대 시도 횟수로 판단하지 않음.
	//
	// 예전에는 `if maxAttempts(deliveries) >= MaxNotifyAttempts` 배치 전체를 사형 선고, 하지만 배치 안에서
	// 각 항목의 시도 횟수는 동일하지 않음: 이미 두 번 재시도한 오래된 전달(attempts=2)동일 배치 내의
	// 완전히 새로운 전달(attempts=1)함께 끌어들임 failed——새 취약점이 재시도 한 번 써보지도 못하고 영구히 유실됨,
	// '오래된 행이 새 행을 끌어내리지 않게 한다'는 본래 의도와 정반대.
	permanent := notify.IsPermanent(err)
	var failIDs, exhaustedIDs []int64
	byDelay := map[time.Duration][]int64{}
	for _, dl := range deliveries {
		switch {
		case permanent:
			failIDs = append(failIDs, dl.ID)
		case dl.Attempts >= db.MaxNotifyAttempts:
			exhaustedIDs = append(exhaustedIDs, dl.ID)
		default:
			delay := notifyBackoff[min(dl.Attempts, len(notifyBackoff)-1)]
			byDelay[delay] = append(byDelay[delay], dl.ID)
		}
	}

	if len(failIDs) > 0 {
		if fErr := n.pg.FailDeliveries(ctx, failIDs, err.Error()); fErr != nil {
			log.Printf("[notify] 실패 상태 표시 중 오류 channel=%s ids=%v: %v", channel.Kind(), failIDs, fErr)
		}
	}
	if len(exhaustedIDs) > 0 {
		reason := fmt.Sprintf(errDeliveryRetryExhausted, db.MaxNotifyAttempts, err)
		if fErr := n.pg.FailDeliveries(ctx, exhaustedIDs, reason); fErr != nil {
			log.Printf("[notify] 실패 상태 표시 중 오류 channel=%s ids=%v: %v", channel.Kind(), exhaustedIDs, fErr)
		}
	}
	// 지연별로 그룹화 재정렬: 백오프 구간이 3 개뿐이라 그룹 수가 본래 적어, 각 항목마다 따로 보낼 필요 없음
	// UPDATE(그러면 500 건 배치가 500 번 왕복을 일으킴).
	for delay, group := range byDelay {
		if rErr := n.pg.RescheduleDeliveries(ctx, group, delay, err.Error()); rErr != nil {
			log.Printf("[notify] 재정렬 전달 실패 channel=%s ids=%v: %v", channel.Kind(), group, rErr)
		}
	}
	if len(failIDs)+len(exhaustedIDs) > 0 {
		log.Printf("[notify] 전송 실패 channel=%d kind=%s 영구 실패=%d 재시도 소진=%d 재시도 대기=%d: %s",
			deliveries[0].ChannelID, channel.Kind(), len(failIDs), len(exhaustedIDs), len(byDelay), err)
	}
}

// excludeDeliveries all 중 keep에 없는 것들을 반환(포인터 동일성으로 비교).
// 「메시지에 들어가지 못한」 전달을 찾아내는 데 사용——이들은 반드시 명시적으로 처리해야 하며, 회색 지대에 남겨둘 수 없음.
func excludeDeliveries(all, keep []*db.NotificationDelivery) []*db.NotificationDelivery {
	inKeep := make(map[*db.NotificationDelivery]bool, len(keep))
	for _, dl := range keep {
		inKeep[dl] = true
	}
	var out []*db.NotificationDelivery
	for _, dl := range all {
		if !inKeep[dl] {
			out = append(out, dl)
		}
	}
	return out
}

// adapt 채널 구현을 가져와 그 구성을 파싱.
// 반환 ok=false 타입 미등록을 의미, 전송은 무한 재시도가 아니라 바로 실패 판정해야 함.
func (n *Notifier) adapt(ch *db.NotificationChannel) (notify.Channel, map[string]any, bool) {
	channel, ok := notify.Get(ch.Kind)
	if !ok {
		return nil, nil, false
	}
	var cfg map[string]any
	if len(ch.Config) > 0 {
		// 설정 파싱 실패 시 빈 map 제공: 채널 자체의 Validate가 '어느 필드가 누락됐는지'를 보고함」,
		// 그 에러가 JSON 파싱 에러보다 사용자의 수정을 더 잘 안내함.
		_ = json.Unmarshal(ch.Config, &cfg)
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	return channel, cfg, true
}

// renderSingle 단일 취약점 메시지 렌더링.
func (n *Notifier) renderSingle(ctx context.Context, dl *db.NotificationDelivery, baseURL string) (notify.Message, error) {
	snap, err := parseSnapshot(dl)
	if err != nil {
		return notify.Message{}, err
	}
	item, err := n.itemFor(ctx, snap, baseURL)
	if err != nil {
		return notify.Message{}, err
	}
	return notify.Message{Items: []notify.Item{item}, HomeURL: baseURL}, nil
}

// renderBatch 요약 메시지 렌더링. 스냅샷을 하나씩 파싱——한 항목이 깨지면 그 하나만 건너뜀,
// 그것이 배치 요약 전체를 끌고 사라지지 않게 함.
//
// 반환값 included 와 msg.Items **엄격하게 일대일 대응**(i번째 전달 ↔ i번째 항목).
// 이 대응 관계는 필수 요건임: 호출자는 「채널이 앞 K건을 담았다고 회신」에 따라 앞 K개의 전송을 결정
// 전달됨으로 표시. 여기서 잘못된 스냅샷을 건너뛰면서 건너뛴 전달을 included에서 제거하지 않으면,
// 인덱스가 어긋남——실패해야 할 불량 항목이 도달로 표시되고, 정상 항목이 미도달로 오판됨.
// 손상된 것들은 호출자가 명시적으로 실패 표시, 참조 stepDigest.
func (n *Notifier) renderBatch(ctx context.Context, deliveries []*db.NotificationDelivery, baseURL string, windowMinutes int) (notify.Message, []*db.NotificationDelivery, error) {
	items := make([]notify.Item, 0, len(deliveries))
	included := make([]*db.NotificationDelivery, 0, len(deliveries))
	for _, dl := range deliveries {
		snap, err := parseSnapshot(dl)
		if err != nil {
			// 잘못된 스냅샷은 메시지에도 안 들어가고 다음에도 안 들어감 included——그 처리는 호출자가 담당
			// ('전송 완료'에 섞어 넘어가지 않고 명시적으로 실패로 표시).
			log.Printf("[notify] 집계 배치에서 파싱할 수 없는 스냅샷은 건너뜀 delivery=%d: %v", dl.ID, err)
			continue
		}
		item, err := n.itemFor(ctx, snap, baseURL)
		if err != nil {
			return notify.Message{}, nil, err
		}
		items = append(items, item)
		included = append(included, dl)
	}
	if len(items) == 0 {
		return notify.Message{}, nil, fmt.Errorf(errDeliveryBatchAllUnparseable, len(deliveries))
	}
	return notify.Message{
		Items:         items,
		Batch:         true,
		WindowMinutes: windowMinutes,
		HomeURL:       baseURL,
	}, included, nil
}

// itemFor 이벤트 스냅샷을 푸시 대기 항목으로 렌더링하면서 자산명과 상세 백링크도 함께 파싱.
func (n *Notifier) itemFor(ctx context.Context, snap notify.Snapshot, baseURL string) (notify.Item, error) {
	assets, err := n.pg.NotificationAssetNames(ctx, snap.AssetIDs)
	if err != nil {
		// 자산명 파싱 실패가 푸시를 막아서는 안 됨: 이름을 못 읽는 것이 알림을 못 받는 것보다 훨씬 가벼움,
		// 메시지에 자산 한 줄이 빠질 뿐.
		log.Printf("[notify] 자산명 파싱 실패 finding=%d: %v", snap.FindingID, err)
	}
	item := notify.Item{
		FindingID:  snap.FindingID,
		Name:       snap.Name,
		VulnClass:  snap.VulnClass,
		Severity:   snap.Severity,
		Summary:    snap.Summary,
		Assets:     assets,
		FromStatus: snap.FromStatus,
		ToStatus:   snap.ToStatus,
	}
	if baseURL != "" {
		// 상세 페이지 라우트는 다음 참조 web/src/app/(main)/function/findings/detail/page.tsx,
		// query 파라미터 id에서 취약점을 읽음 id.
		item.DetailURL = fmt.Sprintf("%s/function/findings/detail?id=%d", baseURL, snap.FindingID)
	}
	return item, nil
}

// takeTokens 채널 토큰 버킷에서 가져감**최대 want 개**토큰, 실제로 가져온 수량을 반환.
//
// 토큰 하나 = 메시지 한 건(HTTP 요청 1 회). 실시간 모드에서는 호출자가 원하는 만큼 전달;
// 집계 모드에서는 한 배치 전체 취약점을 메시지 한 건으로만 전송, 전달 1.
//
// 버킷 용량은 해당 채널의 분당 상한, 일정 속도로 보충. ratePerMin<=0 레이트 리밋 없음을 의미,
// 유한하지만 충분히 큰 값을 반환, 단일 라운드 루프가 무한 백로그에 끌려가지 않도록 방지.
//
// want 이 상한은 필수임: 그것이 없으면 버킷을 통째로 비울 수밖에 없는데, 호출자 자체도 매 라운드 상한이 있음,
// 초과로 가져온 토큰은 쓰지도 못하고 다음 보충 전에 허공으로 사라짐——쌓인 버스트 용량에 영원히 도달 불가,
// 「이번 라운드에 발송 대기 전송이 전혀 없음」조차 그대로 한 번 차감.
func (n *Notifier) takeTokens(channelID int64, ratePerMin, want int, now time.Time) int {
	if want <= 0 {
		return 0
	}
	if ratePerMin <= 0 {
		return min(want, notifyUnlimitedBurstPerTick)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	b := n.buckets[channelID]
	if b == nil {
		b = &notifyBucket{tokens: float64(ratePerMin), lastFill: now}
		n.buckets[channelID] = b
	}
	// 경과한 실제 시간에 따라 보충, 속도는 초당 ratePerMin/60.
	if elapsed := now.Sub(b.lastFill).Seconds(); elapsed > 0 {
		b.tokens = minF(float64(ratePerMin), b.tokens+elapsed*float64(ratePerMin)/60)
		b.lastFill = now
	}
	// 아주 작은 epsilon을 더한 뒤 반올림: 토큰 수는 부동소수점 누적으로 나온 것, 두 번에 나눠 채울 때
	// 0.5 + 0.5 0.9999999999가 나올 수 있으며, int()를 바로 쓰면 다음으로 잘림 0——
	// 수학적으로 가득 찬 버킷인데 토큰을 못 꺼내는 경우. 1e-9은 토큰 하나보다 훨씬 작아 실제 부족분을 놓치지 않음.
	take := min(int(b.tokens+1e-9), want)
	if take <= 0 {
		return 0
	}
	b.tokens -= float64(take)
	return take
}

// enabled 마스터 스위치 읽기.
func (n *Notifier) enabled() bool {
	return n.pg.GetBool(settingNotifyEnabled, true)
}

// publicBaseURL 백링크용 외부 주소를 반환, 끝 슬래시 제거.
func (n *Notifier) publicBaseURL() string {
	v, ok, err := n.pg.GetSetting(settingNotifyPublicBaseURL)
	if err != nil || !ok {
		return ""
	}
	return trimTrailingSlash(v)
}

// digestInterval 요약 주기 반환, 부적합하거나 미설정 시 기본값으로 폴백.
func (n *Notifier) digestInterval() time.Duration {
	v, ok, err := n.pg.GetSetting(settingNotifyDigestMinutes)
	if err != nil || !ok {
		return time.Duration(notifyDefaultDigestMinutes) * time.Minute
	}
	m := 0
	if _, err := fmt.Sscanf(v, "%d", &m); err != nil || m <= 0 {
		return time.Duration(notifyDefaultDigestMinutes) * time.Minute
	}
	return time.Duration(m) * time.Minute
}

// parseSnapshot 전송에 대응하는 이벤트 스냅샷 파싱.
func parseSnapshot(dl *db.NotificationDelivery) (notify.Snapshot, error) {
	var snap notify.Snapshot
	if len(dl.Snapshot) == 0 {
		return snap, fmt.Errorf(errDeliverySnapshotEmpty, dl.ID)
	}
	if err := json.Unmarshal(dl.Snapshot, &snap); err != nil {
		return snap, fmt.Errorf(errDeliverySnapshotParse, dl.ID, err)
	}
	if snap.Kind == "" {
		// 이벤트 유형은 이벤트 행을 기준으로 함, 스냅샷 안의 것은 구 버전이 썼을 수 있음.
		snap.Kind = dl.EventKind
	}
	return snap, nil
}

func deliveryIDs(deliveries []*db.NotificationDelivery) []int64 {
	out := make([]int64, 0, len(deliveries))
	for _, dl := range deliveries {
		out = append(out, dl.ID)
	}
	return out
}

func trimTrailingSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func minF(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
