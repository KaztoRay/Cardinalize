package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// 이 파일은 IM 푸시의 채널 설정과 이벤트 계층. 전달 태스크의 수령과 상태 전이는 참조
// db/notification_delivery.go.
//
// 두 불변식, 이 파일을 변경할 때 반드시 유지:
//
//  1. 취약점 쓰기 트랜잭션(RecordFindingTx)은 InsertNotificationEventTx 를 호출해 블라인드 삽입 1회만 수행,
//     어떤 알림 관련 테이블도 읽지 않고 필터 매칭도 하지 않음. 여기에 도입하는 어떤 읽기 작업도 다음 이유로 문제가 될 수 있음
//     사용자가 잘못 설정한 필터 조건이 취약점 쓰기 트랜잭션을 오염시키거나 심지어 중단.
//  2. 필터 매칭은 절대 에러를 내지 않음: 설정 기형은 일률적으로 '히트'로 처리(notify.Match 참조). 누락보다 과다 푸시가 나음,
//     누락 푸시 금지.

// ErrNotificationChannelNotFound 채널이 존재하지 않음.
var ErrNotificationChannelNotFound = errors.New("알림 채널이 존재하지 않음")

// 전송 상태.
const (
	NotifyStatePending = "pending" // 발송 대기
	NotifyStateSending = "sending" // 이미 어떤 dispatcher가 수령함, 리스 미만료
	NotifyStateSent    = "sent"    // 전달됨
	NotifyStateFailed  = "failed"  // 재시도 소진 또는 영구 실패, 수동 재전송 가능
	NotifyStateSkipped = "skipped" // 채널 비활성화됨, 더 이상 전송 안 함
)

// 푸시 모드.
const (
	NotifyModeRealtime = "realtime"
	NotifyModeDigest   = "digest"
)

// ValidNotifyMode 푸시 모드를 화이트리스트로 검증(findings.status와 동일 원리: ~를 쓰지 않음 DB CHECK,
// 향후 확장이 용이하도록).
func ValidNotifyMode(m string) bool {
	return m == NotifyModeRealtime || m == NotifyModeDigest
}

// NotificationChannel 채널 인스턴스 설정 하나. Config 와 Filter 는 원본을 유지 JSON,
// 파싱은 notify 패키지에 넘김——db 계층은 그들의 필드 의미를 이해하지 못함.
type NotificationChannel struct {
	ID     int64           `json:"id"`
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Mode   string          `json:"mode"`
	Config json.RawMessage `json:"config"`
	Filter json.RawMessage `json:"filter"`
	// Enabled 포인터를 쓰는 이유는 '이 필드를 전달 안 함'과 '명시적으로 전달함'을 구분하기 위함 false」——
	// 프론트엔드 토글 컨트롤은 변경된 필드만 제출.
	Enabled    *bool     `json:"enabled,omitempty"`
	RatePerMin int       `json:"rate_per_min"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// IsEnabled 채널 활성화 여부 반환; Enabled가 nil(미로드)일 때는 활성화로 처리.
func (c *NotificationChannel) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

// NotificationEvent 하나의 이벤트 사실.
type NotificationEvent struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	FindingID int64           `json:"finding_id"`
	Snapshot  json.RawMessage `json:"snapshot"`
	CreatedAt time.Time       `json:"created_at"`
}

const notificationChannelCols = `id, name, kind, enabled, config, mode, filter, rate_per_min, created_at, updated_at`

func scanNotificationChannel(sc interface{ Scan(...any) error }) (*NotificationChannel, error) {
	var c NotificationChannel
	var enabled bool
	if err := sc.Scan(&c.ID, &c.Name, &c.Kind, &enabled, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.Enabled = &enabled
	return &c, nil
}

// ListNotificationChannels 모든 채널 인스턴스를 반환, 활성화된 것이 앞에 오고 동급은 ...순으로 id.
// 정렬을 SQL 에 두는 것은 UI 와 dispatcher 가 동일한 안정적 순서를 보게 하기 위함.
func (d *DB) ListNotificationChannels(ctx context.Context) ([]*NotificationChannel, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels
ORDER BY enabled DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		c, err := scanNotificationChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// NotificationChannelByID 단일 채널 가져오기.
func (d *DB) NotificationChannelByID(ctx context.Context, id int64) (*NotificationChannel, error) {
	row := d.QueryRowContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels WHERE id=$1`, id)
	c, err := scanNotificationChannel(row)
	if err == sql.ErrNoRows {
		return nil, ErrNotificationChannelNotFound
	}
	return c, err
}

// SaveNotificationChannel 채널 하나 생성 또는 갱신.
//
// 업데이트 시 호출자가 명시적으로 준 필드(non-nil / 비어있지 않음)만 덮어씀, 이렇게 프런트엔드가 부분 제출 가능
// 수정하는 드로어 폼으로, config 안에서 표시하지 않은 필드를 되돌려 보낼 필요 없음——회신하면 오히려 유발
// 「마스킹 값이 실제 비밀 키를 덮어써 버리는」 사고.
func (d *DB) SaveNotificationChannel(ctx context.Context, c *NotificationChannel) (int64, error) {
	if c.Mode == "" {
		c.Mode = NotifyModeRealtime
	}
	// 여기서 의도적으로**안 함**0 에 어떤 가공도 하지 않음: 0 은 적법한 설정이며, 「속도 제한 없음」을 의미」.
	//
	// 예전엔 ~로 작성됨 `if c.RatePerMin <= 0 { c.RatePerMin = 기본값 }`, 본래 의도는 '미지정 시
	// 안전한 기본값 부여', 하지만 그것이 '명시적으로 0으로 설정'까지 함께 삼켜버림——문서, UI 힌트 및
	// takeTokens 모두 0을 속도 제한 없음으로 해석하는데, 유독 여기서만 조용히 20으로 바꿈(DingTalk/WeChat Work/Telegram)
	// 또는 100(페이수/Feishu), 조작자는 레이트 리밋을 풀었다고 여기지만 실제로는 20/분에 막혀 있고 어떤 안내도 없음.
	//
	// 「미지정」과 「명시적 0」의 차이는 호출자만 앎(요청 본문의 필드 생략 vs 명확히 전달 0),
	// 그래서 기본값은 server 계층이 필드 생략 시 채움, 참조 notifyCreateChannel.
	if c.RatePerMin < 0 {
		return 0, errors.New("레이트 리밋 값은 음수일 수 없음")
	}
	if c.Config == nil {
		c.Config = json.RawMessage(`{}`)
	}
	if c.Filter == nil {
		c.Filter = json.RawMessage(`{}`)
	}
	enabled := c.IsEnabled()

	if c.ID == 0 {
		var id int64
		err := d.QueryRowContext(ctx, `INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			c.Name, c.Kind, enabled, string(c.Config), c.Mode, string(c.Filter), c.RatePerMin).Scan(&id)
		return id, err
	}
	res, err := d.ExecContext(ctx, `UPDATE notification_channels
SET name=$2, kind=$3, enabled=$4, config=$5, mode=$6, filter=$7, rate_per_min=$8
WHERE id=$1`,
		c.ID, c.Name, c.Kind, enabled, string(c.Config), c.Mode, string(c.Filter), c.RatePerMin)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrNotificationChannelNotFound
	}
	return c.ID, nil
}

// SetNotificationChannelEnabled 시작/정지 토글.
//
// 채널을 비활성화할 때 아직 발송되지 않은 전달을 함께 skipped로 표시: 그렇지 않으면 다시 활성화한 후
// '비활성화 기간 중 쌓인' 구 취약점 한 무더기를 갑자기 받게 됨, 시의성을 잃었고 신규로 오판하기 쉬움.
func (d *DB) SetNotificationChannelEnabled(ctx context.Context, id int64, enabled bool) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE notification_channels SET enabled=$2 WHERE id=$1`, id, enabled)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotificationChannelNotFound
		}
		if !enabled {
			if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET state=$2, last_error=$3
WHERE channel_id=$1 AND state IN ($4,$5)`,
				id, NotifyStateSkipped, "채널이 중지됨", NotifyStatePending, NotifyStateSending); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteNotificationChannel 채널 삭제. 그 전달 이력은 외래 키 캐스케이드로 함께 삭제됨
// (채널 설정이 모두 사라지면, 이력을 해석할 방법이 없음).
func (d *DB) DeleteNotificationChannel(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM notification_channels WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotificationChannelNotFound
	}
	return nil
}

// RecordNotificationEventTx 호출자의 트랜잭션 안에서**최선**푸시 이벤트 한 건 기록.
//
// 이것은 취약점 쓰기 경로상 유일한 알림 관련 변경: 한 번의 INSERT, 어떤 테이블도 읽지 않고 채널을 알지 못함,
// 필터를 실행하지 않음. 트랜잭션 커밋이 '취약점 DB 저장'과 '푸시 작업 존재'의 원자적 일관성을 보장,
// 커밋은 성공했으나 큐에 들어가지 못해 메시지가 영구 유실되는 윈도우는 존재하지 않음.
//
// 두 가지 핵심 설계, 모두 아무렇게나 쓴 것이 아님:
//
//  1. **왜 사용하는가 SAVEPOINT**: PostgreSQL 안의 트랜잭션에서 한 문장이라도 오류가 나면 전체 트랜잭션이 ~에 진입
//     aborted 상태, 이후 모든 구문(COMMIT 포함)이 일괄 실패. 따라서 「이 건 무시 INSERT
//     에러, 호출자가 계속 제출하게 함'은 PG에서는 불가능함——세이브포인트로 오류를 다음에 격리하지 않는 한
//     이 한 문장에. 세이브포인트가 없으면 '전체 롤백'이라는 선택지만 남음.
//
//  2. **왜 전체 롤백이 잘못되었는가**: 푸시는 편의 기능이고 취약점 기록이야말로 제품 자체임. 알림 하나가
//     테이블의 문제(구 DB 미마이그레이션, 디스크 일시 장애)가 고위험 취약점을 DB 에 저장하지 못하게 해서는 안 됨. 그래서 여기서 격리
//     오류, 로그 기록, false 반환, 취약점 쓰기는 평소대로 커밋되게 함——대가는 이 푸시 한 건을 잃는 것.
//     error가 아니라 bool을 반환하는 것은 의도적: 호출자가 이를 쓰기 성패에 영향을 주는 에러로 간주해서는 안 됨.
func RecordNotificationEventTx(ctx context.Context, tx *sql.Tx, kind string, findingID int64, snap notify.Snapshot) bool {
	raw, err := json.Marshal(snap)
	if err != nil {
		log.Printf("[notify] 푸시 이벤트 직렬화 실패 finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT notify_event`); err != nil {
		log.Printf("[notify] 세이브포인트 생성 실패 finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3)`,
		kind, findingID, string(raw)); err != nil {
		log.Printf("[notify] 푸시 이벤트 쓰기 실패 finding=%d(취약점 기록은 영향 없음): %v", findingID, err)
		// 세이브포인트로 롤백하여, 트랜잭션을 aborted 상태에서 되살림.
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT notify_event`); rbErr != nil {
			log.Printf("[notify] 세이브포인트로 롤백 실패 finding=%d: %v", findingID, rbErr)
		}
		return false
	}
	// 세이브포인트 해제, 긴 트랜잭션에 무용한 세이브포인트가 쌓이는 것 방지.
	_, _ = tx.ExecContext(ctx, `RELEASE SAVEPOINT notify_event`)
	return true
}

// AddNotificationEvent InsertNotificationEventTx의 독립 트랜잭션 버전, 다음에 없는 경우를 위해 제공
// 기존 트랜잭션 내 호출 지점에서 사용(예 채널의 '테스트 메시지 전송', 이는 실제가 없음 finding).
func (d *DB) AddNotificationEvent(ctx context.Context, kind string, findingID int64, snap notify.Snapshot) (int64, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return 0, fmt.Errorf("통지 이벤트 스냅샷 직렬화 실패: %w", err)
	}
	var id int64
	err = d.QueryRowContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3) RETURNING id`,
		kind, findingID, string(raw)).Scan(&id)
	return id, err
}

// FanOutPendingEvents 아직 분배되지 않은 취약점 이벤트를 현재 활성화된 채널에 따라 전송 작업으로 전개,
// 이번 라운드에 처리한 이벤트 수와 새로 생성한 전달 수를 반환.
//
// 전체 라운드 작업을 하나의 트랜잭션에서: 이벤트는 FOR UPDATE SKIP LOCKED 로 수령, 여러 프로세스가 동시 실행
// 각자 다른 행을 받음(프로젝트 내 아카이브 큐의 수령도 동일한 기법 사용, 참조
// db/task_archives.go 의 completeNextArchiveJob).
//
// 필터 매칭을 의도적으로 SQL 이 아닌 Go 측에 둠: 채널의 필터 조건은 선택적 필드들의 집합 JSONB,
// 여섯 가지 조합의 매칭을 SQL로 표현하면 쿼리 유지보수가 어려워짐, 채널 수는 '사람이 수동 설정한 몇 개'」,
// 전량 로드 후 메모리에서 하나씩 비교하는 것이 더 빠르고 테스트하기도 좋음.
//
// 어떤 채널에도 히트되지 않은 이벤트도 동일하게 표시됨 fanned_out ——그렇지 않으면 그것이 영원히 분배 대기 집합에 남게 됨,
// 매 tick마다 다시 한 번 스캔됨.
func (d *DB) FanOutPendingEvents(ctx context.Context, limit int) (eventCount, deliveryCount int, err error) {
	if limit <= 0 {
		limit = 200
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // 커밋 성공 후 no-op

	channels, err := listEnabledNotificationChannelsTx(ctx, tx)
	if err != nil {
		return 0, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, kind, finding_id, snapshot FROM notification_events
WHERE NOT fanned_out ORDER BY id FOR UPDATE SKIP LOCKED LIMIT $1`, limit)
	if err != nil {
		return 0, 0, err
	}
	var (
		events      []NotificationEvent
		parsedSnaps []notify.Snapshot
	)
	for rows.Next() {
		var ev NotificationEvent
		if err := rows.Scan(&ev.ID, &ev.Kind, &ev.FindingID, &ev.Snapshot); err != nil {
			rows.Close()
			return 0, 0, err
		}
		var snap notify.Snapshot
		// 스냅샷은 우리가 직접 작성한 것이라 이론상 반드시 파싱 가능; 파싱 실패해도 전달 프로세스를 막지 않음,
		// 그러나 이 이벤트는 필드가 전부 비어 필터 조건이 있는 모든 채널에서 건너뛰어짐——차라리 한 건 덜 푸시
		// 잘못된 행 하나가 전체 큐를 막지 않게 함.
		_ = json.Unmarshal(ev.Snapshot, &snap)
		// kind 인라인 값을 기준으로: 스냅샷의 그것은 렌더링용 사본으로 구버전이 기록했을 수 있음.
		snap.Kind = ev.Kind
		events = append(events, ev)
		parsedSnaps = append(parsedSnaps, snap)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if len(events) == 0 {
		return 0, 0, tx.Commit()
	}

	type pending struct {
		eventID   int64
		channelID int64
	}
	var toInsert []pending
	for i, snap := range parsedSnaps {
		for _, ch := range channels {
			if !notify.Match(notify.ParseFilter(ch.Filter), snap) {
				continue
			}
			toInsert = append(toInsert, pending{eventID: events[i].ID, channelID: ch.ID})
		}
	}
	if len(toInsert) > 0 {
		var (
			vals []string
			args []any
		)
		for _, p := range toInsert {
			vals = append(vals, fmt.Sprintf("($%d,$%d)", len(args)+1, len(args)+2))
			args = append(args, p.eventID, p.channelID)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_deliveries(event_id,channel_id) VALUES `+strings.Join(vals, ","), args...); err != nil {
			return 0, 0, err
		}
	}

	// 본 라운드 이벤트를 디스패치됨으로 표시. 어떤 채널에도 히트되지 않은 이벤트도 함께 표시(함수 주석 참조)).
	ids := make([]string, 0, len(events))
	markArgs := make([]any, 0, len(events))
	for _, ev := range events {
		markArgs = append(markArgs, ev.ID)
		ids = append(ids, fmt.Sprintf("$%d", len(markArgs)))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notification_events SET fanned_out=true WHERE id IN (`+strings.Join(ids, ",")+`)`, markArgs...); err != nil {
		return 0, 0, err
	}
	return len(events), len(toInsert), tx.Commit()
}

// listEnabledNotificationChannelsTx 트랜잭션 안에서 활성 채널을 가져옴. 수가 매우 적음,
// 페이지네이션도 캐시도 하지 않음——캐시는 「설정을 변경하면 언제 적용되는지」라는 추가적인 타이밍 문제를 야기.
func listEnabledNotificationChannelsTx(ctx context.Context, tx *sql.Tx) ([]*NotificationChannel, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, kind, config, mode, filter, rate_per_min
FROM notification_channels WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		var c NotificationChannel
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// NotificationAssetNames 자산 id 를 짧은 표시명으로 해석, 푸시 메시지용.
//
// 반환 순서는 입력과 일치, 길이는 입력보다 작을 수 있음(존재하지 않는 id 는 건너뜀). 입력 순서 유지는
// 동일 취약점의 메시지가 여러 번 전송되어도 자산 순서를 안정적으로 유지하기 위함——그렇지 않으면 재시도 후 받은 메시지 안에
// 자산 순서가 바뀌면 '자산이 변경됨'으로 오독됨」.
func (d *DB) NotificationAssetNames(ctx context.Context, ids []int64) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ph, args := placeholders(1, ids)
	rows, err := d.QueryContext(ctx, `SELECT id, type, domain, ip, url, app_name, bundle_id FROM assets WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	labels := map[int64]string{}
	for rows.Next() {
		var (
			id                int64
			typ               string
			domain, ip, url   sql.NullString
			appName, bundleID sql.NullString
		)
		if err := rows.Scan(&id, &typ, &domain, &ip, &url, &appName, &bundleID); err != nil {
			return nil, err
		}
		labels[id] = assetDisplayName(typ, domain.String, ip.String, url.String, appName.String, bundleID.String)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if label, ok := labels[id]; ok && label != "" {
			out = append(out, label)
		}
	}
	return out, nil
}

// assetDisplayName 자산 유형에 따라 가장 식별력 있는 식별자를 선택.
// 폴백으로 빈 문자열 반환, '이름을 가져올 수 없는 자산'을 어떻게 표현할지는 호출 측이 결정」——이 함수는 플레이스홀더를 임의로 지어내지 않음,
// 아니면 「자산#42」이런 노이즈가 푸시 메시지에 섞여 독자가 실제 도메인으로 오인함.
func assetDisplayName(typ, domain, ip, url, appName, bundleID string) string {
	pick := func(vals ...string) string {
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}
	switch typ {
	case "root_domain", "subdomain":
		return domain
	case "ip":
		return ip
	case "app":
		return pick(appName, bundleID)
	case "service", "endpoint":
		return pick(url, domain, ip)
	default:
		return pick(domain, ip, url, appName)
	}
}

// SetFindingStatusWithNotify 취약점 처리 상태 업데이트, 동일 트랜잭션에서 상태 변경 한 건 등록
// 푸시 이벤트.
//
// 반환 from=변경 전 상태; found=취약점 존재 여부; notified=이벤트가 성공적으로 등록되었는지 여부.
//
// 세 가지 의도적 동작:
//   - 상태가 실제로 변하지 않았을 때는 이벤트를 등록하지 않음. 프론트엔드 드로어가 동일 값을 중복 제출하거나, 자동화 스크립트가
//     멱등 재생, 모두 푸시 노이즈를 내면 안 됨.
//   - 취약점이 존재하지 않을 때 반환 found=false 그리고 어떤 쓰기도 안 함, 호출자가 다음으로 변환 404.
//   - 이벤트 등록 실패는 상태 업데이트에 영향을 주지 않음(RecordNotificationEventTx의 세이브포인트 설명 참조),
//     그래서 notified=false 일 때 상태는 이미 성공적으로 변경됨, 호출자가 이 때문에 오류를 내서는 안 됨.
func (d *DB) SetFindingStatusWithNotify(ctx context.Context, id int64, status string) (from string, found bool, notified bool, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var txErr error
		from, found, _, notified, txErr = SetFindingStatusTx(ctx, tx, id, status)
		return txErr
	})
	return from, found, notified, err
}

// SetFindingStatusTx 위치**호출 측의 트랜잭션**내에서 취약점 상태를 업데이트하고 상태 변경 푸시 이벤트를 등록.
//
// 트랜잭션 수준 함수로 추출한 것은 상태를 바꾸는 모든 경로가 동일한 의미를 공유하게 하기 위함——이전에는 ... 만
// patchFinding 알림 포함 버전 경유, 그리고**재검사 결론이 '수정됨'일 때**(finding_retests
// 안의 그 건 `UPDATE findings SET status=...`)는 DB에 직접 쓰므로, 그래서 ~를 설정함
// `on_status_change` 의 채널은 이런 상태 전이에 대해 푸시를 전혀 받지 못함: UI에서 상태가 조용히 바뀜,
// 운영자는 플랫폼을 열어야만 발견함.
//
// 반환 from=변경 전 상태, found=취약점 존재 여부, changed=상태가 실제로 바뀌었는지,
// notified=이벤트 등록 성공 여부(등록 실패는 상태 업데이트에 영향 없음, 참조 RecordNotificationEventTx).
func SetFindingStatusTx(ctx context.Context, tx *sql.Tx, id int64, status string) (from string, found bool, changed bool, notified bool, err error) {
	var (
		vulnclass, name, severity, summary string
		taskID                             sql.NullInt64
		assetIDs                           []byte
	)
	scanErr := tx.QueryRowContext(ctx, `SELECT vulnclass, name, severity, summary, task_id, asset_ids, status
FROM findings WHERE id=$1 FOR UPDATE`, id).
		Scan(&vulnclass, &name, &severity, &summary, &taskID, &assetIDs, &from)
	if scanErr == sql.ErrNoRows {
		return "", false, false, false, nil
	}
	if scanErr != nil {
		return "", false, false, false, scanErr
	}
	found = true
	if from == status {
		// 상태에 실제 변화가 없으면 이벤트를 등록하지 않음: 동일 값 중복 제출, 멱등 재전송 모두 해서는 안 됨
		// 푸시 노이즈 발생.
		return from, true, false, false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET status=$2 WHERE id=$1`, id, status); err != nil {
		return from, true, false, false, err
	}
	var assets []int64
	_ = json.Unmarshal(assetIDs, &assets)
	notified = RecordNotificationEventTx(ctx, tx, notify.EventFindingStatusChanged, id, notify.Snapshot{
		Kind:       notify.EventFindingStatusChanged,
		FindingID:  id,
		TaskID:     taskID.Int64,
		VulnClass:  vulnclass,
		Name:       name,
		Severity:   severity,
		Summary:    summary,
		AssetIDs:   assets,
		FromStatus: from,
		ToStatus:   status,
	})
	return from, true, true, notified, nil
}

// NotificationStats 알림 페이지 상단의 개요 카운트.
type NotificationStats struct {
	Channels     int   `json:"channels"`
	ChannelsOn   int   `json:"channels_on"`
	Pending      int   `json:"pending"`
	Failed       int   `json:"failed"`
	SentToday    int   `json:"sent_today"`
	BacklogAgeMS int64 `json:"backlog_age_ms"` // 가장 오래된 발송 대기 전달의 현재까지 경과 밀리초 수
}

// NotificationStatsSnapshot 요약 알림 시스템의 건강도.
// BacklogAgeMS 「푸시가 멈췄는지」를 보여주는 가장 직접적인 지표——pending 카운트보다 훨씬 유용,
// 적체 3건과 적체 3건의 차이가 3초에서 3시간까지일 수 있기 때문.
func (d *DB) NotificationStatsSnapshot(ctx context.Context) (*NotificationStats, error) {
	var s NotificationStats
	if err := d.QueryRowContext(ctx, `SELECT
    (SELECT count(*) FROM notification_channels),
    (SELECT count(*) FROM notification_channels WHERE enabled),
    (SELECT count(*) FROM notification_deliveries WHERE state IN ($1,$2)),
    (SELECT count(*) FROM notification_deliveries WHERE state=$3),
    (SELECT count(*) FROM notification_deliveries WHERE state=$4 AND sent_at >= date_trunc('day', now())),
    COALESCE((SELECT EXTRACT(EPOCH FROM (now() - min(created_at))) * 1000 FROM notification_deliveries WHERE state=$1), 0)::bigint`,
		NotifyStatePending, NotifyStateSending, NotifyStateFailed, NotifyStateSent).
		Scan(&s.Channels, &s.ChannelsOn, &s.Pending, &s.Failed, &s.SentToday, &s.BacklogAgeMS); err != nil {
		return nil, err
	}
	return &s, nil
}
