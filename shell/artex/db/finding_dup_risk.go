package db

import (
	"context"
	"database/sql"
	"errors"
)

// finding_dup_risk stores an LLM assessment of how likely a finding is a DUPLICATE
// on a bug-bounty platform (i.e. already reported by another researcher), so the
// operator submits novel findings and skips the ones that will be rejected as
// duplicates. Kept in its own table so the findings SELECT/scan stays untouched.
const findingDupRiskSchema = `
CREATE TABLE IF NOT EXISTS finding_dup_risk (
    finding_id BIGINT PRIMARY KEY,
    risk       TEXT NOT NULL,           -- high | medium | low
    score      INT  NOT NULL DEFAULT 0, -- 0..100, higher = more likely a duplicate
    rationale  TEXT NOT NULL DEFAULT '',-- JSON {reasons:[], novelty_tips:[]}
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`

// EnsureFindingDupRiskTable creates the finding_dup_risk table if absent.
func (d *DB) EnsureFindingDupRiskTable() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(findingDupRiskSchema); err != nil {
		return err
	}
	// 제출 적합성 triage 컬럼(기존 테이블 업그레이드): verdict = submit|review|skip,
	// na_risk = N/A(정보성·by-design·무영향) 가능성 high|medium|low.
	if _, err := tx.Exec(`ALTER TABLE finding_dup_risk ADD COLUMN IF NOT EXISTS verdict TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE finding_dup_risk ADD COLUMN IF NOT EXISTS na_risk TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	return tx.Commit()
}

// FindingDupRisk is one stored submission-triage assessment.
type FindingDupRisk struct {
	Risk      string `json:"risk"`    // 중복 위험 high|medium|low
	Score     int    `json:"score"`   // 중복 점수 0..100
	NaRisk    string `json:"na_risk"` // N/A(비수용) 위험 high|medium|low
	Verdict   string `json:"verdict"` // submit | review | skip
	Rationale string `json:"rationale"`
}

// SetFindingDupRisk upserts the submission-triage assessment for a finding.
func (d *DB) SetFindingDupRisk(ctx context.Context, findingID int64, risk string, score int, naRisk, verdict, rationale string) error {
	_, err := d.ExecContext(ctx, `
INSERT INTO finding_dup_risk(finding_id, risk, score, na_risk, verdict, rationale, updated_at) VALUES ($1,$2,$3,$4,$5,$6,now())
ON CONFLICT (finding_id) DO UPDATE SET risk=EXCLUDED.risk, score=EXCLUDED.score, na_risk=EXCLUDED.na_risk, verdict=EXCLUDED.verdict, rationale=EXCLUDED.rationale, updated_at=now()`,
		findingID, risk, score, naRisk, verdict, rationale)
	return err
}

// GetFindingDupRisk returns the stored assessment, or (nil, nil) when none exists.
func (d *DB) GetFindingDupRisk(ctx context.Context, findingID int64) (*FindingDupRisk, error) {
	r := &FindingDupRisk{}
	err := d.QueryRowContext(ctx,
		`SELECT risk, score, COALESCE(na_risk,''), COALESCE(verdict,''), rationale FROM finding_dup_risk WHERE finding_id=$1`, findingID,
	).Scan(&r.Risk, &r.Score, &r.NaRisk, &r.Verdict, &r.Rationale)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return r, nil
}

// PopulateFindingDupRisk fills each finding's DupRisk/DupScore from finding_dup_risk
// in a single query (best-effort), so the polling findings list can badge duplicate
// risk without an N+1 fetch.
func (d *DB) PopulateFindingDupRisk(ctx context.Context, fs []*DBFinding) {
	ids := make([]int64, 0, len(fs))
	byID := make(map[int64]*DBFinding, len(fs))
	for _, f := range fs {
		if f == nil || f.ID == 0 {
			continue
		}
		ids = append(ids, f.ID)
		byID[f.ID] = f
	}
	if len(ids) == 0 {
		return
	}
	rows, err := d.QueryContext(ctx, `SELECT finding_id, risk, score, COALESCE(na_risk,''), COALESCE(verdict,'') FROM finding_dup_risk WHERE finding_id = ANY($1::bigint[])`, ids)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var risk, naRisk, verdict string
		var score int
		if rows.Scan(&id, &risk, &score, &naRisk, &verdict) == nil {
			if f := byID[id]; f != nil {
				f.DupRisk = risk
				f.DupScore = score
				f.NaRisk = naRisk
				f.Verdict = verdict
			}
		}
	}
}
