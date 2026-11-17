package db

import (
	"context"
	"time"
)

// finding_submissions records each bug-bounty submission made from a finding —
// which platform/program it went to, the external report id/url the platform
// returned, and the outcome — kept in its own table so the findings SELECT/scan
// stays untouched.
const findingSubmissionsSchema = `
CREATE TABLE IF NOT EXISTS finding_submissions (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT NOT NULL,
    platform    TEXT NOT NULL,
    handle      TEXT NOT NULL DEFAULT '',
    report_id   TEXT NOT NULL DEFAULT '',
    report_url  TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_submissions_finding ON finding_submissions(finding_id);
`

// EnsureFindingSubmissionsTable creates the finding_submissions table if absent.
func (d *DB) EnsureFindingSubmissionsTable() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(findingSubmissionsSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// FindingSubmission is one recorded submission attempt for a finding.
type FindingSubmission struct {
	ID        int64     `json:"id"`
	FindingID int64     `json:"finding_id"`
	Platform  string    `json:"platform"`
	Handle    string    `json:"handle"`
	ReportID  string    `json:"report_id"`
	ReportURL string    `json:"report_url"`
	Status    string    `json:"status"` // submitted | failed
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

// AddFindingSubmission records a submission attempt and returns its id.
func (d *DB) AddFindingSubmission(ctx context.Context, s FindingSubmission) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx, `
INSERT INTO finding_submissions(finding_id, platform, handle, report_id, report_url, status, detail)
VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
		s.FindingID, s.Platform, s.Handle, s.ReportID, s.ReportURL, s.Status, s.Detail,
	).Scan(&id)
	return id, err
}

// ListFindingSubmissions returns a finding's submission history, newest first.
func (d *DB) ListFindingSubmissions(ctx context.Context, findingID int64) ([]*FindingSubmission, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, finding_id, platform, handle, report_id, report_url, status, detail, created_at
FROM finding_submissions WHERE finding_id=$1 ORDER BY created_at DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*FindingSubmission
	for rows.Next() {
		s := &FindingSubmission{}
		if err := rows.Scan(&s.ID, &s.FindingID, &s.Platform, &s.Handle, &s.ReportID, &s.ReportURL,
			&s.Status, &s.Detail, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
