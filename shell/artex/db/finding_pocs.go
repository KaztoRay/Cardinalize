package db

import (
	"context"
	"database/sql"
	"errors"
)

// finding_pocs stores an LLM-generated, submission-ready proof-of-concept document
// per finding, kept in its own table so the findings SELECT/scan stays untouched.
const findingPocsSchema = `
CREATE TABLE IF NOT EXISTS finding_pocs (
    finding_id BIGINT PRIMARY KEY,
    poc        TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`

// EnsureFindingPocsTable creates the finding_pocs table if it does not exist.
func (d *DB) EnsureFindingPocsTable() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(findingPocsSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// SetFindingPoc upserts the generated PoC for a finding.
func (d *DB) SetFindingPoc(ctx context.Context, findingID int64, poc string) error {
	_, err := d.ExecContext(ctx, `
INSERT INTO finding_pocs(finding_id, poc, updated_at) VALUES ($1,$2,now())
ON CONFLICT (finding_id) DO UPDATE SET poc=EXCLUDED.poc, updated_at=now()`, findingID, poc)
	return err
}

// GetFindingPoc returns the stored PoC for a finding, or "" when none exists.
func (d *DB) GetFindingPoc(ctx context.Context, findingID int64) (string, error) {
	var poc string
	err := d.QueryRowContext(ctx, `SELECT poc FROM finding_pocs WHERE finding_id=$1`, findingID).Scan(&poc)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	return poc, nil
}

// PopulateFindingPocs fills each finding's Poc field from finding_pocs (best-effort,
// used by the evidence-ZIP export so a generated PoC ships alongside the report).
func (d *DB) PopulateFindingPocs(ctx context.Context, fs []*DBFinding) {
	for _, f := range fs {
		if f == nil || f.ID == 0 {
			continue
		}
		if poc, err := d.GetFindingPoc(ctx, f.ID); err == nil {
			f.Poc = poc
		}
	}
}
