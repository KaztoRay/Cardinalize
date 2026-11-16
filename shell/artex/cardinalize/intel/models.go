// Package intel keeps Cardinalize's vulnerability intelligence (CVE, CWE and CISA KEV)
// current. A Feeder pulls from the authoritative sources — incrementally for the large
// NVD CVE corpus, in full for the small CISA KEV catalog and the MITRE CWE list — and
// persists them through a Store. ARTEX triggers a refresh on every login so the data
// stays up to date, without re-downloading the whole CVE corpus each time.
//
// Sources: NVD 2.0 API (services.nvd.nist.gov), CISA KEV feed (cisa.gov), MITRE CWE
// catalog (cwe.mitre.org). All are injectable so the feeder unit-tests without network.
package intel

import "time"

// CVE is a trimmed NVD CVE record (the fields an assessment actually uses).
type CVE struct {
	ID           string    `json:"id"`
	Description  string    `json:"description"`
	CVSSScore    float64   `json:"cvss_score"`
	CVSSSeverity string    `json:"cvss_severity"`
	CVSSVector   string    `json:"cvss_vector"`
	CWEs         []string  `json:"cwes"`
	Published    string    `json:"published"`
	LastModified string    `json:"last_modified"`
	FetchedAt    time.Time `json:"fetched_at"`
}

// CWE is a MITRE CWE catalog entry.
type CWE struct {
	ID          string `json:"id"` // "CWE-79"
	Name        string `json:"name"`
	Abstraction string `json:"abstraction,omitempty"`
	Status      string `json:"status,omitempty"`
}

// KEVEntry is one CISA Known Exploited Vulnerability.
type KEVEntry struct {
	CVEID             string `json:"cve_id"`
	VendorProject     string `json:"vendor_project"`
	Product           string `json:"product"`
	VulnerabilityName string `json:"vulnerability_name"`
	DateAdded         string `json:"date_added"`
	ShortDescription  string `json:"short_description"`
	RequiredAction    string `json:"required_action"`
	DueDate           string `json:"due_date"`
	KnownRansomware   string `json:"known_ransomware"`
}

// SyncState records when each source was last refreshed (and KEV/CWE versions).
type SyncState struct {
	CVELastModified time.Time `json:"cve_last_modified"` // high-water mark for NVD incremental
	CVECount        int       `json:"cve_count"`
	KEVVersion      string    `json:"kev_version"`
	KEVCount        int       `json:"kev_count"`
	KEVReleased     string    `json:"kev_released"`
	CWEVersion      string    `json:"cwe_version"`
	CWECount        int       `json:"cwe_count"`
	CWELastSync     time.Time `json:"cwe_last_sync"`
	LastRefresh     time.Time `json:"last_refresh"`
}
