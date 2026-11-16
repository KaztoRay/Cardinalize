package intel

import (
	"context"
	"testing"
	"time"
)

func TestParseKEV(t *testing.T) {
	body := []byte(`{"catalogVersion":"2026.11.16","dateReleased":"2026-11-16","count":1,
	"vulnerabilities":[{"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2",
	"vulnerabilityName":"Log4Shell","dateAdded":"2021-12-10","shortDescription":"JNDI RCE",
	"requiredAction":"Patch","dueDate":"2021-12-24","knownRansomwareCampaignUse":"Known"}]}`)
	entries, version, released, err := ParseKEV(body)
	if err != nil {
		t.Fatal(err)
	}
	if version != "2026.11.16" || released != "2026-11-16" {
		t.Fatalf("version/released off: %q %q", version, released)
	}
	if len(entries) != 1 || entries[0].CVEID != "CVE-2021-44228" || entries[0].KnownRansomware != "Known" {
		t.Fatalf("bad entry: %+v", entries)
	}
}

func TestParseNVDPage(t *testing.T) {
	body := []byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-0001",
	"published":"2024-01-01T00:00:00.000","lastModified":"2024-02-01T00:00:00.000",
	"descriptions":[{"lang":"es","value":"hola"},{"lang":"en","value":"SQL injection in id"}],
	"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N"}}]},
	"weaknesses":[{"description":[{"value":"CWE-89"},{"value":"CWE-89"}]}]}}]}`)
	cves, total, err := ParseNVDPage(body)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(cves) != 1 {
		t.Fatalf("expected 1 cve, got %d (total %d)", len(cves), total)
	}
	c := cves[0]
	if c.ID != "CVE-2024-0001" || c.Description != "SQL injection in id" {
		t.Fatalf("bad cve: %+v", c)
	}
	if c.CVSSScore != 9.8 || c.CVSSSeverity != "CRITICAL" {
		t.Fatalf("cvss off: %+v", c)
	}
	if len(c.CWEs) != 1 || c.CWEs[0] != "CWE-89" {
		t.Fatalf("cwe dedup failed: %v", c.CWEs)
	}
}

func TestParseCWEXML(t *testing.T) {
	body := []byte(`<Weakness_Catalog Version="4.14"><Weaknesses>` +
		`<Weakness ID="79" Name="XSS" Abstraction="Base" Status="Stable"/>` +
		`<Weakness ID="89" Name="SQL Injection" Abstraction="Base" Status="Stable"/>` +
		`</Weaknesses></Weakness_Catalog>`)
	cwes, version, err := ParseCWEXML(body)
	if err != nil {
		t.Fatal(err)
	}
	if version != "4.14" || len(cwes) != 2 {
		t.Fatalf("version %q, count %d", version, len(cwes))
	}
	if cwes[0].ID != "CWE-79" || cwes[0].Name != "XSS" {
		t.Fatalf("bad cwe: %+v", cwes[0])
	}
}

// --- feeder ---
type fakeFetcher struct {
	kev      []KEVEntry
	cwes     []CWE
	cveSince []time.Time // records the `since` passed each call
	cves     []CVE
}

func (f *fakeFetcher) FetchKEV(context.Context) ([]KEVEntry, string, string, error) {
	return f.kev, "v1", "2026-11-16", nil
}
func (f *fakeFetcher) FetchCVEsSince(_ context.Context, since time.Time) ([]CVE, time.Time, error) {
	f.cveSince = append(f.cveSince, since)
	hw := since
	for _, c := range f.cves {
		if t, err := time.Parse(time.RFC3339, c.LastModified); err == nil && t.After(hw) {
			hw = t
		}
	}
	return f.cves, hw, nil
}
func (f *fakeFetcher) FetchCWEs(context.Context) ([]CWE, string, error) { return f.cwes, "4.14", nil }

func TestFeederRefreshPopulatesAndIsIncremental(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ff := &fakeFetcher{
		kev:  []KEVEntry{{CVEID: "CVE-2021-44228"}},
		cwes: []CWE{{ID: "CWE-79", Name: "XSS"}},
		cves: []CVE{{ID: "CVE-2024-0001", LastModified: "2024-02-01T00:00:00Z"}},
	}
	feeder := NewFeeder(store, ff)
	if err := feeder.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	cve, cwe, kev := store.Counts()
	if cve != 1 || cwe != 1 || kev != 1 {
		t.Fatalf("counts after refresh: cve=%d cwe=%d kev=%d", cve, cwe, kev)
	}
	st := store.LoadState()
	if st.CVELastModified.IsZero() || st.KEVVersion != "v1" || st.CWEVersion != "4.14" {
		t.Fatalf("state not recorded: %+v", st)
	}
	// second refresh: CVE fetch should be asked for everything SINCE the high-water
	if err := feeder.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(ff.cveSince) != 2 {
		t.Fatalf("expected 2 CVE fetches, got %d", len(ff.cveSince))
	}
	if !ff.cveSince[1].Equal(st.CVELastModified) {
		t.Fatalf("second fetch should start from the high-water %v, got %v", st.CVELastModified, ff.cveSince[1])
	}
	// CWE not re-pulled on the second refresh (not stale)
	status := feeder.Status()
	if status["kev"].(map[string]any)["count"].(int) != 1 {
		t.Fatalf("status kev count wrong: %v", status["kev"])
	}
}

func TestLookupByID(t *testing.T) {
	store, _ := NewFileStore(t.TempDir())
	_, _ = store.UpsertCVEs([]CVE{{ID: "CVE-2024-0001", CVSSScore: 9.8}})
	_, _ = store.UpsertCWEs([]CWE{{ID: "CWE-89", Name: "SQLi"}})
	if c, ok := store.GetCVE("CVE-2024-0001"); !ok || c.CVSSScore != 9.8 {
		t.Fatal("cve lookup failed")
	}
	if c, ok := store.GetCWE("CWE-89"); !ok || c.Name != "SQLi" {
		t.Fatal("cwe lookup failed")
	}
}
