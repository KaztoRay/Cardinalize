package intel

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Fetcher pulls raw intelligence from the authoritative sources. Injectable so the
// feeder unit-tests without network.
type Fetcher interface {
	// FetchKEV returns the full CISA KEV catalog plus its version and release date.
	FetchKEV(ctx context.Context) ([]KEVEntry, string, string, error)
	// FetchCVEsSince returns CVEs modified since `since` plus the new high-water mark.
	FetchCVEsSince(ctx context.Context, since time.Time) ([]CVE, time.Time, error)
	// FetchCWEs returns the MITRE CWE catalog plus its version.
	FetchCWEs(ctx context.Context) ([]CWE, string, error)
}

// Endpoints are the source URLs (env-overridable).
type Endpoints struct {
	KEVURL string
	NVDURL string
	CWEURL string
	APIKey string // optional NVD API key (higher rate limit)
}

// DefaultEndpoints reads the authoritative URLs (CARDINALIZE_INTEL_* overrides).
func DefaultEndpoints() Endpoints {
	get := func(k, d string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return d
	}
	return Endpoints{
		KEVURL: get("CARDINALIZE_INTEL_KEV_URL", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
		NVDURL: get("CARDINALIZE_INTEL_NVD_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0"),
		CWEURL: get("CARDINALIZE_INTEL_CWE_URL", "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"),
		APIKey: os.Getenv("CARDINALIZE_INTEL_NVD_API_KEY"),
	}
}

// httpDoer is the minimal HTTP surface (so tests inject a stub).
type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// HTTPFetcher fetches from the real endpoints.
type HTTPFetcher struct {
	ep   Endpoints
	http httpDoer
	// MaxCVEPages caps NVD pagination per refresh (0 = default 5 pages * 2000 = 10k/refresh).
	MaxCVEPages int
}

// NewHTTPFetcher builds a fetcher over the given endpoints (nil client = default).
func NewHTTPFetcher(ep Endpoints, client httpDoer) *HTTPFetcher {
	if client == nil {
		client = &http.Client{Timeout: 120 * time.Second}
	}
	return &HTTPFetcher{ep: ep, http: client, MaxCVEPages: 5}
}

func (f *HTTPFetcher) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Cardinalize-Intel/1.0")
	if f.ep.APIKey != "" && strings.Contains(u, "nvd.nist.gov") {
		req.Header.Set("apiKey", f.ep.APIKey)
	}
	resp, err := f.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("GET %s: HTTP %d", u, resp.StatusCode)
	}
	return body, nil
}

// FetchKEV downloads and parses the CISA KEV feed.
func (f *HTTPFetcher) FetchKEV(ctx context.Context) ([]KEVEntry, string, string, error) {
	body, err := f.get(ctx, f.ep.KEVURL)
	if err != nil {
		return nil, "", "", err
	}
	return ParseKEV(body)
}

// FetchCVEsSince pulls NVD CVEs modified since `since` (paginated), returning the new
// high-water mark (the max lastModified seen, or `since` if nothing newer).
func (f *HTTPFetcher) FetchCVEsSince(ctx context.Context, since time.Time) ([]CVE, time.Time, error) {
	if since.IsZero() {
		since = time.Now().UTC().AddDate(0, 0, -7) // first run: last 7 days
	}
	end := time.Now().UTC()
	if end.Sub(since) > 120*24*time.Hour {
		end = since.Add(120 * 24 * time.Hour) // NVD caps a window at 120 days
	}
	var all []CVE
	highWater := since
	startIndex := 0
	// NVD rate-limits hard without an API key (recommended ~6s between requests; ~0.6s
	// with a key). Pacing the pages avoids the 503s that would otherwise truncate a sync.
	pageDelay := 6 * time.Second
	if f.ep.APIKey != "" {
		pageDelay = 1 * time.Second
	}
	for page := 0; page < f.MaxCVEPages; page++ {
		if page > 0 {
			select {
			case <-ctx.Done():
				return all, highWater, ctx.Err()
			case <-time.After(pageDelay):
			}
		}
		q := url.Values{}
		q.Set("lastModStartDate", since.Format("2006-01-02T15:04:05.000Z07:00"))
		q.Set("lastModEndDate", end.Format("2006-01-02T15:04:05.000Z07:00"))
		q.Set("resultsPerPage", "2000")
		q.Set("startIndex", fmt.Sprintf("%d", startIndex))
		body, err := f.get(ctx, f.ep.NVDURL+"?"+q.Encode())
		if err != nil {
			return all, highWater, err
		}
		cves, total, err := ParseNVDPage(body)
		if err != nil {
			return all, highWater, err
		}
		for _, c := range cves {
			all = append(all, c)
			if t, err := time.Parse(time.RFC3339, c.LastModified); err == nil && t.After(highWater) {
				highWater = t
			}
		}
		startIndex += len(cves)
		if len(cves) == 0 || startIndex >= total {
			break
		}
	}
	return all, highWater, nil
}

// FetchCWEs downloads and parses the MITRE CWE catalog zip.
func (f *HTTPFetcher) FetchCWEs(ctx context.Context) ([]CWE, string, error) {
	body, err := f.get(ctx, f.ep.CWEURL)
	if err != nil {
		return nil, "", err
	}
	return ParseCWEZip(body)
}

// ---------------------------------------------------------------------------
// parsers (exported for testing against sample payloads)
// ---------------------------------------------------------------------------

// ParseKEV parses a CISA KEV feed body.
func ParseKEV(body []byte) ([]KEVEntry, string, string, error) {
	var doc struct {
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CveID             string `json:"cveID"`
			VendorProject     string `json:"vendorProject"`
			Product           string `json:"product"`
			VulnerabilityName string `json:"vulnerabilityName"`
			DateAdded         string `json:"dateAdded"`
			ShortDescription  string `json:"shortDescription"`
			RequiredAction    string `json:"requiredAction"`
			DueDate           string `json:"dueDate"`
			KnownRansomware   string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, "", "", err
	}
	out := make([]KEVEntry, 0, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		out = append(out, KEVEntry{
			CVEID: v.CveID, VendorProject: v.VendorProject, Product: v.Product,
			VulnerabilityName: v.VulnerabilityName, DateAdded: v.DateAdded,
			ShortDescription: v.ShortDescription, RequiredAction: v.RequiredAction,
			DueDate: v.DueDate, KnownRansomware: v.KnownRansomware,
		})
	}
	return out, doc.CatalogVersion, doc.DateReleased, nil
}

// ParseNVDPage parses one NVD 2.0 response page, returning its CVEs and totalResults.
func ParseNVDPage(body []byte) ([]CVE, int, error) {
	var doc struct {
		TotalResults    int `json:"totalResults"`
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				Published    string `json:"published"`
				LastModified string `json:"lastModified"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics struct {
					CVSSMetricV31 []nvdMetric `json:"cvssMetricV31"`
					CVSSMetricV30 []nvdMetric `json:"cvssMetricV30"`
				} `json:"metrics"`
				Weaknesses []struct {
					Description []struct {
						Value string `json:"value"`
					} `json:"description"`
				} `json:"weaknesses"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, 0, err
	}
	now := time.Now().UTC()
	out := make([]CVE, 0, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		c := CVE{ID: v.CVE.ID, Published: v.CVE.Published, LastModified: v.CVE.LastModified, FetchedAt: now}
		for _, d := range v.CVE.Descriptions {
			if d.Lang == "en" {
				c.Description = d.Value
				break
			}
		}
		metric := firstMetric(v.CVE.Metrics.CVSSMetricV31, v.CVE.Metrics.CVSSMetricV30)
		if metric != nil {
			c.CVSSScore = metric.CVSSData.BaseScore
			c.CVSSSeverity = metric.CVSSData.BaseSeverity
			c.CVSSVector = metric.CVSSData.VectorString
		}
		seen := map[string]bool{}
		for _, w := range v.CVE.Weaknesses {
			for _, d := range w.Description {
				if strings.HasPrefix(d.Value, "CWE-") && !seen[d.Value] {
					seen[d.Value] = true
					c.CWEs = append(c.CWEs, d.Value)
				}
			}
		}
		out = append(out, c)
	}
	return out, doc.TotalResults, nil
}

type nvdMetric struct {
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

func firstMetric(a, b []nvdMetric) *nvdMetric {
	if len(a) > 0 {
		return &a[0]
	}
	if len(b) > 0 {
		return &b[0]
	}
	return nil
}

// ParseCWEZip parses a MITRE CWE catalog zip (cwec_latest.xml.zip).
func ParseCWEZip(body []byte) ([]CWE, string, error) {
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, "", err
	}
	for _, zf := range zr.File {
		if !strings.HasSuffix(zf.Name, ".xml") {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, "", err
		}
		xmlBytes, _ := io.ReadAll(rc)
		rc.Close()
		return ParseCWEXML(xmlBytes)
	}
	return nil, "", fmt.Errorf("no .xml in CWE zip")
}

// ParseCWEXML parses the MITRE CWE catalog XML.
func ParseCWEXML(body []byte) ([]CWE, string, error) {
	var doc struct {
		Version    string `xml:"Version,attr"`
		Weaknesses struct {
			Weakness []struct {
				ID          string `xml:"ID,attr"`
				Name        string `xml:"Name,attr"`
				Abstraction string `xml:"Abstraction,attr"`
				Status      string `xml:"Status,attr"`
			} `xml:"Weakness"`
		} `xml:"Weaknesses"`
	}
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil, "", err
	}
	out := make([]CWE, 0, len(doc.Weaknesses.Weakness))
	for _, w := range doc.Weaknesses.Weakness {
		out = append(out, CWE{ID: "CWE-" + w.ID, Name: w.Name, Abstraction: w.Abstraction, Status: w.Status})
	}
	return out, doc.Version, nil
}
