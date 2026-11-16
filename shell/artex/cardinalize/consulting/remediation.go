package consulting

import (
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
)

// RemediationStatus is the lifecycle state of a finding's fix.
type RemediationStatus string

const (
	RemOpen          RemediationStatus = "open"
	RemInProgress    RemediationStatus = "in_progress"
	RemFixed         RemediationStatus = "fixed"
	RemRetestPassed  RemediationStatus = "retest_passed"
	RemRetestFailed  RemediationStatus = "retest_failed"
	RemRiskAccepted  RemediationStatus = "risk_accepted"
	RemFalsePositive RemediationStatus = "false_positive"
)

// DefaultSLADays is the calendar-days-to-fix SLA by severity (a common consulting default).
var DefaultSLADays = map[models.Severity]int{
	models.SeverityCritical: 7,
	models.SeverityHigh:     30,
	models.SeverityMedium:   90,
	models.SeverityLow:      180,
	models.SeverityInfo:     365,
}

var openStates = map[RemediationStatus]bool{RemOpen: true, RemInProgress: true, RemRetestFailed: true}
var closedStates = map[RemediationStatus]bool{RemRetestPassed: true, RemRiskAccepted: true, RemFalsePositive: true}

// today returns the current UTC date (midnight).
func today() time.Time {
	n := time.Now().UTC()
	return time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, time.UTC)
}

func slaDays(sla map[models.Severity]int, sev models.Severity) int {
	if d, ok := sla[sev]; ok {
		return d
	}
	return 90
}

// RemediationItem tracks one finding's fix: owner, severity-driven SLA due date,
// status and retest outcome.
type RemediationItem struct {
	FindingID  string            `json:"finding_id"`
	Title      string            `json:"title"`
	Severity   models.Severity   `json:"severity"`
	Status     RemediationStatus `json:"status"`
	Owner      string            `json:"owner,omitempty"`
	OpenedOn   time.Time         `json:"opened_on"`
	DueDate    time.Time         `json:"due_date"`
	RetestNote string            `json:"retest_note,omitempty"`
}

// IsOpen reports whether the item is in an open state.
func (i *RemediationItem) IsOpen() bool { return openStates[i.Status] }

// IsOverdue reports whether an open item is past its due date as of `at` (zero = today).
func (i *RemediationItem) IsOverdue(at time.Time) bool {
	if !i.IsOpen() || i.DueDate.IsZero() {
		return false
	}
	day := at
	if day.IsZero() {
		day = today()
	}
	return day.After(i.DueDate)
}

// RemediationTracker holds items keyed by finding id and summarizes posture.
type RemediationTracker struct {
	sla   map[models.Severity]int
	items map[string]*RemediationItem
	order []string
}

// NewRemediationTracker returns a tracker using the given SLA (nil = defaults).
func NewRemediationTracker(sla map[models.Severity]int) *RemediationTracker {
	if sla == nil {
		sla = DefaultSLADays
	}
	return &RemediationTracker{sla: sla, items: map[string]*RemediationItem{}}
}

// TrackerFromFindings builds a tracker seeded with one item per finding.
func TrackerFromFindings(findings []models.Finding, sla map[models.Severity]int) *RemediationTracker {
	t := NewRemediationTracker(sla)
	for _, f := range findings {
		t.Add(f, "")
	}
	return t
}

// Add creates an item for a finding (with its severity-driven due date) and returns it.
func (t *RemediationTracker) Add(f models.Finding, owner string) *RemediationItem {
	opened := today()
	item := &RemediationItem{
		FindingID: f.ID,
		Title:     f.Title,
		Severity:  f.Severity,
		Status:    RemOpen,
		Owner:     owner,
		OpenedOn:  opened,
		DueDate:   opened.AddDate(0, 0, slaDays(t.sla, f.Severity)),
	}
	if _, ok := t.items[f.ID]; !ok {
		t.order = append(t.order, f.ID)
	}
	t.items[f.ID] = item
	return item
}

// Get returns the item for a finding id, or nil.
func (t *RemediationTracker) Get(findingID string) *RemediationItem { return t.items[findingID] }

// SetStatus updates an item's status (and optional retest note). No-op if absent.
func (t *RemediationTracker) SetStatus(findingID string, status RemediationStatus, retestNote string) *RemediationItem {
	item := t.items[findingID]
	if item == nil {
		return nil
	}
	item.Status = status
	if retestNote != "" {
		item.RetestNote = retestNote
	}
	return item
}

// Assign sets an item's owner. No-op if absent.
func (t *RemediationTracker) Assign(findingID, owner string) *RemediationItem {
	item := t.items[findingID]
	if item == nil {
		return nil
	}
	item.Owner = owner
	return item
}

// Items returns the tracked items in insertion order.
func (t *RemediationTracker) Items() []*RemediationItem {
	out := make([]*RemediationItem, 0, len(t.order))
	for _, id := range t.order {
		out = append(out, t.items[id])
	}
	return out
}

// RemediationSummary is the posture snapshot for a remediation dashboard.
type RemediationSummary struct {
	Total          int            `json:"total"`
	Open           int            `json:"open"`
	Closed         int            `json:"closed"`
	Overdue        int            `json:"overdue"`
	OpenBySeverity map[string]int `json:"open_by_severity"`
	RetestPassRate *float64       `json:"retest_pass_rate"` // nil when nothing retested yet
}

// Summary computes posture as of `at` (zero = today).
func (t *RemediationTracker) Summary(at time.Time) RemediationSummary {
	s := RemediationSummary{OpenBySeverity: map[string]int{}}
	var retested, passed int
	for _, i := range t.Items() {
		s.Total++
		switch {
		case i.IsOpen():
			s.Open++
			s.OpenBySeverity[string(i.Severity)]++
			if i.IsOverdue(at) {
				s.Overdue++
			}
		case closedStates[i.Status]:
			s.Closed++
		}
		if i.Status == RemRetestPassed || i.Status == RemRetestFailed {
			retested++
		}
		if i.Status == RemRetestPassed {
			passed++
		}
	}
	if retested > 0 {
		rate := float64(passed) / float64(retested)
		s.RetestPassRate = &rate
	}
	return s
}
