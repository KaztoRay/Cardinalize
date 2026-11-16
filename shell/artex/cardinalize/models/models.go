// Package models holds the shared domain vocabulary used across every Cardinalize
// layer — safety, verification, engine adapters, consulting and reporting all agree
// here on what a Target, an Action, a piece of Evidence and a Finding are.
//
// This is the Go port of the original Python cardinalize.models; the JSON field
// names are kept identical so persisted/serialized data stays compatible.
package models

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// id / time helpers
// ---------------------------------------------------------------------------

// newID returns "<prefix>_<12 hex>" — a short, collision-resistant id.
func newID(prefix string) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing is catastrophic; fall back to a time seed so we
		// never hand out an empty id.
		return fmt.Sprintf("%s_%012x", prefix, time.Now().UnixNano())
	}
	return prefix + "_" + hex.EncodeToString(b)
}

func utcNow() time.Time { return time.Now().UTC() }

// ---------------------------------------------------------------------------
// Enumerations
// ---------------------------------------------------------------------------

// RiskTier is the risk of an action — it drives the approval gate.
type RiskTier string

const (
	// RiskPassive sends no packets to the target (OSINT, passive DNS, reading given source).
	RiskPassive RiskTier = "passive"
	// RiskActive is benign interaction (port probe, crawl, fingerprint).
	RiskActive RiskTier = "active"
	// RiskIntrusive could affect the target (fuzzing, auth attempts, heavy scanning).
	RiskIntrusive RiskTier = "intrusive"
	// RiskExploit attempts to trigger/prove a vulnerability (payloads, PoC execution).
	RiskExploit RiskTier = "exploit"
)

// Level is the ordered severity of the tier (passive=0 … exploit=3).
func (r RiskTier) Level() int {
	switch r {
	case RiskPassive:
		return 0
	case RiskActive:
		return 1
	case RiskIntrusive:
		return 2
	case RiskExploit:
		return 3
	default:
		return -1
	}
}

// Valid reports whether the tier is one of the known values.
func (r RiskTier) Valid() bool { return r.Level() >= 0 }

// Phase is the stage of an engagement an action belongs to.
type Phase string

const (
	PhaseRecon          Phase = "recon"
	PhaseVulnHypothesis Phase = "vuln_hypothesis"
	PhaseAttackPath     Phase = "attack_path"
	PhaseExploit        Phase = "exploit"
	PhaseVerify         Phase = "verify"
	PhaseReport         Phase = "report"
)

// Severity is the impact rating of a finding.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Rank orders severities (info=0 … critical=4) for sorting/reporting.
func (s Severity) Rank() int {
	switch s {
	case SeverityInfo:
		return 0
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	default:
		return -1
	}
}

// VerificationStatus is the grade the verification layer applies. The LLM never
// sets Confirmed — only the deterministic verifier does.
type VerificationStatus string

const (
	// StatusUnverified is a raw hypothesis, no verification run yet.
	StatusUnverified VerificationStatus = "unverified"
	// StatusPlausible has some supporting evidence, not reproducibly proven.
	StatusPlausible VerificationStatus = "plausible"
	// StatusConfirmed passed multi-gate verification and was reproduced.
	StatusConfirmed VerificationStatus = "confirmed"
	// StatusRefuted was disproved by adversarial disconfirmation.
	StatusRefuted VerificationStatus = "refuted"
)

// EvidenceKind is the type of artifact a piece of evidence carries.
type EvidenceKind string

const (
	EvidenceHTTPExchange  EvidenceKind = "http_exchange"
	EvidenceCommandOutput EvidenceKind = "command_output"
	EvidencePOCResult     EvidenceKind = "poc_result"
	EvidenceScreenshot    EvidenceKind = "screenshot"
	EvidenceDiff          EvidenceKind = "diff"
	EvidenceFile          EvidenceKind = "file"
	EvidenceNote          EvidenceKind = "note"
)

// ---------------------------------------------------------------------------
// Target
// ---------------------------------------------------------------------------

// Target is a single thing under test. Value is the raw host/ip/cidr/url string.
type Target struct {
	Value string `json:"value"`
	Kind  string `json:"kind"` // host | ip | cidr | url | domain_wildcard | unknown
	Note  string `json:"note,omitempty"`
}

// NewTarget builds a Target with the default kind ("unknown").
func NewTarget(value string) Target { return Target{Value: value, Kind: "unknown"} }

// ---------------------------------------------------------------------------
// Action — what an agent wants to do; the unit the safety layer gates.
// ---------------------------------------------------------------------------

// Action is a single operation an engine adapter will run, gated by risk.
type Action struct {
	ID          string         `json:"id"`
	Engine      string         `json:"engine"`
	Kind        string         `json:"kind"`
	Risk        RiskTier       `json:"risk"`
	Target      Target         `json:"target"`
	Phase       Phase          `json:"phase"`
	Description string         `json:"description"`
	Params      map[string]any `json:"params"`
	CreatedAt   time.Time      `json:"created_at"`
}

// NewAction builds an Action with a fresh id, now() timestamp and recon phase.
func NewAction(engine, kind string, risk RiskTier, target Target) *Action {
	return &Action{
		ID:        newID("act"),
		Engine:    engine,
		Kind:      kind,
		Risk:      risk,
		Target:    target,
		Phase:     PhaseRecon,
		Params:    map[string]any{},
		CreatedAt: utcNow(),
	}
}

// ---------------------------------------------------------------------------
// Evidence — the only thing a finding is allowed to be built on.
// ---------------------------------------------------------------------------

// Evidence is one collected artifact (an HTTP exchange, command output, PoC result…).
type Evidence struct {
	ID             string         `json:"id"`
	Kind           EvidenceKind   `json:"kind"`
	Summary        string         `json:"summary"`
	Data           map[string]any `json:"data"`
	SourceActionID string         `json:"source_action_id,omitempty"`
	CollectedAt    time.Time      `json:"collected_at"`
	SHA256         string         `json:"sha256,omitempty"`
}

// NewEvidence builds an Evidence with a fresh id and now() timestamp.
func NewEvidence(kind EvidenceKind, summary string) *Evidence {
	return &Evidence{
		ID:          newID("ev"),
		Kind:        kind,
		Summary:     summary,
		Data:        map[string]any{},
		CollectedAt: utcNow(),
	}
}

// Sealed returns a copy with a content hash, making the artifact tamper-evident.
// The hash covers kind, summary and the data map (ordered), mirroring the Python
// implementation's blob so hashes stay comparable.
func (e Evidence) Sealed() Evidence {
	cp := e
	cp.SHA256 = e.contentHash()
	return cp
}

func (e Evidence) contentHash() string {
	keys := make([]string, 0, len(e.Data))
	for k := range e.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(string(e.Kind))
	b.WriteString("|")
	b.WriteString(e.Summary)
	b.WriteString("|[")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(" ")
		}
		fmt.Fprintf(&b, "(%q, %v)", k, e.Data[k])
	}
	b.WriteString("]")
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// Finding
// ---------------------------------------------------------------------------

// Finding is a potential or confirmed vulnerability. Confidence, Reproductions
// and Status are set by the verifier, never by the LLM. Hypothesis holds the
// LLM's raw claim, kept clearly separate from verified fact.
type Finding struct {
	ID            string             `json:"id"`
	Title         string             `json:"title"`
	VulnClass     string             `json:"vuln_class"`
	CWE           string             `json:"cwe,omitempty"`
	Severity      Severity           `json:"severity"`
	Target        Target             `json:"target"`
	Status        VerificationStatus `json:"status"`
	Confidence    float64            `json:"confidence"`
	Reproductions int                `json:"reproductions"`
	EvidenceIDs   []string           `json:"evidence_ids"`
	Hypothesis    string             `json:"hypothesis"`
	ReproSteps    []string           `json:"repro_steps"`
	CVSSVector    string             `json:"cvss_vector,omitempty"`
	Remediation   string             `json:"remediation,omitempty"`
	Refutation    string             `json:"refutation,omitempty"`
	CreatedAt     time.Time          `json:"created_at"`
}

// NewFinding builds an unverified Finding with a fresh id and now() timestamp.
func NewFinding(title, vulnClass string, severity Severity, target Target) *Finding {
	return &Finding{
		ID:          newID("find"),
		Title:       title,
		VulnClass:   vulnClass,
		Severity:    severity,
		Target:      target,
		Status:      StatusUnverified,
		EvidenceIDs: []string{},
		ReproSteps:  []string{},
		CreatedAt:   utcNow(),
	}
}

// IsReportable reports whether the finding passed verification (Confirmed only).
func (f Finding) IsReportable() bool { return f.Status == StatusConfirmed }
