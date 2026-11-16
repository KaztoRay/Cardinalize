// Package consulting adds the security-consulting layer on top of Cardinalize's
// verified findings: compliance mapping + gap analysis, remediation tracking, an
// evidence-grounded consulting report, and a grounded advisory assistant.
//
// Go port of the Python cardinalize.consulting.
//
// ANTI-HALLUCINATION STANCE: the compliance table ships only well-established
// CWE→control mappings for common web/application vulnerability classes (OWASP Top 10
// 2021, OWASP ASVS 4.0, PCI-DSS 4.0, ISO/IEC 27001:2022, NIST SP 800-53 r5). A finding
// whose CWE is not curated is reported as "unmapped" rather than guessed. The mappings
// are indicative references to accelerate an assessment — not a certification.
package consulting

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/cardinalize/models"
)

// Frameworks are the control frameworks references are emitted for.
var Frameworks = []string{"owasp_top10_2021", "owasp_asvs_40", "pci_dss_40", "iso27001_2022", "nist_80053_r5"}

// ControlRef is one indicative control reference for a finding.
type ControlRef struct {
	Framework string `json:"framework"`
	ControlID string `json:"control_id"`
	Title     string `json:"title"`
}

// Cite renders the reference as "framework:control_id (title)".
func (c ControlRef) Cite() string {
	return fmt.Sprintf("%s:%s (%s)", c.Framework, c.ControlID, c.Title)
}

func ref(fw, id, title string) ControlRef { return ControlRef{fw, id, title} }

// cweControls maps a normalized "CWE-###" to curated control references.
var cweControls = map[string][]ControlRef{
	"CWE-89": { // SQL Injection
		ref("owasp_top10_2021", "A03:2021", "Injection"),
		ref("owasp_asvs_40", "V5.3.4", "Parameterized queries / ORM"),
		ref("pci_dss_40", "6.2.4", "Prevent injection flaws in software"),
		ref("iso27001_2022", "A.8.28", "Secure coding"),
		ref("nist_80053_r5", "SI-10", "Information Input Validation"),
	},
	"CWE-78": { // OS Command Injection
		ref("owasp_top10_2021", "A03:2021", "Injection"),
		ref("owasp_asvs_40", "V5.3.8", "OS command injection prevention"),
		ref("pci_dss_40", "6.2.4", "Prevent injection flaws in software"),
		ref("iso27001_2022", "A.8.28", "Secure coding"),
		ref("nist_80053_r5", "SI-10", "Information Input Validation"),
	},
	"CWE-79": { // Cross-site Scripting
		ref("owasp_top10_2021", "A03:2021", "Injection"),
		ref("owasp_asvs_40", "V5.3.3", "Context-aware output encoding (XSS)"),
		ref("pci_dss_40", "6.2.4", "Prevent XSS in software"),
		ref("iso27001_2022", "A.8.28", "Secure coding"),
		ref("nist_80053_r5", "SI-10", "Information Input Validation"),
	},
	"CWE-352": { // CSRF
		ref("owasp_top10_2021", "A01:2021", "Broken Access Control"),
		ref("owasp_asvs_40", "V4.2.2", "Anti-CSRF protection"),
		ref("iso27001_2022", "A.8.28", "Secure coding"),
		ref("nist_80053_r5", "SC-8", "Transmission Confidentiality/Integrity"),
	},
	"CWE-639": { // IDOR / authorization bypass
		ref("owasp_top10_2021", "A01:2021", "Broken Access Control"),
		ref("owasp_asvs_40", "V4.2.1", "Object-level authorization"),
		ref("pci_dss_40", "7.2", "Access control by least privilege"),
		ref("iso27001_2022", "A.8.3", "Information access restriction"),
		ref("nist_80053_r5", "AC-3", "Access Enforcement"),
	},
	"CWE-285": { // Improper Authorization
		ref("owasp_top10_2021", "A01:2021", "Broken Access Control"),
		ref("owasp_asvs_40", "V4.1.1", "Access control enforced server-side"),
		ref("pci_dss_40", "7.2", "Access control by least privilege"),
		ref("iso27001_2022", "A.8.3", "Information access restriction"),
		ref("nist_80053_r5", "AC-3", "Access Enforcement"),
	},
	"CWE-287": { // Improper Authentication
		ref("owasp_top10_2021", "A07:2021", "Identification and Authentication Failures"),
		ref("owasp_asvs_40", "V2.1", "Authentication"),
		ref("pci_dss_40", "8.3", "Strong authentication"),
		ref("iso27001_2022", "A.5.17", "Authentication information"),
		ref("nist_80053_r5", "IA-2", "Identification and Authentication"),
	},
	"CWE-918": { // SSRF
		ref("owasp_top10_2021", "A10:2021", "Server-Side Request Forgery"),
		ref("owasp_asvs_40", "V12.6", "SSRF protection"),
		ref("iso27001_2022", "A.8.28", "Secure coding"),
		ref("nist_80053_r5", "SC-7", "Boundary Protection"),
	},
	"CWE-22": { // Path Traversal
		ref("owasp_top10_2021", "A01:2021", "Broken Access Control"),
		ref("owasp_asvs_40", "V12.3.1", "File path / directory traversal"),
		ref("iso27001_2022", "A.8.28", "Secure coding"),
		ref("nist_80053_r5", "SI-10", "Information Input Validation"),
	},
	"CWE-502": { // Insecure Deserialization
		ref("owasp_top10_2021", "A08:2021", "Software and Data Integrity Failures"),
		ref("owasp_asvs_40", "V5.5.1", "Deserialization of untrusted data"),
		ref("iso27001_2022", "A.8.28", "Secure coding"),
		ref("nist_80053_r5", "SI-10", "Information Input Validation"),
	},
	"CWE-327": { // Broken/Risky Crypto
		ref("owasp_top10_2021", "A02:2021", "Cryptographic Failures"),
		ref("owasp_asvs_40", "V6.2", "Algorithms"),
		ref("pci_dss_40", "4.2", "Strong cryptography in transit"),
		ref("iso27001_2022", "A.8.24", "Use of cryptography"),
		ref("nist_80053_r5", "SC-13", "Cryptographic Protection"),
	},
	"CWE-200": { // Information Exposure
		ref("owasp_top10_2021", "A01:2021", "Broken Access Control"),
		ref("owasp_asvs_40", "V14.3.2", "No sensitive data in responses/errors"),
		ref("iso27001_2022", "A.8.12", "Data leakage prevention"),
		ref("nist_80053_r5", "SC-28", "Protection of Information at Rest"),
	},
	"CWE-16": { // Security Misconfiguration
		ref("owasp_top10_2021", "A05:2021", "Security Misconfiguration"),
		ref("owasp_asvs_40", "V14.1", "Build and deploy configuration"),
		ref("pci_dss_40", "2.2", "Secure configuration standards"),
		ref("iso27001_2022", "A.8.9", "Configuration management"),
		ref("nist_80053_r5", "CM-6", "Configuration Settings"),
	},
	"CWE-1021": { // Clickjacking
		ref("owasp_top10_2021", "A05:2021", "Security Misconfiguration"),
		ref("owasp_asvs_40", "V14.4.3", "Content-Security-Policy / framing"),
		ref("iso27001_2022", "A.8.9", "Configuration management"),
	},
}

// classToCWE maps a vuln_class slug to a representative CWE for findings with no CWE.
var classToCWE = map[string]string{
	"sqli": "CWE-89", "sql_injection": "CWE-89",
	"rce": "CWE-78", "command_injection": "CWE-78", "os_command_injection": "CWE-78",
	"xss": "CWE-79", "reflected_xss": "CWE-79", "stored_xss": "CWE-79",
	"csrf": "CWE-352",
	"idor": "CWE-639", "bola": "CWE-639",
	"authz": "CWE-285", "broken_access_control": "CWE-285", "privilege_escalation": "CWE-285",
	"auth": "CWE-287", "authentication": "CWE-287", "broken_auth": "CWE-287",
	"ssrf":           "CWE-918",
	"path_traversal": "CWE-22", "lfi": "CWE-22", "directory_traversal": "CWE-22",
	"deserialization": "CWE-502", "insecure_deserialization": "CWE-502",
	"crypto": "CWE-327", "weak_crypto": "CWE-327", "cryptographic_failure": "CWE-327",
	"info_disclosure": "CWE-200", "information_disclosure": "CWE-200", "info_leak": "CWE-200",
	"misconfig": "CWE-16", "security_misconfiguration": "CWE-16",
	"clickjacking": "CWE-1021",
}

func normalizeCWE(f models.Finding) string {
	if f.CWE != "" {
		s := strings.ToUpper(strings.TrimSpace(f.CWE))
		if strings.HasPrefix(s, "CWE-") {
			return s
		}
		if _, err := strconv.Atoi(s); err == nil {
			return "CWE-" + s
		}
	}
	if cwe, ok := classToCWE[strings.ToLower(strings.TrimSpace(f.VulnClass))]; ok {
		return cwe
	}
	return ""
}

// MapFinding returns the control references for a finding, or nil if its class/CWE is
// not curated.
func MapFinding(f models.Finding) []ControlRef {
	cwe := normalizeCWE(f)
	if cwe == "" {
		return nil
	}
	refs := cweControls[cwe]
	out := make([]ControlRef, len(refs))
	copy(out, refs)
	return out
}

// GapAnalysis records, per framework, which controls have findings against them and
// which findings mapped to nothing.
type GapAnalysis struct {
	Framework            string              `json:"framework"`
	ControlsWithFindings map[string][]string `json:"controls_with_findings"` // control_id -> finding ids
	UnmappedFindings     []string            `json:"unmapped_findings"`
}

// AffectedControlCount is the number of controls with at least one finding.
func (g GapAnalysis) AffectedControlCount() int { return len(g.ControlsWithFindings) }

// ComplianceMapper maps findings to frameworks and reports affected controls.
type ComplianceMapper struct {
	Frameworks []string
}

// NewComplianceMapper returns a mapper over the default frameworks.
func NewComplianceMapper() *ComplianceMapper {
	return &ComplianceMapper{Frameworks: append([]string{}, Frameworks...)}
}

func (m *ComplianceMapper) known(framework string) bool {
	for _, fw := range m.Frameworks {
		if fw == framework {
			return true
		}
	}
	return false
}

// GapAnalysis computes the gap view for one framework: which of its controls have
// findings, and which findings mapped to nothing in any framework.
func (m *ComplianceMapper) GapAnalysis(findings []models.Finding, framework string) (GapAnalysis, error) {
	if !m.known(framework) {
		return GapAnalysis{}, fmt.Errorf("unknown framework %q; known: %v", framework, m.Frameworks)
	}
	gap := GapAnalysis{Framework: framework, ControlsWithFindings: map[string][]string{}}
	for _, f := range findings {
		all := MapFinding(f)
		var refs []ControlRef
		for _, r := range all {
			if r.Framework == framework {
				refs = append(refs, r)
			}
		}
		if len(refs) == 0 {
			if len(all) == 0 {
				gap.UnmappedFindings = append(gap.UnmappedFindings, f.ID)
			}
			continue
		}
		for _, r := range refs {
			gap.ControlsWithFindings[r.ControlID] = append(gap.ControlsWithFindings[r.ControlID], f.ID)
		}
	}
	return gap, nil
}

// AllGaps computes the gap view for every known framework.
func (m *ComplianceMapper) AllGaps(findings []models.Finding) map[string]GapAnalysis {
	out := map[string]GapAnalysis{}
	for _, fw := range m.Frameworks {
		g, _ := m.GapAnalysis(findings, fw)
		out[fw] = g
	}
	return out
}

// CoverageNote is the standard disclaimer about indicative mappings.
func (m *ComplianceMapper) CoverageNote() string {
	return "Control references are indicative mappings (OWASP Top 10 2021, OWASP ASVS 4.0, " +
		"PCI-DSS 4.0, ISO/IEC 27001:2022, NIST SP 800-53 r5) provided to accelerate an assessment. " +
		"They are not a certification and must be validated by a qualified assessor. Findings whose " +
		"class is outside the curated mapping table are listed as 'unmapped' rather than assigned a " +
		"guessed control."
}
