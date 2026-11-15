"""Map findings to control frameworks and compute a gap analysis.

ANTI-HALLUCINATION STANCE: this module ships only well-established CWE→control mappings
for common web/application vulnerability classes (OWASP Top 10 2021, OWASP ASVS 4.0,
PCI-DSS 4.0 §6.2.4/§6.5 lineage, ISO/IEC 27001:2022 Annex A, NIST SP 800-53 Rev.5).
A finding whose CWE is not in the curated table is reported as ``unmapped`` rather than
guessed. The mappings are indicative control references to accelerate an assessment;
they are NOT a certification and must be validated by a qualified assessor. Every
control reference records which framework and control id it is, so a report can cite it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cardinalize.models import Finding

# Frameworks we emit references for.
FRAMEWORKS = ("owasp_top10_2021", "owasp_asvs_40", "pci_dss_40", "iso27001_2022", "nist_80053_r5")


@dataclass(frozen=True)
class ControlRef:
    framework: str
    control_id: str
    title: str

    def cite(self) -> str:
        return f"{self.framework}:{self.control_id} ({self.title})"


# Curated CWE -> control references. Keys are normalized "CWE-###".
# Sources: OWASP Top 10 2021, OWASP ASVS 4.0.3, PCI-DSS v4.0, ISO/IEC 27001:2022 Annex A,
# NIST SP 800-53 Rev.5. Kept deliberately to high-confidence, widely-cited mappings.
_CWE_CONTROLS: dict[str, list[ControlRef]] = {
    "CWE-89": [  # SQL Injection
        ControlRef("owasp_top10_2021", "A03:2021", "Injection"),
        ControlRef("owasp_asvs_40", "V5.3.4", "Parameterized queries / ORM"),
        ControlRef("pci_dss_40", "6.2.4", "Prevent injection flaws in software"),
        ControlRef("iso27001_2022", "A.8.28", "Secure coding"),
        ControlRef("nist_80053_r5", "SI-10", "Information Input Validation"),
    ],
    "CWE-78": [  # OS Command Injection
        ControlRef("owasp_top10_2021", "A03:2021", "Injection"),
        ControlRef("owasp_asvs_40", "V5.3.8", "OS command injection prevention"),
        ControlRef("pci_dss_40", "6.2.4", "Prevent injection flaws in software"),
        ControlRef("iso27001_2022", "A.8.28", "Secure coding"),
        ControlRef("nist_80053_r5", "SI-10", "Information Input Validation"),
    ],
    "CWE-79": [  # Cross-site Scripting
        ControlRef("owasp_top10_2021", "A03:2021", "Injection"),
        ControlRef("owasp_asvs_40", "V5.3.3", "Context-aware output encoding (XSS)"),
        ControlRef("pci_dss_40", "6.2.4", "Prevent XSS in software"),
        ControlRef("iso27001_2022", "A.8.28", "Secure coding"),
        ControlRef("nist_80053_r5", "SI-10", "Information Input Validation"),
    ],
    "CWE-352": [  # CSRF
        ControlRef("owasp_top10_2021", "A01:2021", "Broken Access Control"),
        ControlRef("owasp_asvs_40", "V4.2.2", "Anti-CSRF protection"),
        ControlRef("iso27001_2022", "A.8.28", "Secure coding"),
        ControlRef("nist_80053_r5", "SC-8", "Transmission Confidentiality/Integrity"),
    ],
    "CWE-639": [  # IDOR / authorization bypass
        ControlRef("owasp_top10_2021", "A01:2021", "Broken Access Control"),
        ControlRef("owasp_asvs_40", "V4.2.1", "Object-level authorization"),
        ControlRef("pci_dss_40", "7.2", "Access control by least privilege"),
        ControlRef("iso27001_2022", "A.8.3", "Information access restriction"),
        ControlRef("nist_80053_r5", "AC-3", "Access Enforcement"),
    ],
    "CWE-285": [  # Improper Authorization
        ControlRef("owasp_top10_2021", "A01:2021", "Broken Access Control"),
        ControlRef("owasp_asvs_40", "V4.1.1", "Access control enforced server-side"),
        ControlRef("pci_dss_40", "7.2", "Access control by least privilege"),
        ControlRef("iso27001_2022", "A.8.3", "Information access restriction"),
        ControlRef("nist_80053_r5", "AC-3", "Access Enforcement"),
    ],
    "CWE-287": [  # Improper Authentication
        ControlRef("owasp_top10_2021", "A07:2021", "Identification and Authentication Failures"),
        ControlRef("owasp_asvs_40", "V2.1", "Authentication"),
        ControlRef("pci_dss_40", "8.3", "Strong authentication"),
        ControlRef("iso27001_2022", "A.5.17", "Authentication information"),
        ControlRef("nist_80053_r5", "IA-2", "Identification and Authentication"),
    ],
    "CWE-918": [  # SSRF
        ControlRef("owasp_top10_2021", "A10:2021", "Server-Side Request Forgery"),
        ControlRef("owasp_asvs_40", "V12.6", "SSRF protection"),
        ControlRef("iso27001_2022", "A.8.28", "Secure coding"),
        ControlRef("nist_80053_r5", "SC-7", "Boundary Protection"),
    ],
    "CWE-22": [  # Path Traversal
        ControlRef("owasp_top10_2021", "A01:2021", "Broken Access Control"),
        ControlRef("owasp_asvs_40", "V12.3.1", "File path / directory traversal"),
        ControlRef("iso27001_2022", "A.8.28", "Secure coding"),
        ControlRef("nist_80053_r5", "SI-10", "Information Input Validation"),
    ],
    "CWE-502": [  # Insecure Deserialization
        ControlRef("owasp_top10_2021", "A08:2021", "Software and Data Integrity Failures"),
        ControlRef("owasp_asvs_40", "V5.5.1", "Deserialization of untrusted data"),
        ControlRef("iso27001_2022", "A.8.28", "Secure coding"),
        ControlRef("nist_80053_r5", "SI-10", "Information Input Validation"),
    ],
    "CWE-327": [  # Broken/Risky Crypto
        ControlRef("owasp_top10_2021", "A02:2021", "Cryptographic Failures"),
        ControlRef("owasp_asvs_40", "V6.2", "Algorithms"),
        ControlRef("pci_dss_40", "4.2", "Strong cryptography in transit"),
        ControlRef("iso27001_2022", "A.8.24", "Use of cryptography"),
        ControlRef("nist_80053_r5", "SC-13", "Cryptographic Protection"),
    ],
    "CWE-200": [  # Information Exposure
        ControlRef("owasp_top10_2021", "A01:2021", "Broken Access Control"),
        ControlRef("owasp_asvs_40", "V14.3.2", "No sensitive data in responses/errors"),
        ControlRef("iso27001_2022", "A.8.12", "Data leakage prevention"),
        ControlRef("nist_80053_r5", "SC-28", "Protection of Information at Rest"),
    ],
    "CWE-16": [  # Security Misconfiguration
        ControlRef("owasp_top10_2021", "A05:2021", "Security Misconfiguration"),
        ControlRef("owasp_asvs_40", "V14.1", "Build and deploy configuration"),
        ControlRef("pci_dss_40", "2.2", "Secure configuration standards"),
        ControlRef("iso27001_2022", "A.8.9", "Configuration management"),
        ControlRef("nist_80053_r5", "CM-6", "Configuration Settings"),
    ],
    "CWE-1021": [  # Clickjacking / improper UI restriction
        ControlRef("owasp_top10_2021", "A05:2021", "Security Misconfiguration"),
        ControlRef("owasp_asvs_40", "V14.4.3", "Content-Security-Policy / framing"),
        ControlRef("iso27001_2022", "A.8.9", "Configuration management"),
    ],
}

# Aliases: vuln_class slug -> representative CWE, for findings that carry a class but no CWE.
_CLASS_TO_CWE: dict[str, str] = {
    "sqli": "CWE-89", "sql_injection": "CWE-89",
    "rce": "CWE-78", "command_injection": "CWE-78", "os_command_injection": "CWE-78",
    "xss": "CWE-79", "reflected_xss": "CWE-79", "stored_xss": "CWE-79",
    "csrf": "CWE-352",
    "idor": "CWE-639", "bola": "CWE-639",
    "authz": "CWE-285", "broken_access_control": "CWE-285", "privilege_escalation": "CWE-285",
    "auth": "CWE-287", "authentication": "CWE-287", "broken_auth": "CWE-287",
    "ssrf": "CWE-918",
    "path_traversal": "CWE-22", "lfi": "CWE-22", "directory_traversal": "CWE-22",
    "deserialization": "CWE-502", "insecure_deserialization": "CWE-502",
    "crypto": "CWE-327", "weak_crypto": "CWE-327", "cryptographic_failure": "CWE-327",
    "info_disclosure": "CWE-200", "information_disclosure": "CWE-200", "info_leak": "CWE-200",
    "misconfig": "CWE-16", "security_misconfiguration": "CWE-16",
    "clickjacking": "CWE-1021",
}


def _normalize_cwe(finding: Finding) -> str | None:
    if finding.cwe:
        s = finding.cwe.strip().upper()
        if s.startswith("CWE-"):
            return s
        if s.isdigit():
            return f"CWE-{s}"
    cls = (finding.vuln_class or "").strip().lower()
    return _CLASS_TO_CWE.get(cls)


def map_finding(finding: Finding) -> list[ControlRef]:
    """Return control references for a finding, or [] if its class/CWE is not curated."""
    cwe = _normalize_cwe(finding)
    if cwe is None:
        return []
    return list(_CWE_CONTROLS.get(cwe, []))


@dataclass
class GapAnalysis:
    framework: str
    controls_with_findings: dict[str, list[str]] = field(default_factory=dict)  # control_id -> finding ids
    unmapped_findings: list[str] = field(default_factory=list)                   # finding ids w/o a mapping

    @property
    def affected_control_count(self) -> int:
        return len(self.controls_with_findings)

    def as_dict(self) -> dict:
        return {
            "framework": self.framework,
            "affected_controls": self.affected_control_count,
            "controls_with_findings": self.controls_with_findings,
            "unmapped_findings": self.unmapped_findings,
        }


class ComplianceMapper:
    """Maps a set of findings to frameworks and reports affected controls (gap view).

    The gap view is intentionally scoped as *"which framework controls have at least one
    finding against them"* — i.e. the areas of non-conformance evidenced by this
    engagement. It does NOT claim full control coverage or certification.
    """

    def __init__(self, frameworks: tuple[str, ...] = FRAMEWORKS) -> None:
        self.frameworks = frameworks

    def gap_analysis(self, findings: list[Finding], framework: str) -> GapAnalysis:
        if framework not in self.frameworks:
            raise ValueError(f"unknown framework {framework!r}; known: {self.frameworks}")
        gap = GapAnalysis(framework=framework)
        for f in findings:
            refs = [r for r in map_finding(f) if r.framework == framework]
            if not refs:
                # only count as unmapped if NOTHING in any framework mapped it
                if not map_finding(f):
                    gap.unmapped_findings.append(f.id)
                continue
            for r in refs:
                gap.controls_with_findings.setdefault(r.control_id, []).append(f.id)
        return gap

    def all_gaps(self, findings: list[Finding]) -> dict[str, GapAnalysis]:
        return {fw: self.gap_analysis(findings, fw) for fw in self.frameworks}

    def coverage_note(self) -> str:
        return (
            "Control references are indicative mappings (OWASP Top 10 2021, OWASP ASVS 4.0, "
            "PCI-DSS 4.0, ISO/IEC 27001:2022, NIST SP 800-53 r5) provided to accelerate an "
            "assessment. They are not a certification and must be validated by a qualified "
            "assessor. Findings whose class is outside the curated mapping table are listed "
            "as 'unmapped' rather than assigned a guessed control."
        )
