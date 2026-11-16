"""Advisory assistant — security Q&A grounded strictly in the engagement's data.

Anti-hallucination design: the assistant answers ONLY from the engagement's findings and
evidence passed to it. The system prompt forbids inventing vulnerabilities or facts not
present in the context and requires citing finding IDs; when the engagement data does not
support an answer it must say so rather than speculate. The LLM is dependency-injected,
so this imports and unit-tests without litellm or any API key.

This is advisory guidance, not a verdict on whether a vulnerability exists — that remains
the job of Cardinalize's deterministic verifier.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from cardinalize.models import Finding, VerificationStatus
from cardinalize.verification.evidence_store import EvidenceStore


class _Completer(Protocol):
    def __call__(self, system: str, user: str) -> str: ...


SYSTEM_PROMPT = (
    "You are Cardinalize's security advisory assistant for an authorized engagement. "
    "Answer ONLY using the ENGAGEMENT DATA provided below. Rules:\n"
    "1. Never invent vulnerabilities, hosts, or facts not present in the data.\n"
    "2. Cite the finding IDs (find_...) you rely on, inline, in square brackets.\n"
    "3. If the engagement data does not support an answer, say so plainly and suggest what "
    "additional testing would be needed — do NOT speculate a vulnerability into existence.\n"
    "4. Confirmed findings are vetted; unconfirmed items are hypotheses — never present an "
    "unconfirmed item as a proven vulnerability.\n"
    "5. Give practical, prioritized remediation advice aligned to severity."
)


@dataclass
class AdvisoryAnswer:
    text: str
    cited_finding_ids: list[str] = field(default_factory=list)
    context_finding_ids: list[str] = field(default_factory=list)


class AdvisoryAssistant:
    """Grounded security advisor over one engagement's findings + evidence."""

    def __init__(
        self,
        findings: list[Finding],
        store: EvidenceStore | None = None,
        *,
        completer: _Completer | None = None,
        llm_provider: Any | None = None,
        max_findings: int = 60,
    ) -> None:
        self._findings = findings
        self._store = store
        self._completer = completer
        self._llm = llm_provider
        self._max = max_findings

    def _complete(self, system: str, user: str) -> str:
        if self._completer is not None:
            return self._completer(system, user)
        if self._llm is not None:
            from cardinalize.llm.provider import LLMRole

            return self._llm.complete(LLMRole.REPORTER, system, user, temperature=0.1)
        raise RuntimeError(
            "AdvisoryAssistant needs a completer or an LLMProvider (set one, or inject a "
            "completer in tests)."
        )

    def _context(self) -> tuple[str, list[str]]:
        """Render engagement findings as grounded context; return (text, finding_ids)."""
        # Confirmed first, then plausible, then unverified — capped.
        order = {
            VerificationStatus.CONFIRMED: 0,
            VerificationStatus.PLAUSIBLE: 1,
            VerificationStatus.UNVERIFIED: 2,
            VerificationStatus.REFUTED: 3,
        }
        ranked = sorted(self._findings, key=lambda f: order.get(f.status, 9))[: self._max]
        lines: list[str] = []
        ids: list[str] = []
        for f in ranked:
            ids.append(f.id)
            lines.append(
                f"- {f.id} [{f.status.value}] {f.title} | class={f.vuln_class}"
                + (f" {f.cwe}" if f.cwe else "")
                + f" | severity={f.severity.value} | target={f.target.value}"
            )
            if f.hypothesis:
                lines.append(f"    claim: {f.hypothesis[:400]}")
            if self._store is not None:
                for eid in f.evidence_ids[:3]:
                    e = self._store.get(eid)
                    if e:
                        lines.append(f"    evidence {e.id}: {e.summary[:200]}")
        return ("\n".join(lines) or "(no findings in this engagement)"), ids

    def ask(self, question: str) -> AdvisoryAnswer:
        context, ids = self._context()
        user = f"ENGAGEMENT DATA:\n{context}\n\nQUESTION:\n{question}"
        answer = self._complete(SYSTEM_PROMPT, user)
        cited = [fid for fid in ids if fid in answer]
        return AdvisoryAnswer(text=answer, cited_finding_ids=cited, context_finding_ids=ids)
