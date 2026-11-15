from cardinalize.models import Evidence, EvidenceKind, Finding, Target, VerificationStatus
from cardinalize.verification.evidence_store import EvidenceStore
from cardinalize.verification.verifier import (
    GateResult,
    VerificationProbe,
    Verifier,
    VerifyConfig,
)


class AlwaysProbe(VerificationProbe):
    def __init__(self, triggered: bool, strength: float):
        self.t, self.s = triggered, strength

    def run_gate(self) -> GateResult:
        return GateResult(triggered=self.t, strength=self.s, detail="test",
                          baseline={"x": 0}, attack={"x": 1})


class FlakyProbe(VerificationProbe):
    """Triggers on alternating calls → ~2/3 over 3 runs (T,F,T)."""

    def __init__(self):
        self.n = 0

    def run_gate(self) -> GateResult:
        self.n += 1
        trig = self.n % 2 == 1
        return GateResult(triggered=trig, strength=0.9 if trig else 0.0)


def _finding(evidence_ids=None):
    return Finding(title="SQLi in id param", vuln_class="sqli",
                   target=Target(value="app.example.com"),
                   evidence_ids=evidence_ids or [])


def test_hallucinated_citation_refuted():
    store = EvidenceStore()
    v = Verifier(store)
    f = v.verify(_finding(evidence_ids=["ev_does_not_exist"]))
    assert f.status is VerificationStatus.REFUTED
    assert "hallucinated" in (f.refutation or "")


def test_no_probe_stays_unverified():
    store = EvidenceStore()
    f = Verifier(store).verify(_finding())
    assert f.status is VerificationStatus.UNVERIFIED


def test_reproducible_attack_confirmed():
    store = EvidenceStore()
    v = Verifier(store, VerifyConfig(reproductions=3, min_success_ratio=1.0, min_strength=0.5))
    f = v.verify(_finding(), probe=AlwaysProbe(True, 0.9))
    assert f.status is VerificationStatus.CONFIRMED
    assert f.reproductions == 3
    assert f.confidence > 0.5
    assert f.is_reportable is True


def test_never_triggers_refuted():
    store = EvidenceStore()
    v = Verifier(store)
    f = v.verify(_finding(), probe=AlwaysProbe(False, 0.0))
    assert f.status is VerificationStatus.REFUTED
    assert f.is_reportable is False


def test_flaky_attack_is_plausible_not_confirmed():
    store = EvidenceStore()
    v = Verifier(store, VerifyConfig(reproductions=3, min_success_ratio=1.0))
    f = v.verify(_finding(), probe=FlakyProbe())
    assert f.status is VerificationStatus.PLAUSIBLE   # reproduced, but not every time
    assert f.is_reportable is False


def test_evidence_sealed_with_hash():
    store = EvidenceStore()
    eid = store.add(Evidence(kind=EvidenceKind.NOTE, summary="x"))
    assert store.get(eid).sha256 is not None
