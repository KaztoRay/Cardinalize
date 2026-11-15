"""Remediation tracking over findings.

Each CONFIRMED finding becomes a RemediationItem with an owner, a severity-driven SLA
(target fix date), a lifecycle status, and a retest outcome. The tracker summarizes
posture (open vs. remediated, overdue, retest pass rate) for a remediation dashboard.

No LLM here — this is deterministic bookkeeping over the engagement's findings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from enum import Enum

from cardinalize.models import Finding, Severity


class RemediationStatus(str, Enum):
    OPEN = "open"                 # no fix started
    IN_PROGRESS = "in_progress"   # fix under way
    FIXED = "fixed"               # developer claims fixed, not retested
    RETEST_PASSED = "retest_passed"   # Cardinalize re-verified the fix holds
    RETEST_FAILED = "retest_failed"   # re-verification still reproduces the issue
    RISK_ACCEPTED = "risk_accepted"   # business accepted the risk
    FALSE_POSITIVE = "false_positive"


# Remediation SLA (calendar days to target fix) by severity — a common consulting default.
DEFAULT_SLA_DAYS: dict[Severity, int] = {
    Severity.CRITICAL: 7,
    Severity.HIGH: 30,
    Severity.MEDIUM: 90,
    Severity.LOW: 180,
    Severity.INFO: 365,
}

_OPEN_STATES = {RemediationStatus.OPEN, RemediationStatus.IN_PROGRESS, RemediationStatus.RETEST_FAILED}
_CLOSED_STATES = {
    RemediationStatus.RETEST_PASSED,
    RemediationStatus.RISK_ACCEPTED,
    RemediationStatus.FALSE_POSITIVE,
}


def _utcdate() -> date:
    return datetime.now(timezone.utc).date()


@dataclass
class RemediationItem:
    finding_id: str
    title: str
    severity: Severity
    status: RemediationStatus = RemediationStatus.OPEN
    owner: str | None = None
    opened_on: date = field(default_factory=_utcdate)
    due_date: date | None = None
    retest_note: str | None = None

    def __post_init__(self) -> None:
        if self.due_date is None:
            self.due_date = self.opened_on + timedelta(days=DEFAULT_SLA_DAYS.get(self.severity, 90))

    @property
    def is_open(self) -> bool:
        return self.status in _OPEN_STATES

    def is_overdue(self, today: date | None = None) -> bool:
        if not self.is_open or self.due_date is None:
            return False
        return (today or _utcdate()) > self.due_date

    def as_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "severity": self.severity.value,
            "status": self.status.value,
            "owner": self.owner,
            "opened_on": self.opened_on.isoformat(),
            "due_date": self.due_date.isoformat() if self.due_date else None,
            "overdue": self.is_overdue(),
            "retest_note": self.retest_note,
        }


class RemediationTracker:
    """Holds RemediationItems keyed by finding id and summarizes posture."""

    def __init__(self, sla_days: dict[Severity, int] | None = None) -> None:
        self._sla = sla_days or DEFAULT_SLA_DAYS
        self._items: dict[str, RemediationItem] = {}

    @classmethod
    def from_findings(
        cls, findings: list[Finding], sla_days: dict[Severity, int] | None = None
    ) -> "RemediationTracker":
        t = cls(sla_days=sla_days)
        for f in findings:
            t.add(f)
        return t

    def add(self, finding: Finding, owner: str | None = None) -> RemediationItem:
        opened = _utcdate()
        item = RemediationItem(
            finding_id=finding.id,
            title=finding.title,
            severity=finding.severity,
            owner=owner,
            opened_on=opened,
            due_date=opened + timedelta(days=self._sla.get(finding.severity, 90)),
        )
        self._items[finding.id] = item
        return item

    def get(self, finding_id: str) -> RemediationItem | None:
        return self._items.get(finding_id)

    def set_status(
        self, finding_id: str, status: RemediationStatus, retest_note: str | None = None
    ) -> RemediationItem:
        item = self._items[finding_id]
        item.status = status
        if retest_note is not None:
            item.retest_note = retest_note
        return item

    def assign(self, finding_id: str, owner: str) -> RemediationItem:
        item = self._items[finding_id]
        item.owner = owner
        return item

    def items(self) -> list[RemediationItem]:
        return list(self._items.values())

    def summary(self, today: date | None = None) -> dict:
        items = self.items()
        open_items = [i for i in items if i.is_open]
        closed = [i for i in items if i.status in _CLOSED_STATES]
        overdue = [i for i in open_items if i.is_overdue(today)]
        retested = [
            i for i in items
            if i.status in (RemediationStatus.RETEST_PASSED, RemediationStatus.RETEST_FAILED)
        ]
        passed = [i for i in items if i.status is RemediationStatus.RETEST_PASSED]
        by_sev: dict[str, int] = {}
        for i in open_items:
            by_sev[i.severity.value] = by_sev.get(i.severity.value, 0) + 1
        return {
            "total": len(items),
            "open": len(open_items),
            "closed": len(closed),
            "overdue": len(overdue),
            "open_by_severity": by_sev,
            "retest_pass_rate": (len(passed) / len(retested)) if retested else None,
        }
