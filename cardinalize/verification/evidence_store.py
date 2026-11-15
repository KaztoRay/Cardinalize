"""Evidence store + citation enforcement.

The store is the sole holder of evidence artifacts. A finding may only cite evidence
IDs that exist here; a citation to a non-existent ID is treated as a hallucination
and rejects the finding. Stored evidence is sealed with a content hash.
"""

from __future__ import annotations

import json
from pathlib import Path

from cardinalize.models import Evidence, Finding


class EvidenceStore:
    def __init__(self, persist_path: str | Path | None = None) -> None:
        self._items: dict[str, Evidence] = {}
        self._persist_path = Path(persist_path) if persist_path else None
        if self._persist_path and self._persist_path.exists():
            self._load()

    def add(self, evidence: Evidence) -> str:
        sealed = evidence.sealed()
        self._items[sealed.id] = sealed
        if self._persist_path:
            self._append(sealed)
        return sealed.id

    def get(self, evidence_id: str) -> Evidence | None:
        return self._items.get(evidence_id)

    def __contains__(self, evidence_id: object) -> bool:
        return evidence_id in self._items

    def __len__(self) -> int:
        return len(self._items)

    def validate_citations(self, finding: Finding) -> tuple[bool, list[str]]:
        """Return (all_exist, missing_ids). Enforces evidence-or-nothing."""
        missing = [eid for eid in finding.evidence_ids if eid not in self._items]
        return (len(missing) == 0 and len(finding.evidence_ids) > 0), missing

    # -- persistence (append-only JSONL) ----------------------------------- #
    def _append(self, evidence: Evidence) -> None:
        assert self._persist_path is not None
        self._persist_path.parent.mkdir(parents=True, exist_ok=True)
        with self._persist_path.open("a", encoding="utf-8") as fh:
            fh.write(evidence.model_dump_json() + "\n")

    def _load(self) -> None:
        assert self._persist_path is not None
        with self._persist_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                ev = Evidence.model_validate(json.loads(line))
                self._items[ev.id] = ev
