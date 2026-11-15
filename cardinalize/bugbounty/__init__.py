"""Bug-bounty support: turn a program's scope + rules into enforceable policy, and
draft platform submissions from CONFIRMED findings only.
"""

from cardinalize.bugbounty.program import BountyProgram, ProgramRules
from cardinalize.bugbounty.submission import SubmissionDraft, draft_submission

__all__ = ["BountyProgram", "ProgramRules", "SubmissionDraft", "draft_submission"]
