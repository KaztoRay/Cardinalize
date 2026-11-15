"""Scope guard.

A target is *in scope* only if it matches at least one allow rule AND matches no
deny (out-of-scope) rule. Default is DENY: anything that cannot be proven in scope
is refused. This is the rule bug-bounty programs and engagement contracts require.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator

from cardinalize.models import Target


def _host_of(value: str) -> str:
    """Extract a hostname/ip from a raw target string (url or bare host)."""
    v = value.strip()
    if "://" in v:
        return (urlparse(v).hostname or "").lower()
    # strip any path/port a bare "host:port/path" might carry
    v = v.split("/", 1)[0]
    if v.count(":") == 1 and not _looks_like_ipv6(v):
        v = v.split(":", 1)[0]
    return v.lower()


def _looks_like_ipv6(value: str) -> bool:
    try:
        ipaddress.IPv6Address(value)
        return True
    except ValueError:
        return value.count(":") > 1


def _as_ip(value: str) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


class ScopeRule(BaseModel):
    """A single allow/deny rule.

    pattern semantics (auto-detected):
      - CIDR          "10.0.0.0/8", "2001:db8::/32"
      - exact ip      "203.0.113.5"
      - domain glob   "*.example.com", "example.com"
    """

    pattern: str
    note: str | None = None

    def matches(self, target: Target) -> bool:
        host = _host_of(target.value)
        if not host:
            return False

        # CIDR / ip rule
        if "/" in self.pattern:
            try:
                net = ipaddress.ip_network(self.pattern, strict=False)
            except ValueError:
                return False
            ip = _as_ip(host)
            return ip is not None and ip in net

        rule_ip = _as_ip(self.pattern)
        if rule_ip is not None:
            tgt_ip = _as_ip(host)
            return tgt_ip is not None and tgt_ip == rule_ip

        # domain / wildcard rule (case-insensitive glob)
        pat = self.pattern.lower()
        if fnmatch.fnmatch(host, pat):
            return True
        # a bare "example.com" rule should also cover the apex itself
        return host == pat


class ScopePolicy(BaseModel):
    """Allow/deny rule sets plus optional program-level prohibitions.

    `prohibited_action_kinds` and `prohibited_risk` let a bug-bounty program (or a
    conservative engagement) forbid whole categories of action regardless of scope —
    e.g. a program that bans automated scanning or any EXPLOIT-tier action.
    """

    name: str = "default"
    allow: list[ScopeRule] = Field(default_factory=list)
    deny: list[ScopeRule] = Field(default_factory=list)
    prohibited_action_kinds: list[str] = Field(default_factory=list)
    prohibited_risk: list[str] = Field(default_factory=list)  # RiskTier values

    @field_validator("allow", "deny", mode="before")
    @classmethod
    def _coerce_rules(cls, v: object) -> object:
        """Allow YAML/JSON to list plain strings; coerce each to a ScopeRule."""
        if isinstance(v, list):
            return [ScopeRule(pattern=i) if isinstance(i, str) else i for i in v]
        return v

    def is_in_scope(self, target: Target) -> tuple[bool, str]:
        """Return (allowed, reason)."""
        for rule in self.deny:
            if rule.matches(target):
                return False, f"target matches out-of-scope rule '{rule.pattern}'"
        for rule in self.allow:
            if rule.matches(target):
                return True, f"target matches in-scope rule '{rule.pattern}'"
        return False, "target matches no in-scope rule (default deny)"

    def action_allowed(self, kind: str, risk_value: str) -> tuple[bool, str]:
        """Program-rule check independent of scope (prohibited techniques)."""
        if kind in self.prohibited_action_kinds:
            return False, f"action kind '{kind}' is prohibited by scope policy '{self.name}'"
        if risk_value in self.prohibited_risk:
            return False, f"risk tier '{risk_value}' is prohibited by scope policy '{self.name}'"
        return True, "no program prohibition"

    @classmethod
    def from_lists(
        cls,
        allow: list[str],
        deny: list[str] | None = None,
        name: str = "default",
        **kw: object,
    ) -> "ScopePolicy":
        return cls(
            name=name,
            allow=[ScopeRule(pattern=p) for p in allow],
            deny=[ScopeRule(pattern=p) for p in (deny or [])],
            **kw,  # type: ignore[arg-type]
        )
