"""Runner for the strix CLI (Apache-2.0): agents in a Docker sandbox.

Grounded in the actual upstream source (usestrix/strix, v1.7.1, read under
``engines/strix``):

* Entry point ``strix = strix.interface.main:main``; invoked as
  ``strix --target <t> --non-interactive`` (``-n``). ``--fail-on`` gates exit code
  on severity in headless mode.
* strix writes each run under ``<cwd>/strix_runs/<run_name>/`` (``RUNS_DIR_NAME``):
    - ``run.json``             — run record (status, target)  [RUN_RECORD_FILENAME]
    - ``vulnerabilities.json`` — JSON array of vuln reports; each item has
      ``id, title, description, severity, cvss, cwe, cve, evidence`` (confirmed
      from ``strix/tools/reporting/tool.py`` + ``strix/report/writer.py``).
    - ``findings.sarif``       — SARIF 2.1.0 sidecar (``strix/report/sarif.py``).
  The run name is auto-generated, so we run in a FRESH empty working dir and read
  back the single run that appears.
* Running strix needs **Docker**, an LLM model slug in ``STRIX_LLM`` and a provider
  key (litellm/openai env). Those are the caller's responsibility.

Because Cardinalize core may run on a host without Docker while a Docker host is
reachable over SSH, the runner supports two execution modes:

  - local  : ``strix`` on PATH, run via subprocess in a local temp dir.
  - ssh    : set ``STRIX_SSH`` to ``user@host`` (optionally ``STRIX_SSH_KEY`` and
             ``STRIX_SSH_DIR`` for the remote working dir); the runner runs strix
             on that host over SSH and reads the artifacts back with ``cat``.

Either way the runner returns the raw ``vulnerabilities.json`` list verbatim. The
adapter turns every item into an ``UNVERIFIED`` hypothesis; nothing strix reports is
ever trusted as a finding until Cardinalize's own verifier reproduces it.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class StrixError(RuntimeError):
    pass


@dataclass
class StrixRunResult:
    run_name: str
    target: str
    vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    sarif: dict[str, Any] | None = None
    run_record: dict[str, Any] | None = None
    stdout_tail: str = ""


class StrixRunner:
    """Run the strix CLI (local or over SSH) and read back its run artifacts."""

    RUNS_DIR_NAME = "strix_runs"
    VULNS_FILE = "vulnerabilities.json"
    SARIF_FILE = "findings.sarif"
    RUN_RECORD = "run.json"

    def __init__(
        self,
        *,
        ssh: str | None = None,
        ssh_key: str | None = None,
        remote_dir: str | None = None,
        strix_bin: str = "strix",
        timeout: float = 3600.0,
    ) -> None:
        self.ssh = ssh or os.environ.get("STRIX_SSH") or None
        self.ssh_key = ssh_key or os.environ.get("STRIX_SSH_KEY") or None
        self.remote_dir = remote_dir or os.environ.get("STRIX_SSH_DIR") or "~/cardinalize-strix-runs"
        self.strix_bin = strix_bin
        self.timeout = timeout

    # -- availability ------------------------------------------------------ #
    def available(self) -> bool:
        if self.ssh:
            return True
        return shutil.which(self.strix_bin) is not None

    def has_llm(self) -> bool:
        """strix needs a model slug in STRIX_LLM (plus a provider key)."""
        if self.ssh:
            # remote env is the remote host's; assume configured there, verified at run.
            return True
        return bool(os.environ.get("STRIX_LLM"))

    # -- execution --------------------------------------------------------- #
    def run(self, target: str, *, instruction: str | None = None, fail_on: str | None = None) -> StrixRunResult:
        run_name = f"cardinalize-{uuid.uuid4().hex[:10]}"
        if self.ssh:
            return self._run_ssh(target, run_name, instruction, fail_on)
        return self._run_local(target, run_name, instruction, fail_on)

    def _strix_args(self, target: str, instruction: str | None, fail_on: str | None) -> list[str]:
        args = [self.strix_bin, "--target", target, "--non-interactive"]
        if instruction:
            args += ["--instruction", instruction]
        if fail_on:
            args += ["--fail-on", fail_on]
        return args

    def _run_local(
        self, target: str, run_name: str, instruction: str | None, fail_on: str | None
    ) -> StrixRunResult:
        import tempfile

        workdir = Path(tempfile.mkdtemp(prefix="cardinalize-strix-"))
        try:
            proc = subprocess.run(
                self._strix_args(target, instruction, fail_on),
                cwd=str(workdir),
                env={**os.environ},
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
            run_dir = self._single_run_dir_local(workdir)
            return self._read_local(run_dir, run_name, target, proc.stdout, proc.returncode)
        finally:
            # keep nothing on disk; artifacts are already read into memory
            shutil.rmtree(workdir, ignore_errors=True)

    def _single_run_dir_local(self, workdir: Path) -> Path:
        base = workdir / self.RUNS_DIR_NAME
        if not base.is_dir():
            raise StrixError(f"strix produced no {self.RUNS_DIR_NAME}/ under {workdir}")
        runs = [d for d in base.iterdir() if d.is_dir()]
        if not runs:
            raise StrixError("strix produced no run directory")
        return max(runs, key=lambda d: d.stat().st_mtime)

    def _read_local(
        self, run_dir: Path, run_name: str, target: str, stdout: str, rc: int
    ) -> StrixRunResult:
        vulns = self._load_json_file(run_dir / self.VULNS_FILE, default=[])
        sarif = self._load_json_file(run_dir / self.SARIF_FILE, default=None)
        record = self._load_json_file(run_dir / self.RUN_RECORD, default=None)
        return StrixRunResult(
            run_name=run_dir.name or run_name,
            target=target,
            vulnerabilities=vulns if isinstance(vulns, list) else [],
            sarif=sarif if isinstance(sarif, dict) else None,
            run_record=record if isinstance(record, dict) else None,
            stdout_tail=stdout[-4000:] if stdout else "",
        )

    @staticmethod
    def _load_json_file(path: Path, *, default: Any) -> Any:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return default

    # -- ssh execution ----------------------------------------------------- #
    def _ssh_base(self) -> list[str]:
        cmd = ["ssh", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes"]
        if self.ssh_key:
            cmd += ["-i", self.ssh_key]
        cmd.append(self.ssh)  # type: ignore[arg-type]
        return cmd

    def _run_ssh(
        self, target: str, run_name: str, instruction: str | None, fail_on: str | None
    ) -> StrixRunResult:
        rdir = f"{self.remote_dir}/{run_name}"
        strix_cmd = " ".join(shlex.quote(a) for a in self._strix_args(target, instruction, fail_on))
        # run strix in a fresh remote dir, then print each artifact framed by markers
        remote_script = (
            f"set -e; mkdir -p {shlex.quote(rdir)}; cd {shlex.quote(rdir)}; "
            f"{strix_cmd} > strix.stdout.log 2>&1 || true; "
            f"RD=$(ls -dt {self.RUNS_DIR_NAME}/*/ 2>/dev/null | head -1); "
            f'echo "<<<VULNS>>>"; cat "${{RD}}{self.VULNS_FILE}" 2>/dev/null || echo "[]"; '
            f'echo "<<<SARIF>>>"; cat "${{RD}}{self.SARIF_FILE}" 2>/dev/null || echo "null"; '
            f'echo "<<<RECORD>>>"; cat "${{RD}}{self.RUN_RECORD}" 2>/dev/null || echo "null"; '
            f'echo "<<<STDOUT>>>"; tail -c 4000 strix.stdout.log 2>/dev/null || true'
        )
        proc = subprocess.run(
            [*self._ssh_base(), remote_script],
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )
        return self._parse_ssh_output(proc.stdout, run_name, target)

    def _parse_ssh_output(self, out: str, run_name: str, target: str) -> StrixRunResult:
        def section(tag_open: str, tag_next: str | None) -> str:
            start = out.find(tag_open)
            if start < 0:
                return ""
            start += len(tag_open)
            end = out.find(tag_next, start) if tag_next else len(out)
            return out[start : end if end >= 0 else len(out)].strip()

        vulns_raw = section("<<<VULNS>>>", "<<<SARIF>>>")
        sarif_raw = section("<<<SARIF>>>", "<<<RECORD>>>")
        record_raw = section("<<<RECORD>>>", "<<<STDOUT>>>")
        stdout_tail = section("<<<STDOUT>>>", None)

        def parse(raw: str, default: Any) -> Any:
            try:
                return json.loads(raw) if raw else default
            except ValueError:
                return default

        vulns = parse(vulns_raw, [])
        sarif = parse(sarif_raw, None)
        record = parse(record_raw, None)
        return StrixRunResult(
            run_name=run_name,
            target=target,
            vulnerabilities=vulns if isinstance(vulns, list) else [],
            sarif=sarif if isinstance(sarif, dict) else None,
            run_record=record if isinstance(record, dict) else None,
            stdout_tail=stdout_tail,
        )
