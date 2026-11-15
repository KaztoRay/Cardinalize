"""Shared availability detection helpers for engine adapters."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

ENGINES_DIR = Path(os.environ.get("CARDINALIZE_ENGINES_DIR", "engines"))


def binary_on_path(name: str) -> bool:
    return shutil.which(name) is not None


def engine_dir_present(subdir: str) -> bool:
    return (ENGINES_DIR / subdir).is_dir()


def endpoint_env(name: str) -> str | None:
    return os.environ.get(name) or None
