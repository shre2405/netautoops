from __future__ import annotations

import difflib
from pathlib import Path

from netautoops.models import DriftResult
from netautoops.parsers import canonicalize_config


class DriftDetector:
    def __init__(
        self, golden_root: str | Path, ignore_patterns: tuple[str, ...] | list[str] = ()
    ) -> None:
        self.golden_root = Path(golden_root)
        self.ignore_patterns = ignore_patterns

    def compare(self, device_name: str, actual_config: str) -> DriftResult:
        golden_path = self.golden_root / f"{device_name}.cfg"
        if not golden_path.is_file():
            return DriftResult(
                detected=False,
                status="ERROR",
                added_lines=[],
                removed_lines=[],
                unified_diff="",
                error=f"missing_golden_config: {golden_path}",
            )
        golden = canonicalize_config(
            golden_path.read_text(encoding="utf-8"), self.ignore_patterns
        )
        actual = canonicalize_config(actual_config, self.ignore_patterns)
        diff_lines = list(
            difflib.unified_diff(
                golden,
                actual,
                fromfile=f"golden/{device_name}.cfg",
                tofile=f"actual/{device_name}.cfg",
                lineterm="",
            )
        )
        added = [line[1:] for line in diff_lines if line.startswith("+") and not line.startswith("+++")]
        removed = [
            line[1:] for line in diff_lines if line.startswith("-") and not line.startswith("---")
        ]
        return DriftResult(
            detected=bool(added or removed),
            status="FAIL" if added or removed else "PASS",
            added_lines=added,
            removed_lines=removed,
            unified_diff="\n".join(diff_lines),
        )
