from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_baseline_report(path: str | Path) -> dict[str, Any]:
    baseline_path = Path(path)
    try:
        data = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to load baseline report '{baseline_path}': {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("devices"), list):
        raise ValueError(f"Baseline report has an invalid NetAutoOps report structure: {baseline_path}")
    return data


def compare_reports(
    baseline: dict[str, Any], current: dict[str, Any]
) -> dict[str, Any]:
    incompatibilities = _compatibility_issues(baseline, current)
    if incompatibilities:
        return {
            "comparison_status": "incompatible",
            "incompatibilities": incompatibilities,
            "baseline_run_id": _safe_metadata(baseline).get("run_id"),
            "current_run_id": _safe_metadata(current).get("run_id"),
            "summary": {},
            "checks": [],
        }

    baseline_checks = _index_checks(baseline)
    current_checks = _index_checks(current)
    rows: list[dict[str, str]] = []
    counts = {
        "introduced_failure": 0,
        "resolved_failure": 0,
        "unchanged_failure": 0,
        "unchanged_pass": 0,
        "not_evaluated": 0,
        "unresolved_unavailable": 0,
    }
    for device, check in sorted(set(baseline_checks) | set(current_checks)):
        baseline_status = baseline_checks.get((device, check), "MISSING")
        current_status = current_checks.get((device, check), "MISSING")
        baseline_failed = baseline_status in {"FAIL", "ERROR"}
        current_failed = current_status in {"FAIL", "ERROR"}
        current_unavailable = current_status in {"SKIPPED", "MISSING"}
        baseline_unavailable = baseline_status in {"SKIPPED", "MISSING"}
        if current_unavailable and baseline_failed:
            classification = "unresolved_unavailable"
        elif current_unavailable or baseline_unavailable:
            classification = "not_evaluated"
        elif not baseline_failed and current_failed:
            classification = "introduced_failure"
        elif baseline_failed and current_status == "PASS":
            classification = "resolved_failure"
        elif baseline_failed and current_failed:
            classification = "unchanged_failure"
        else:
            classification = "unchanged_pass"
        counts[classification] += 1
        rows.append(
            {
                "device": device,
                "check": check,
                "baseline_status": baseline_status,
                "current_status": current_status,
                "classification": classification,
            }
        )
    return {
        "comparison_status": "compatible",
        "incompatibilities": [],
        "baseline_run_id": _safe_metadata(baseline).get("run_id"),
        "current_run_id": _safe_metadata(current).get("run_id"),
        "summary": counts,
        "checks": rows,
    }


def _index_checks(report: dict[str, Any]) -> dict[tuple[str, str], str]:
    indexed: dict[tuple[str, str], str] = {}
    for device in report.get("devices", []):
        device_name = str(device.get("device", "unknown"))
        for check in device.get("checks", []):
            status = check.get("status")
            if status is None and "passed" in check:
                status = "PASS" if check["passed"] else "FAIL"
            indexed[(device_name, str(check.get("check", "unknown")))] = str(
                status or "ERROR"
            ).upper()
    return indexed


def _compatibility_issues(
    baseline: dict[str, Any], current: dict[str, Any]
) -> list[str]:
    issues: list[str] = []
    baseline_metadata = baseline.get("metadata")
    current_metadata = current.get("metadata")
    if not isinstance(baseline_metadata, dict):
        issues.append("baseline metadata must be a mapping")
        baseline_metadata = {}
    if not isinstance(current_metadata, dict):
        issues.append("current metadata must be a mapping")
        current_metadata = {}
    if baseline_metadata.get("phase") != "pre":
        issues.append("baseline phase must be 'pre'")
    if current_metadata.get("phase") != "post":
        issues.append("current phase must be 'post'")
    for field in ("inventory_hash", "expected_state_hash", "check_schema_version"):
        baseline_value = baseline_metadata.get(field)
        current_value = current_metadata.get(field)
        if not baseline_value or not current_value:
            issues.append(f"{field} is required in both reports")
        elif baseline_value != current_value:
            issues.append(f"{field} mismatch")
    for field in ("effective_device_scope", "effective_check_scope"):
        baseline_value = baseline_metadata.get(field)
        current_value = current_metadata.get(field)
        if not isinstance(baseline_value, list) or not isinstance(current_value, list):
            issues.append(f"{field} must be a list in both reports")
        elif sorted(str(item) for item in baseline_value) != sorted(
            str(item) for item in current_value
        ):
            issues.append(f"{field} mismatch")
    return issues


def _safe_metadata(report: dict[str, Any]) -> dict[str, Any]:
    metadata = report.get("metadata")
    return metadata if isinstance(metadata, dict) else {}
