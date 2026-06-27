from __future__ import annotations

from netautoops.models import DriftResult, RollbackPlan


class RollbackPlanner:
    """Creates operator-reviewed, targeted rollback guidance without executing changes."""

    def build(
        self,
        device_name: str,
        drift: DriftResult,
        forbidden_config: list[str],
        missing_required_config: list[str],
        failed_checks: int,
    ) -> RollbackPlan:
        if drift.status in {"ERROR", "SKIPPED"}:
            reason = drift.error or "configuration evidence unavailable"
            return RollbackPlan(
                risk_level="UNKNOWN",
                drift_types=["missing_golden_config"]
                if "missing_golden_config" in reason
                else [],
                steps=[
                    f"Rollback guidance blocked: {reason}.",
                    "Restore the missing assurance input and rerun validation before planning "
                    "configuration rollback.",
                ],
                blocked=True,
            )

        drift_types: list[str] = []
        if forbidden_config:
            drift_types.append("forbidden_config")
        if missing_required_config:
            drift_types.append("missing_required_config")
        known_lines = set(forbidden_config) | set(missing_required_config)
        remaining_added = [line.strip() for line in drift.added_lines if line.strip() not in known_lines]
        remaining_removed = [
            line.strip() for line in drift.removed_lines if line.strip() not in known_lines
        ]
        if remaining_added and remaining_removed:
            drift_types.append("changed_config")
        elif drift.detected and (remaining_added or remaining_removed):
            drift_types.append("unknown_textual_drift")

        if "forbidden_config" in drift_types:
            risk = "HIGH"
        elif any(item in drift_types for item in ("missing_required_config", "changed_config")):
            risk = "MEDIUM"
        elif "unknown_textual_drift" in drift_types:
            risk = "LOW"
        else:
            risk = "LOW"

        if not drift_types and failed_checks == 0:
            return RollbackPlan(
                risk_level="LOW",
                drift_types=[],
                steps=["No configuration rollback indicated; approved textual state matches."],
            )

        steps = [
            f"Confirm console or out-of-band access to {device_name} before any remediation.",
            "Verify the failed checks directly on the device and confirm the collected output is current.",
            "Review the section-aware textual diff against the approved change scope.",
        ]
        if forbidden_config:
            steps.append(
                "Prepare targeted removal of the forbidden statements; validate each `no` command "
                "for its configuration context before execution."
            )
        if missing_required_config:
            steps.append(
                "Restore only the missing required statements from the approved golden source, "
                "preserving their parent configuration sections."
            )
        if "changed_config" in drift_types:
            steps.append(
                "Reconcile changed sections line by line with the pre-change backup; use a peer-reviewed "
                "targeted candidate configuration."
            )
        if "unknown_textual_drift" in drift_types:
            steps.append(
                "Do not auto-remediate unclassified textual drift; obtain operator and change-owner review."
            )
        if not drift.detected and failed_checks:
            steps.append(
                "No configuration drift explains the health failure; restore service through the "
                "approved operational procedure rather than changing configuration speculatively."
            )
        steps.extend(
            [
                "Capture a fresh running configuration and protocol state after approved remediation.",
                "Run NetAutoOps post-validation and verify no new failures were introduced.",
                "Attach before/after evidence and peer approval to the change record.",
            ]
        )
        return RollbackPlan(risk_level=risk, drift_types=drift_types, steps=steps)
