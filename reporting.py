from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from netautoops.models import ValidationReport


class ReportGenerator:
    def __init__(self, reports_root: str | Path) -> None:
        self.reports_root = Path(reports_root)
        self.environment = Environment(
            loader=PackageLoader("netautoops", "templates"),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def generate(self, report: ValidationReport) -> dict[str, Path]:
        data = report.to_dict()
        run_dir = self.reports_root / report.run_id
        run_dir.mkdir(parents=True, exist_ok=True)

        json_text = json.dumps(data, indent=2)
        html_text = self.environment.get_template("report.html.j2").render(report=data)
        drift_text = self._drift_markdown(report)
        rollback_text = self._rollback_markdown(report)

        paths = {
            "json": run_dir / "validation_report.json",
            "html": run_dir / "validation_report.html",
            "drift": run_dir / "drift_report.md",
            "rollback": run_dir / "rollback_plan.md",
        }
        content = {
            "json": json_text,
            "html": html_text,
            "drift": drift_text,
            "rollback": rollback_text,
        }
        for name, path in paths.items():
            path.write_text(content[name], encoding="utf-8")

        latest_names = {
            "json": "validation_report.json",
            "html": "validation_report.html",
            "drift": "drift_report.md",
            "rollback": "rollback_plan.md",
        }
        for name, filename in latest_names.items():
            (self.reports_root / filename).write_text(content[name], encoding="utf-8")
        return paths

    @staticmethod
    def _drift_markdown(report: ValidationReport) -> str:
        lines = [
            "# NetAutoOps Configuration Drift Report",
            "",
            f"- Run: `{report.run_id}`",
            f"- Phase: `{report.phase}`",
            "- Comparison: section-aware textual drift (not semantic configuration assurance)",
            "",
        ]
        for device in report.devices:
            if device.drift.status == "ERROR":
                state = "ERROR"
            elif device.drift.status == "SKIPPED":
                state = "SKIPPED"
            else:
                state = "DRIFT DETECTED" if device.drift.detected else "NO DRIFT"
            lines.extend([f"## {device.device}: {state}", ""])
            if device.drift.error:
                lines.extend([f"Textual drift unavailable: {device.drift.error}", ""])
            elif device.drift.unified_diff:
                lines.extend(["```diff", device.drift.unified_diff, "```", ""])
            else:
                lines.extend(["Actual configuration matches the approved golden configuration.", ""])
        return "\n".join(lines)

    @staticmethod
    def _rollback_markdown(report: ValidationReport) -> str:
        lines = [
            "# NetAutoOps Rollback Plan",
            "",
            "> Operator review and change approval are required before execution.",
            "",
            f"Run: `{report.run_id}`  ",
            f"Phase: `{report.phase}`",
            "",
        ]
        for device in report.devices:
            lines.extend([f"## {device.device} ({device.status})", ""])
            lines.append(f"- Risk: **{device.rollback_plan.risk_level}**")
            drift_types = ", ".join(device.rollback_plan.drift_types) or "none"
            lines.extend([f"- Drift types: `{drift_types}`", ""])
            for number, step in enumerate(device.rollback_plan.steps, start=1):
                lines.append(f"{number}. {step}")
            lines.append("")
        return "\n".join(lines)
