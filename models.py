from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

CHECK_SCHEMA_VERSION = "2.3.0"


@dataclass(frozen=True)
class Device:
    name: str
    hostname: str
    platform: str
    role: str
    site: str
    port: int = 22
    timeout: int = 15
    tags: tuple[str, ...] = ()
    offline_data_root: str = "sample_data/command_outputs"
    username: str | None = None
    password: str | None = None


@dataclass
class CollectionResult:
    device: Device
    reachable: bool
    outputs: dict[str, str] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    backup_status: str = "skipped"
    backup_path: str | None = None
    backup_hash: str | None = None
    command_completed: dict[str, bool] = field(default_factory=dict)
    collected_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass
class CheckResult:
    check: str
    status: str
    severity: str
    expected: Any
    observed: Any
    remediation: str
    category: str

    @property
    def passed(self) -> bool:
        return self.status == "PASS"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["passed"] = self.passed
        return data


@dataclass
class DriftResult:
    detected: bool
    status: str = "PASS"
    added_lines: list[str] = field(default_factory=list)
    removed_lines: list[str] = field(default_factory=list)
    unified_diff: str = ""
    comparison_type: str = "section-aware textual drift"
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DeviceReport:
    device: str
    hostname: str
    role: str
    site: str
    reachable: bool
    status: str
    checks: list[CheckResult]
    drift: DriftResult
    rollback_plan: RollbackPlan
    collection_errors: dict[str, str] = field(default_factory=dict)
    parser_errors: dict[str, str] = field(default_factory=dict)
    parser_diagnostics: dict[str, list[str]] = field(default_factory=dict)
    backup_status: str = "skipped"
    backup_path: str | None = None
    backup_hash: str | None = None

    @property
    def passed_checks(self) -> int:
        return sum(check.passed for check in self.checks)

    @property
    def failed_checks(self) -> int:
        return sum(check.status == "FAIL" for check in self.checks)

    @property
    def error_checks(self) -> int:
        return sum(check.status == "ERROR" for check in self.checks)

    @property
    def skipped_checks(self) -> int:
        return sum(check.status == "SKIPPED" for check in self.checks)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["passed_checks"] = self.passed_checks
        data["failed_checks"] = self.failed_checks
        data["error_checks"] = self.error_checks
        data["skipped_checks"] = self.skipped_checks
        return data


@dataclass
class RollbackPlan:
    risk_level: str
    drift_types: list[str]
    steps: list[str]
    blocked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ValidationReport:
    run_id: str
    phase: str
    mode: str
    generated_at: str
    devices: list[DeviceReport]
    inventory_hash: str
    expected_state_hash: str
    effective_device_scope: list[str]
    effective_check_scope: list[str]
    check_schema_version: str = CHECK_SCHEMA_VERSION
    baseline_report: str | None = None
    pre_post_delta: dict[str, Any] | None = None

    @property
    def status(self) -> str:
        if (
            self.pre_post_delta
            and self.pre_post_delta.get("comparison_status") == "incompatible"
        ):
            return "ERROR"
        if (
            self.pre_post_delta
            and self.pre_post_delta.get("summary", {}).get(
                "unresolved_unavailable", 0
            )
            > 0
        ):
            return "ERROR"
        if any(device.status == "ERROR" for device in self.devices):
            return "ERROR"
        if any(device.status == "FAIL" for device in self.devices):
            return "FAIL"
        if self.devices and all(device.status == "SKIPPED" for device in self.devices):
            return "SKIPPED"
        return "PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "metadata": {
                "tool": "NetAutoOps",
                "version": _version_from_package(),
                "run_id": self.run_id,
                "phase": self.phase,
                "mode": self.mode,
                "generated_at": self.generated_at,
                "baseline_report": self.baseline_report,
                "inventory_hash": self.inventory_hash,
                "expected_state_hash": self.expected_state_hash,
                "effective_device_scope": self.effective_device_scope,
                "effective_check_scope": self.effective_check_scope,
                "check_schema_version": self.check_schema_version,
            },
            "summary": {
                "status": self.status,
                "total_devices": len(self.devices),
                "passed_devices": sum(d.status == "PASS" for d in self.devices),
                "failed_devices": sum(d.status == "FAIL" for d in self.devices),
                "error_devices": sum(d.status == "ERROR" for d in self.devices),
                "skipped_devices": sum(d.status == "SKIPPED" for d in self.devices),
                "total_checks": sum(len(d.checks) for d in self.devices),
                "failed_checks": sum(d.failed_checks for d in self.devices),
                "error_checks": sum(d.error_checks for d in self.devices),
                "skipped_checks": sum(d.skipped_checks for d in self.devices),
            },
            "devices": [device.to_dict() for device in self.devices],
            "pre_post_delta": self.pre_post_delta,
        }


def _version_from_package() -> str:
    from netautoops import __version__

    return __version__
