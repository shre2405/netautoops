from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import uuid

from netautoops.collector import CommandCollector
from netautoops.comparison import compare_reports, load_baseline_report
from netautoops.connectors.offline import OfflineConnector
from netautoops.connectors.ssh import SSHConnector
from netautoops.inventory import load_expected_state, load_inventory
from netautoops.models import CollectionResult, ValidationReport
from netautoops.reporting import ReportGenerator
from netautoops.validation import ValidationEngine


def make_run_id(phase: str) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return f"{timestamp}-{phase}-{uuid.uuid4().hex[:8]}"


def file_sha256(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_validation(
    *,
    project_root: str | Path,
    inventory_path: str | Path,
    expected_state_path: str | Path,
    mode: str,
    phase: str,
    workers: int = 5,
    selected_devices: set[str] | None = None,
    baseline_report: str | None = None,
) -> tuple[ValidationReport, dict[str, Path]]:
    root = Path(project_root).resolve()
    devices = load_inventory(inventory_path)
    if selected_devices:
        known = {device.name for device in devices}
        unknown = selected_devices - known
        if unknown:
            raise ValueError(f"Unknown device(s): {', '.join(sorted(unknown))}")
        devices = [device for device in devices if device.name in selected_devices]

    expected_state = load_expected_state(expected_state_path)
    run_id = make_run_id(phase)

    def connector_factory(device):
        if mode == "offline":
            return OfflineConnector(device, project_root=root)
        if mode == "live":
            return SSHConnector(device)
        raise ValueError(f"Unsupported connector mode: {mode}")

    collector = CommandCollector(
        connector_factory=connector_factory,
        collected_root=root / "collected_state",
        backup_root=root / "backups",
        run_id=run_id,
    )
    collections: dict[str, CollectionResult] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(devices)))) as executor:
        futures = {executor.submit(collector.collect, device): device for device in devices}
        for future in as_completed(futures):
            result = future.result()
            collections[result.device.name] = result

    engine = ValidationEngine(expected_state, root / "golden_configs")
    device_reports = [
        engine.validate(collections[device.name])
        for device in devices
    ]
    effective_check_scope = sorted(
        {check.check for device_report in device_reports for check in device_report.checks}
    )
    report = ValidationReport(
        run_id=run_id,
        phase=phase,
        mode=mode,
        generated_at=datetime.now(timezone.utc).isoformat(),
        devices=device_reports,
        inventory_hash=file_sha256(inventory_path),
        expected_state_hash=file_sha256(expected_state_path),
        effective_device_scope=sorted(device.name for device in devices),
        effective_check_scope=effective_check_scope,
        baseline_report=baseline_report,
    )
    if baseline_report:
        baseline_path = Path(baseline_report)
        if not baseline_path.is_absolute():
            baseline_path = root / baseline_path
        baseline = load_baseline_report(baseline_path)
        report.baseline_report = str(baseline_path)
        report.pre_post_delta = compare_reports(baseline, report.to_dict())
    paths = ReportGenerator(root / "reports").generate(report)
    return report, paths


def run_backup(
    *,
    project_root: str | Path,
    inventory_path: str | Path,
    mode: str,
    workers: int = 5,
    selected_devices: set[str] | None = None,
) -> tuple[str, list[CollectionResult]]:
    root = Path(project_root).resolve()
    devices = load_inventory(inventory_path)
    if selected_devices:
        known = {device.name for device in devices}
        unknown = selected_devices - known
        if unknown:
            raise ValueError(f"Unknown device(s): {', '.join(sorted(unknown))}")
        devices = [device for device in devices if device.name in selected_devices]
    run_id = make_run_id("backup")

    def connector_factory(device):
        return (
            OfflineConnector(device, project_root=root)
            if mode == "offline"
            else SSHConnector(device)
        )

    collector = CommandCollector(
        connector_factory, root / "collected_state", root / "backups", run_id
    )
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(devices)))) as executor:
        results = list(executor.map(collector.collect, devices))
    return run_id, results
