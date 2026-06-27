from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Callable

from netautoops.connectors.base import DeviceConnector
from netautoops.connectors.offline import command_filename
from netautoops.models import CollectionResult, Device
from netautoops.parsers import parse_running_config

COMMANDS = (
    "show ip interface brief",
    "show ip ospf neighbor",
    "show ip bgp summary",
    "show ip route",
    "show running-config",
)


class CommandCollector:
    def __init__(
        self,
        connector_factory: Callable[[Device], DeviceConnector],
        collected_root: str | Path,
        backup_root: str | Path,
        run_id: str,
    ) -> None:
        self.connector_factory = connector_factory
        self.collected_root = Path(collected_root)
        self.backup_root = Path(backup_root)
        self.run_id = run_id

    def collect(self, device: Device) -> CollectionResult:
        result = CollectionResult(device=device, reachable=False)
        connector = self.connector_factory(device)
        try:
            connector.connect()
            result.reachable = True
            for command in COMMANDS:
                try:
                    result.outputs[command] = connector.send_command(command)
                    completed = connector.command_completed(command)
                    if completed is not None:
                        result.command_completed[command] = completed
                except Exception as exc:
                    result.errors[command] = str(exc)
        except Exception as exc:
            result.errors["connection"] = str(exc)
        finally:
            try:
                connector.disconnect()
            except Exception as exc:
                result.errors["disconnect"] = str(exc)
        self._persist_backup(result)
        try:
            self._persist_collection(result)
        except OSError as exc:
            result.errors["collection_persistence"] = str(exc)
        return result

    def _persist_collection(self, result: CollectionResult) -> None:
        device_dir = self.collected_root / self.run_id / result.device.name
        device_dir.mkdir(parents=True, exist_ok=True)
        for command, output in result.outputs.items():
            (device_dir / command_filename(command)).write_text(output, encoding="utf-8")
        metadata = {
            "device": result.device.name,
            "hostname": result.device.hostname,
            "reachable": result.reachable,
            "collected_at": result.collected_at,
            "commands_collected": list(result.outputs),
            "errors": result.errors,
            "backup_status": result.backup_status,
            "backup_path": result.backup_path,
            "backup_hash": result.backup_hash,
            "command_completed": result.command_completed,
        }
        (device_dir / "metadata.json").write_text(
            json.dumps(metadata, indent=2), encoding="utf-8"
        )

    def _persist_backup(self, result: CollectionResult) -> None:
        if not result.reachable:
            result.backup_status = "skipped"
            return
        running_config = result.outputs.get("show running-config")
        if not running_config or "show running-config" in result.errors:
            result.backup_status = "failed"
            result.errors.setdefault("backup", "Running configuration was not collected")
            return
        config_result = parse_running_config(
            running_config,
            completed=result.command_completed.get("show running-config"),
        )
        if not config_result.success:
            result.backup_status = "failed"
            result.errors["backup"] = config_result.error or "Invalid running configuration"
            return
        try:
            backup_dir = self.backup_root / self.run_id
            backup_dir.mkdir(parents=True, exist_ok=True)
            backup_path = backup_dir / f"{result.device.name}.cfg"
            backup_path.write_text(running_config, encoding="utf-8")
            if not backup_path.is_file() or backup_path.stat().st_size == 0:
                raise OSError("Backup verification found an empty or missing file")
            result.backup_status = "success"
            result.backup_path = str(backup_path)
            result.backup_hash = hashlib.sha256(backup_path.read_bytes()).hexdigest()
        except OSError as exc:
            result.backup_status = "failed"
            result.errors["backup"] = str(exc)
