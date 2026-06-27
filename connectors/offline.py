from __future__ import annotations

import re
from pathlib import Path

import yaml

from netautoops.connectors.base import ConnectorError, DeviceConnector


def command_filename(command: str) -> str:
    normalized = re.sub(r"[^a-z0-9]+", "_", command.lower()).strip("_")
    return f"{normalized}.txt"


class OfflineConnector(DeviceConnector):
    """Reads deterministic captured command output from disk."""

    def __init__(self, device, project_root: str | Path = ".") -> None:
        super().__init__(device)
        self.project_root = Path(project_root)
        self.device_dir = (
            self.project_root / device.offline_data_root / device.name
        ).resolve()
        self.connected = False
        self.completion_metadata: dict[str, bool] = {}

    def connect(self) -> None:
        if not self.device_dir.is_dir():
            raise ConnectorError(
                f"Offline dataset is missing for {self.device.name}: {self.device_dir}"
            )
        metadata_path = self.device_dir / "command_metadata.yaml"
        if metadata_path.is_file():
            raw_metadata = yaml.safe_load(metadata_path.read_text(encoding="utf-8")) or {}
            commands = raw_metadata.get("commands", {}) if isinstance(raw_metadata, dict) else {}
            if not isinstance(commands, dict):
                raise ConnectorError(
                    f"Offline command metadata must contain a commands mapping: {metadata_path}"
                )
            self.completion_metadata = {
                str(command): attributes["command_completed"]
                for command, attributes in commands.items()
                if isinstance(attributes, dict)
                and isinstance(attributes.get("command_completed"), bool)
            }
        self.connected = True

    def send_command(self, command: str) -> str:
        if not self.connected:
            raise ConnectorError(f"Connector for {self.device.name} is not connected")
        capture = self.device_dir / command_filename(command)
        if not capture.is_file():
            raise ConnectorError(
                f"No offline capture for '{command}' on {self.device.name}: {capture.name}"
            )
        return capture.read_text(encoding="utf-8")

    def command_completed(self, command: str) -> bool | None:
        return self.completion_metadata.get(command)

    def disconnect(self) -> None:
        self.connected = False
