from __future__ import annotations

import os
from typing import Any

from netautoops.connectors.base import ConnectorError, DeviceConnector


class SSHConnector(DeviceConnector):
    """Netmiko-backed extension point; dependency and credentials are loaded lazily."""

    def __init__(self, device) -> None:
        super().__init__(device)
        self.connection: Any = None
        self.completed_commands: set[str] = set()

    def connect(self) -> None:
        try:
            from netmiko import ConnectHandler
        except ImportError as exc:
            raise ConnectorError(
                "Live mode requires the optional dependency: pip install '.[live]'"
            ) from exc

        username = self.device.username or os.getenv("NETAUTOOPS_USERNAME")
        password = self.device.password or os.getenv("NETAUTOOPS_PASSWORD")
        if not username or not password:
            raise ConnectorError(
                f"Credentials unavailable for {self.device.name}; set "
                "NETAUTOOPS_USERNAME and NETAUTOOPS_PASSWORD"
            )
        try:
            self.connection = ConnectHandler(
                device_type=self.device.platform,
                host=self.device.hostname,
                username=username,
                password=password,
                port=self.device.port,
                timeout=self.device.timeout,
            )
        except Exception as exc:
            raise ConnectorError(f"SSH connection failed for {self.device.name}: {exc}") from exc

    def send_command(self, command: str) -> str:
        if self.connection is None:
            raise ConnectorError(f"Connector for {self.device.name} is not connected")
        try:
            output = str(self.connection.send_command(command))
            self.completed_commands.add(command)
            return output
        except Exception as exc:
            raise ConnectorError(
                f"Command '{command}' failed on {self.device.name}: {exc}"
            ) from exc

    def command_completed(self, command: str) -> bool | None:
        return command in self.completed_commands

    def disconnect(self) -> None:
        if self.connection is not None:
            self.connection.disconnect()
            self.connection = None
