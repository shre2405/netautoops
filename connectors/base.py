from __future__ import annotations

from abc import ABC, abstractmethod

from netautoops.models import Device


class ConnectorError(RuntimeError):
    """Base exception for device connection and command failures."""


class DeviceConnector(ABC):
    def __init__(self, device: Device) -> None:
        self.device = device

    @abstractmethod
    def connect(self) -> None:
        """Establish or verify a device connection."""

    @abstractmethod
    def send_command(self, command: str) -> str:
        """Execute a show command and return raw text."""

    @abstractmethod
    def disconnect(self) -> None:
        """Close any held resources."""

    def command_completed(self, command: str) -> bool | None:
        """Return connector evidence that the command reached a normal completion boundary."""
        return None

    def __enter__(self) -> DeviceConnector:
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.disconnect()
