from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

import yaml

from netautoops.models import Device


class InventoryError(ValueError):
    """Raised when inventory data is invalid."""


def load_yaml(path: str | Path) -> dict[str, Any]:
    file_path = Path(path)
    if not file_path.is_file():
        raise InventoryError(f"YAML file not found: {file_path}")
    with file_path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise InventoryError(f"Top-level YAML value must be a mapping: {file_path}")
    return data


def load_inventory(path: str | Path) -> list[Device]:
    data = load_yaml(path)
    defaults = data.get("defaults", {})
    raw_devices = data.get("devices")
    if not isinstance(raw_devices, dict) or not raw_devices:
        raise InventoryError("Inventory must contain a non-empty 'devices' mapping")

    devices: list[Device] = []
    for name, attributes in raw_devices.items():
        if not isinstance(attributes, dict):
            raise InventoryError(f"Device '{name}' attributes must be a mapping")
        merged = {**defaults, **attributes}
        missing = [key for key in ("hostname", "platform", "role", "site") if not merged.get(key)]
        if missing:
            raise InventoryError(f"Device '{name}' is missing: {', '.join(missing)}")
        devices.append(
            Device(
                name=name,
                hostname=str(merged["hostname"]),
                platform=str(merged["platform"]),
                role=str(merged["role"]),
                site=str(merged["site"]),
                port=int(merged.get("port", 22)),
                timeout=int(merged.get("timeout", 15)),
                tags=tuple(merged.get("tags", [])),
                offline_data_root=str(
                    merged.get("offline_data_root", "sample_data/command_outputs")
                ),
                username=merged.get("username"),
                password=merged.get("password"),
            )
        )
    return devices


def load_expected_state(path: str | Path) -> dict[str, Any]:
    data = load_yaml(path)
    if not isinstance(data.get("devices"), dict) or not data["devices"]:
        raise InventoryError("Expected-state file must contain a 'devices' mapping")
    global_state = data.get("global", {})
    if not isinstance(global_state, dict):
        raise InventoryError("Expected-state 'global' value must be a mapping")
    global_patterns = list(global_state.get("forbidden_config_patterns", []))
    global_patterns.extend(global_state.get("drift_ignore_patterns", []))
    for pattern in global_patterns:
        try:
            re.compile(pattern)
        except (re.error, TypeError) as exc:
            raise InventoryError(f"Invalid forbidden config pattern: {pattern!r}") from exc
    for prefix in global_state.get("allowed_route_prefixes", []):
        try:
            ipaddress.ip_network(prefix)
        except ValueError as exc:
            raise InventoryError(f"Invalid allowed route prefix: {prefix!r}") from exc
    for name, state in data["devices"].items():
        if not isinstance(state, dict):
            raise InventoryError(f"Expected state for '{name}' must be a mapping")
        if "interfaces" in state and not isinstance(state["interfaces"], dict):
            raise InventoryError(f"Expected interfaces for '{name}' must be a mapping")
        for key in ("ospf_neighbors", "bgp_neighbors", "expected_routes"):
            if key in state and not isinstance(state[key], list):
                raise InventoryError(f"Expected '{key}' for '{name}' must be a list")
        for pattern in state.get("forbidden_config_patterns", []):
            try:
                re.compile(pattern)
            except (re.error, TypeError) as exc:
                raise InventoryError(
                    f"Invalid forbidden config pattern for '{name}': {pattern!r}"
                ) from exc
    return data


def expectations_for(data: dict[str, Any], device_name: str) -> dict[str, Any]:
    global_expectations = data.get("global", {})
    device_expectations = data.get("devices", {}).get(device_name)
    if device_expectations is None:
        raise InventoryError(f"No expected state defined for device '{device_name}'")
    merged = {**global_expectations, **device_expectations}
    for list_key in ("required_config_lines", "forbidden_config_patterns"):
        merged[list_key] = list(global_expectations.get(list_key, [])) + list(
            device_expectations.get(list_key, [])
        )
    return merged
