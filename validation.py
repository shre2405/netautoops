from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

from netautoops.drift import DriftDetector
from netautoops.inventory import expectations_for
from netautoops.models import CheckResult, CollectionResult, DeviceReport, DriftResult
from netautoops.parsers import (
    parse_bgp_neighbors,
    parse_interfaces,
    parse_ospf_neighbors,
    parse_routes,
    parse_running_config,
)
from netautoops.rollback import RollbackPlanner


class ValidationEngine:
    def __init__(self, expected_state: dict[str, Any], golden_root: str | Path) -> None:
        self.expected_state = expected_state
        ignore_patterns = expected_state.get("global", {}).get("drift_ignore_patterns", [])
        self.drift_detector = DriftDetector(golden_root, ignore_patterns)
        self.rollback_planner = RollbackPlanner()

    def validate(self, collection: CollectionResult) -> DeviceReport:
        device = collection.device
        expected = expectations_for(self.expected_state, device.name)
        outputs = collection.outputs
        checks: list[CheckResult] = []
        parser_errors: dict[str, str] = {}
        parser_diagnostics: dict[str, list[str]] = {}

        checks.append(
            self._check(
                "device_reachable",
                "PASS" if collection.reachable else "FAIL",
                True,
                collection.reachable,
                "Verify management routing, ACLs, device availability, and SSH service.",
                "connectivity",
                "critical",
            )
        )

        interface_dependency, interface_result = self._parse_command(
            collection,
            "show ip interface brief",
            parse_interfaces,
            parser_errors,
            parser_diagnostics,
        )
        interfaces = interface_result.data if interface_result else {}
        for interface, desired_state in expected.get("interfaces", {}).items():
            observed = interfaces.get(interface, {}).get("operational_state", "missing")
            checks.append(
                self._check(
                    f"interface_status:{interface}",
                    interface_dependency or ("PASS" if observed == desired_state else "FAIL"),
                    desired_state,
                    self._dependency_observed(
                        collection, "show ip interface brief", parser_errors
                    )
                    if interface_dependency
                    else observed,
                    f"Inspect cabling and errors, then restore {interface} to {desired_state}.",
                    "interfaces",
                    "critical",
                )
            )

        ospf_dependency, ospf_result = self._parse_command(
            collection,
            "show ip ospf neighbor",
            parse_ospf_neighbors,
            parser_errors,
            parser_diagnostics,
        )
        ospf = ospf_result.data if ospf_result else {}
        for neighbor in expected.get("ospf_neighbors", []):
            neighbor_id = str(neighbor["neighbor_id"])
            desired_state = str(neighbor.get("state", "FULL")).upper()
            observed = ospf.get(neighbor_id, "missing")
            checks.append(
                self._check(
                    f"ospf_neighbor:{neighbor_id}",
                    ospf_dependency or ("PASS" if observed == desired_state else "FAIL"),
                    desired_state,
                    self._dependency_observed(
                        collection, "show ip ospf neighbor", parser_errors
                    )
                    if ospf_dependency
                    else observed,
                    "Verify OSPF interface state, area, timers, authentication, and reachability.",
                    "routing",
                    "critical",
                )
            )

        bgp_dependency, bgp_result = self._parse_command(
            collection,
            "show ip bgp summary",
            parse_bgp_neighbors,
            parser_errors,
            parser_diagnostics,
        )
        bgp = bgp_result.data if bgp_result else {}
        for neighbor in expected.get("bgp_neighbors", []):
            peer = str(neighbor["peer"])
            desired_state = str(neighbor.get("state", "Established"))
            observed = bgp.get(peer, "missing")
            checks.append(
                self._check(
                    f"bgp_neighbor:{peer}",
                    bgp_dependency
                    or ("PASS" if observed.lower() == desired_state.lower() else "FAIL"),
                    desired_state,
                    self._dependency_observed(
                        collection, "show ip bgp summary", parser_errors
                    )
                    if bgp_dependency
                    else observed,
                    "Check peer reachability, ASN, source interface, authentication, and policy.",
                    "routing",
                    "critical",
                )
            )

        route_dependency, route_result = self._parse_command(
            collection,
            "show ip route",
            parse_routes,
            parser_errors,
            parser_diagnostics,
        )
        routes = route_result.data if route_result else set()
        for route in expected.get("expected_routes", []):
            checks.append(
                self._check(
                    f"expected_route:{route}",
                    route_dependency or ("PASS" if route in routes else "FAIL"),
                    "present",
                    self._dependency_observed(
                        collection, "show ip route", parser_errors
                    )
                    if route_dependency
                    else ("present" if route in routes else "missing"),
                    f"Verify the route source and restore reachability for {route}.",
                    "routing",
                    "critical",
                )
            )

        require_default = bool(expected.get("require_default_route", False))
        if require_default:
            checks.append(
                self._check(
                    "default_route_present",
                    route_dependency or ("PASS" if "0.0.0.0/0" in routes else "FAIL"),
                    "present",
                    self._dependency_observed(
                        collection, "show ip route", parser_errors
                    )
                    if route_dependency
                    else ("present" if "0.0.0.0/0" in routes else "missing"),
                    "Restore the approved default route or upstream route advertisement.",
                    "routing",
                    "critical",
                )
            )

        unexpected_routes = self._unexpected_routes(
            routes, expected.get("allowed_route_prefixes", [])
        )
        checks.append(
            self._check(
                "unexpected_route_detection",
                route_dependency or ("PASS" if not unexpected_routes else "FAIL"),
                [],
                self._dependency_observed(collection, "show ip route", parser_errors)
                if route_dependency
                else unexpected_routes,
                "Review prefixes outside the allowed route policy; verify route source and approved scope.",
                "policy",
                "critical",
            )
        )

        config_dependency, config_result = self._parse_command(
            collection,
            "show running-config",
            parse_running_config,
            parser_errors,
            parser_diagnostics,
        )
        config = outputs.get("show running-config", "")
        normalized_config = config_result.data if config_result else []
        drift = (
            self.drift_detector.compare(device.name, config)
            if config_dependency is None
            else DriftResult(
                detected=False,
                status=config_dependency,
                unified_diff="Textual drift was not evaluated because configuration collection failed.",
                error=self._dependency_observed(
                    collection, "show running-config", parser_errors
                ),
            )
        )
        checks.append(
            self._check(
                "textual_config_drift",
                config_dependency or drift.status,
                False,
                self._dependency_observed(
                    collection, "show running-config", parser_errors
                )
                if config_dependency
                else (drift.error or drift.detected),
                "Review section-aware textual drift and reconcile only approved configuration sections.",
                "configuration",
                "high",
            )
        )

        forbidden_matches = (
            self._forbidden_matches(
                normalized_config, expected.get("forbidden_config_patterns", [])
            )
            if config_dependency is None
            else []
        )
        checks.append(
            self._check(
                "forbidden_commands",
                config_dependency or ("PASS" if not forbidden_matches else "FAIL"),
                [],
                self._dependency_observed(
                    collection, "show running-config", parser_errors
                )
                if config_dependency
                else forbidden_matches,
                "Remove forbidden commands and validate the security baseline.",
                "configuration",
                "critical",
            )
        )

        missing_required = (
            [
                line
                for line in expected.get("required_config_lines", [])
                if line not in normalized_config
            ]
            if config_dependency is None
            else []
        )
        checks.append(
            self._check(
                "required_config_lines",
                config_dependency or ("PASS" if not missing_required else "FAIL"),
                "all required lines present",
                self._dependency_observed(
                    collection, "show running-config", parser_errors
                )
                if config_dependency
                else missing_required,
                "Restore missing baseline statements from the approved golden configuration.",
                "configuration",
                "high",
            )
        )

        if any(check.status == "ERROR" for check in checks):
            status = "ERROR"
        elif any(check.status == "FAIL" for check in checks):
            status = "FAIL"
        elif checks and all(check.status == "SKIPPED" for check in checks):
            status = "SKIPPED"
        else:
            status = "PASS"
        actionable_checks = sum(check.status in {"FAIL", "ERROR"} for check in checks)
        return DeviceReport(
            device=device.name,
            hostname=device.hostname,
            role=device.role,
            site=device.site,
            reachable=collection.reachable,
            status=status,
            checks=checks,
            drift=drift,
            rollback_plan=self.rollback_planner.build(
                device.name,
                drift,
                forbidden_matches,
                missing_required,
                actionable_checks,
            ),
            collection_errors=collection.errors,
            parser_errors=parser_errors,
            parser_diagnostics=parser_diagnostics,
            backup_status=collection.backup_status,
            backup_path=collection.backup_path,
            backup_hash=collection.backup_hash,
        )

    @staticmethod
    def _check(
        name: str,
        status: str,
        expected: Any,
        observed: Any,
        remediation: str,
        category: str,
        severity: str,
    ) -> CheckResult:
        return CheckResult(
            check=name,
            status=status,
            severity=severity,
            expected=expected,
            observed=observed,
            remediation=remediation,
            category=category,
        )

    @staticmethod
    def _unexpected_routes(routes: set[str], allowed_prefixes: list[str]) -> list[str]:
        allowed = [ipaddress.ip_network(prefix) for prefix in allowed_prefixes]
        leaks: list[str] = []
        for route in sorted(routes):
            if route == "0.0.0.0/0":
                continue
            network = ipaddress.ip_network(route)
            if not any(network.subnet_of(parent) for parent in allowed):
                leaks.append(route)
        return leaks

    @staticmethod
    def _dependency_status(
        collection: CollectionResult, command: str
    ) -> str | None:
        if not collection.reachable:
            return "SKIPPED"
        if command in collection.errors or command not in collection.outputs:
            return "ERROR"
        return None

    @staticmethod
    def _dependency_observed(
        collection: CollectionResult,
        command: str,
        parser_errors: dict[str, str] | None = None,
    ) -> str:
        if not collection.reachable:
            return "skipped: device unreachable"
        if parser_errors and command in parser_errors:
            return f"parser error: {parser_errors[command]}"
        return f"collection error: {collection.errors.get(command, 'output missing')}"

    @classmethod
    def _parse_command(
        cls,
        collection: CollectionResult,
        command: str,
        parser: Any,
        parser_errors: dict[str, str],
        parser_diagnostics: dict[str, list[str]],
    ) -> tuple[str | None, Any]:
        dependency = cls._dependency_status(collection, command)
        if dependency:
            return dependency, None
        result = parser(
            collection.outputs[command],
            completed=collection.command_completed.get(command),
        )
        if result.diagnostics:
            parser_diagnostics[command] = result.diagnostics
        if not result.success:
            parser_errors[command] = result.error or "unknown parser error"
            return "ERROR", None
        return None, result

    @staticmethod
    def _forbidden_matches(config: list[str], patterns: list[str]) -> list[str]:
        return sorted(
            {
                line.strip()
                for pattern in patterns
                for line in config
                if re.search(pattern, line.strip())
            }
        )
