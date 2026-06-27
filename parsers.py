from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Generic, TypeVar


T = TypeVar("T")


@dataclass
class ParseResult(Generic[T]):
    success: bool
    data: T
    error: str | None = None
    diagnostics: list[str] = field(default_factory=list)


CLI_ERROR_PATTERNS = (
    r"authorization failed",
    r"invalid input",
    r"incomplete command",
    r"ambiguous command",
    r"command not found",
    r"permission denied",
)


DEFAULT_DRIFT_IGNORE_PATTERNS = (
    r"^Building configuration",
    r"^Current configuration",
    r"^Last configuration change",
    r"^NVRAM config last updated",
    r"^ntp clock-period\b",
    r"^license udi\b",
    r"^enable secret\b",
    r"^username \S+ (?:password|secret)\b",
    r"^\s*password \S+",
    r"^\s*secret \S+",
    r"^snmp-server community \S+",
)


def parse_interfaces(
    output: str, *, completed: bool | None = None
) -> ParseResult[dict[str, dict[str, str]]]:
    interfaces: dict[str, dict[str, str]] = {}
    incomplete = _incomplete_output(output, completed)
    if incomplete:
        return ParseResult(False, {}, incomplete, diagnostics=["incomplete_output"])
    if not output.strip():
        return ParseResult(False, {}, "interface output is empty")
    if _cli_error(output):
        return ParseResult(False, {}, "interface command returned a CLI error")
    first_line = output.splitlines()[0].lower()
    if "interface" not in first_line or "status" not in first_line:
        return ParseResult(False, {}, "unexpected interface output header")
    for line in output.splitlines()[1:]:
        match = re.match(
            r"^(?P<name>\S+)\s+(?P<ip>\S+)\s+\S+\s+\S+\s+"
            r"(?P<status>administratively down|up|down)\s+(?P<protocol>up|down)\s*$",
            line.strip(),
        )
        if match:
            item = match.groupdict()
            interfaces[item["name"]] = {
                "ip_address": item["ip"],
                "status": item["status"],
                "protocol": item["protocol"],
                "operational_state": (
                    "up" if item["status"] == "up" and item["protocol"] == "up" else "down"
                ),
            }
    if not interfaces:
        return ParseResult(False, {}, "no interface records could be parsed")
    return ParseResult(
        True,
        interfaces,
        diagnostics=_parse_diagnostics(
            f"parsed {len(interfaces)} interface records", completed, len(interfaces)
        ),
    )


def parse_ospf_neighbors(
    output: str, *, completed: bool | None = None
) -> ParseResult[dict[str, str]]:
    neighbors: dict[str, str] = {}
    incomplete = _incomplete_output(output, completed)
    if incomplete:
        return ParseResult(False, {}, incomplete, diagnostics=["incomplete_output"])
    if not output.strip():
        return ParseResult(False, {}, "OSPF output is empty")
    if _cli_error(output):
        return ParseResult(False, {}, "OSPF command returned a CLI error")
    for line in output.splitlines():
        match = re.match(r"^(?P<id>\d+\.\d+\.\d+\.\d+)\s+\d+\s+(?P<state>\S+)", line.strip())
        if match:
            neighbors[match.group("id")] = match.group("state").split("/")[0].upper()
    lowered = output.lower()
    recognized_empty = any(
        phrase in lowered for phrase in ("no ospf neighbor", "ospf not enabled")
    )
    if not neighbors and "neighbor id" not in lowered and not recognized_empty:
        return ParseResult(False, {}, "unexpected or malformed OSPF output")
    return ParseResult(
        True,
        neighbors,
        diagnostics=_parse_diagnostics(
            f"parsed {len(neighbors)} OSPF neighbors", completed, len(neighbors)
        ),
    )


def parse_bgp_neighbors(
    output: str, *, completed: bool | None = None
) -> ParseResult[dict[str, str]]:
    neighbors: dict[str, str] = {}
    incomplete = _incomplete_output(output, completed)
    if incomplete:
        return ParseResult(False, {}, incomplete, diagnostics=["incomplete_output"])
    if not output.strip():
        return ParseResult(False, {}, "BGP output is empty")
    if _cli_error(output):
        return ParseResult(False, {}, "BGP command returned a CLI error")
    for line in output.splitlines():
        match = re.match(
            r"^(?P<peer>\d+\.\d+\.\d+\.\d+)\s+\d+\s+\d+\s+.+\s+(?P<state>\S+)$",
            line.strip(),
        )
        if match:
            raw_state = match.group("state")
            neighbors[match.group("peer")] = (
                "Established" if raw_state.isdigit() else raw_state
            )
    lowered = output.lower()
    recognized_empty = any(
        phrase in lowered for phrase in ("bgp not active", "bgp not enabled")
    )
    if not neighbors and "neighbor" not in lowered and not recognized_empty:
        return ParseResult(False, {}, "unexpected or malformed BGP output")
    return ParseResult(
        True,
        neighbors,
        diagnostics=_parse_diagnostics(
            f"parsed {len(neighbors)} BGP neighbors", completed, len(neighbors)
        ),
    )


def parse_routes(
    output: str, *, completed: bool | None = None
) -> ParseResult[set[str]]:
    incomplete = _incomplete_output(output, completed)
    if incomplete:
        return ParseResult(False, set(), incomplete, diagnostics=["incomplete_output"])
    if not output.strip():
        return ParseResult(False, set(), "route output is empty")
    if _cli_error(output):
        return ParseResult(False, set(), "route command returned a CLI error")
    routes = set(
        re.findall(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})(?![\d.])", output)
    )
    lowered = output.lower()
    if not routes and "gateway of last resort" not in lowered:
        return ParseResult(False, set(), "unexpected or malformed route output")
    return ParseResult(
        True,
        routes,
        diagnostics=_parse_diagnostics(
            f"parsed {len(routes)} route prefixes", completed, len(routes)
        ),
    )


def parse_running_config(
    output: str, *, completed: bool | None = None
) -> ParseResult[list[str]]:
    incomplete = _incomplete_output(output, completed)
    if incomplete:
        return ParseResult(False, [], incomplete, diagnostics=["incomplete_output"])
    if not output.strip():
        return ParseResult(False, [], "running configuration is empty")
    matched_error = _cli_error(output)
    if matched_error:
        return ParseResult(
            False,
            [],
            f"running configuration contains CLI error: {matched_error}",
        )
    lines = normalize_config(output)
    signatures = {
        signature
        for signature in ("hostname", "interface", "router", "ip route", "version")
        if any(re.match(rf"^\s*{re.escape(signature)}\b", line, re.IGNORECASE) for line in lines)
    }
    if "hostname" not in signatures or len(signatures) < 2:
        return ParseResult(
            False,
            [],
            "running configuration lacks required configuration signatures",
            diagnostics=[f"signatures found: {', '.join(sorted(signatures)) or 'none'}"],
        )
    final_line = next(
        (line.strip().lower() for line in reversed(output.splitlines()) if line.strip()),
        "",
    )
    if completed is not True and final_line != "end":
        return ParseResult(
            False,
            [],
            "incomplete_output: running configuration has no completion marker or connector evidence",
            diagnostics=["expected final 'end' marker"],
        )
    return ParseResult(
        True,
        lines,
        diagnostics=[
            f"configuration signatures: {', '.join(sorted(signatures))}",
            "completion verified by connector"
            if completed is True
            else f"completion marker: {final_line}",
        ],
    )


def normalize_config(
    config: str,
    *,
    ignore_patterns: tuple[str, ...] | list[str] = (),
    drift_mode: bool = False,
) -> list[str]:
    patterns = list(ignore_patterns)
    if drift_mode:
        patterns = [*DEFAULT_DRIFT_IGNORE_PATTERNS, *patterns]

    normalized: list[str] = []
    banner_delimiter: str | None = None
    generated_section = False
    for raw_line in config.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if banner_delimiter is not None:
            if stripped == banner_delimiter:
                banner_delimiter = None
            continue
        if generated_section:
            if line and not line.startswith(" "):
                generated_section = False
            else:
                continue
        if drift_mode and stripped.startswith("banner "):
            banner_delimiter = stripped.split()[-1]
            continue
        if drift_mode and stripped.startswith("crypto pki certificate chain"):
            generated_section = True
            continue
        if not stripped or stripped.startswith(("!", "#")):
            continue
        if any(re.search(pattern, line) for pattern in patterns):
            continue
        normalized.append(line)
    return normalized


def canonicalize_config(
    config: str, ignore_patterns: tuple[str, ...] | list[str] = ()
) -> list[str]:
    """Normalize noise and compare top-level configuration sections independent of order."""
    lines = normalize_config(config, ignore_patterns=ignore_patterns, drift_mode=True)
    sections: list[list[str]] = []
    current: list[str] = []
    for line in lines:
        if not line.startswith(" "):
            if current:
                sections.append(current)
            current = [line]
        elif current:
            current.append(line)
        else:
            current = [line]
    if current:
        sections.append(current)
    return [line for section in sorted(sections, key=lambda item: item[0]) for line in section]


def _cli_error(output: str) -> str | None:
    for pattern in CLI_ERROR_PATTERNS:
        if re.search(pattern, output, re.IGNORECASE):
            return pattern
    return None


def _incomplete_output(output: str, completed: bool | None) -> str | None:
    if completed is False:
        return "incomplete_output: connector reported command did not complete"
    truncation_patterns = (
        r"--more--",
        r"\[output truncated\]",
        r"<output truncated>",
        r"\bincomplete_output\b",
        r"\bcommand timed out\b",
    )
    for pattern in truncation_patterns:
        if re.search(pattern, output, re.IGNORECASE):
            return f"incomplete_output: matched truncation indicator {pattern!r}"
    return None


def _parse_diagnostics(
    parsed_message: str, completed: bool | None, record_count: int
) -> list[str]:
    diagnostics = [parsed_message]
    if completed is True:
        diagnostics.append("completion verified by connector")
    elif completed is None:
        diagnostics.append("completion evidence unavailable")
        if record_count <= 1:
            diagnostics.append(
                "incomplete_output cannot be excluded for single-record output"
            )
    return diagnostics
