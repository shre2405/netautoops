from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from netautoops.runner import run_backup, run_validation


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netautoops",
        description="Network validation framework prototype for collection, drift, and reporting",
    )
    parser.add_argument("--root", default=".", help="Project root (default: current directory)")
    parser.add_argument(
        "--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"], default="INFO"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run = subparsers.add_parser("run", help="Collect, validate, and generate all reports")
    _common_arguments(run)
    run.add_argument("--phase", choices=["pre", "post"], default="pre")
    run.add_argument(
        "--baseline-report",
        help="Optional pre-change JSON report recorded as the post-change baseline",
    )

    backup = subparsers.add_parser("backup", help="Collect and archive device configurations")
    _common_arguments(backup)
    return parser


def _common_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--inventory", default="inventory.yaml")
    parser.add_argument("--mode", choices=["offline", "live"], default="offline")
    parser.add_argument("--device", action="append", help="Device name; may be repeated")
    parser.add_argument("--workers", type=int, default=5)
    if parser.prog.endswith(" run"):
        parser.add_argument("--expected-state", default="expected_state.yaml")


def _resolve(root: Path, path: str) -> Path:
    candidate = Path(path)
    return candidate if candidate.is_absolute() else root / candidate


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    root = Path(args.root).resolve()
    inventory = _resolve(root, args.inventory)
    selected = set(args.device) if args.device else None
    try:
        if args.command == "backup":
            run_id, results = run_backup(
                project_root=root,
                inventory_path=inventory,
                mode=args.mode,
                workers=args.workers,
                selected_devices=selected,
            )
            successful = [
                result.device.name for result in results if result.backup_status == "success"
            ]
            failed = [
                result.device.name for result in results if result.backup_status == "failed"
            ]
            skipped = [
                result.device.name for result in results if result.backup_status == "skipped"
            ]
            print(f"Backup run: {run_id}")
            print(f"backup_success: {len(successful)}")
            print(f"backup_failed: {len(failed)}")
            print(f"backup_skipped: {len(skipped)}")
            if failed:
                print(f"Backup failed: {', '.join(failed)}", file=sys.stderr)
            if skipped:
                print(f"Backup skipped: {', '.join(skipped)}", file=sys.stderr)
            if failed or skipped:
                return 2
            return 0

        report, paths = run_validation(
            project_root=root,
            inventory_path=inventory,
            expected_state_path=_resolve(root, args.expected_state),
            mode=args.mode,
            phase=args.phase,
            workers=args.workers,
            selected_devices=selected,
            baseline_report=args.baseline_report,
        )
        print(f"NetAutoOps {args.phase}-change validation: {report.status}")
        for device in report.devices:
            print(
                f"  {device.device:<20} {device.status:<4} "
                f"(pass={device.passed_checks} fail={device.failed_checks} "
                f"error={device.error_checks} skipped={device.skipped_checks})"
            )
        print(f"JSON report: {paths['json']}")
        print(f"HTML report: {paths['html']}")
        print(f"Rollback plan: {paths['rollback']}")
        return 0 if report.status == "PASS" else 2
    except (OSError, ValueError) as exc:
        logging.getLogger("netautoops").error("%s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
