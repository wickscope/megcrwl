"""Command line for MegCRWL."""

from __future__ import annotations

import argparse
import base64
import json
import sys

from megcrwl.report import dump_json, render_text, write_json
from megcrwl.scan import _as_text, scan_files, scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="megcrwl",
        description=(
            "Scan local wallet backups for Bitcoin, Ethereum, and Solana secrets. "
            "Secrets stay on this machine. Only derived public addresses are sent to explorers, "
            "and only when balance checks are enabled. MegCRWL never signs or broadcasts transactions."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Recursively scan a directory or file")
    scan.add_argument("path", nargs="?", help="File or directory to scan")
    scan.add_argument("--stdin", action="store_true", help="Read a JSON file bundle from stdin")
    scan.add_argument("--format", choices=("text", "json", "both"), default="text")
    scan.add_argument("--json", dest="json_out", help="Write a JSON report to this path (mode 0600)")
    scan.add_argument("--offline", action="store_true", help="Do not query balance APIs")
    scan.add_argument(
        "--address-count", type=int, default=3, help="Receive addresses to derive per path (1-20)"
    )
    scan.add_argument("--deep", action="store_true", help="Derive more indexes and change addresses")
    scan.add_argument("--max-file-mb", type=float, default=8.0)
    scan.add_argument("--balance-limit", type=int, default=48)
    scan.add_argument("--show-secrets", action="store_true", help="Print secrets in the text report")
    scan.add_argument("--redact", action="store_true", help="Omit secrets from the JSON report")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.error("Unknown command")
        return 2
    try:
        if args.stdin:
            payload = json.loads(sys.stdin.read() or "{}")
            files = []
            for item in payload.get("files") or []:
                name = str(item.get("name") or "input.txt")
                if "/" in name or "\\" in name or name.startswith("."):
                    raise ValueError(f"Refusing file name {name}")
                content = item.get("content")
                if not isinstance(content, str):
                    raise ValueError(f"{name} is missing text content")
                if item.get("encoding") == "base64":
                    try:
                        raw = base64.b64decode(content, validate=True)
                    except Exception as exc:
                        raise ValueError(f"{name} is not valid base64") from exc
                    if len(raw) > 8 * 1024 * 1024:
                        raise ValueError(f"{name} is too large")
                    text = _as_text(raw) or ""
                else:
                    if len(content) > 2_000_000:
                        raise ValueError(f"{name} is too large")
                    text = content
                files.append((name, text))
            report = scan_files(
                files,
                root="stdin",
                balances=bool(payload.get("balances", not args.offline)),
                address_count=int(payload.get("address_count", args.address_count)),
                deep=bool(payload.get("deep", args.deep)),
                balance_limit=int(payload.get("balance_limit", args.balance_limit)),
            )
        else:
            if not args.path:
                parser.error("scan requires a path, or --stdin")
            report = scan_path(
                args.path,
                balances=not args.offline,
                address_count=args.address_count,
                deep=args.deep,
                max_file_mb=args.max_file_mb,
                balance_limit=args.balance_limit,
            )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"megcrwl: {exc}", file=sys.stderr)
        return 1

    include_secrets = not args.redact
    if args.json_out:
        write_json(report, args.json_out, include_secrets=include_secrets)
        print(f"wrote {args.json_out}", file=sys.stderr)
    if args.format in {"json", "both"}:
        print(dump_json(report, include_secrets=include_secrets))
    if args.format in {"text", "both"}:
        target = sys.stderr if args.format == "both" else sys.stdout
        print(render_text(report, show_secrets=args.show_secrets), file=target, end="")
    return 0
