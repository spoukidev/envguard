"""Command-line interface for EnvGuard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .models import Severity
from .reporters import format_json, format_sarif, format_text
from .scanner import scan_path
from .template import generate_template


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envguard",
        description="Offline .env and configuration security auditor.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_cmd = subparsers.add_parser("scan", help="Audit .env files in a directory or file.")
    scan_cmd.add_argument(
        "target",
        nargs="?",
        default=".",
        help="File or directory to audit (default: current directory).",
    )
    scan_cmd.add_argument(
        "--example",
        type=Path,
        default=None,
        help="Explicit .env.example file path for schema parity checks.",
    )
    scan_cmd.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    scan_cmd.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        default="high",
        help="Minimum severity that causes a non-zero exit code (default: high).",
    )
    scan_cmd.add_argument(
        "--no-gitignore-check",
        action="store_true",
        help="Skip verifying that .env is ignored in .gitignore.",
    )

    tpl_cmd = subparsers.add_parser(
        "template",
        help="Generate a sanitized .env.example template from an existing .env file.",
    )
    tpl_cmd.add_argument("source", type=Path, help="Path to source .env file.")
    tpl_cmd.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Optional output path (prints to stdout if omitted).",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        target = Path(args.target)
        if not target.exists():
            print(f"Error: target path does not exist: {target}", file=sys.stderr)
            return 2

        result = scan_path(
            target,
            example_file=args.example,
            check_gitignore=not args.no_gitignore_check,
        )

        if args.format == "json":
            print(format_json(result))
        elif args.format == "sarif":
            print(format_sarif(result))
        else:
            print(format_text(result))

        threshold = Severity(args.fail_on)
        return 1 if result.has_failure(threshold) else 0

    if args.command == "template":
        if not args.source.is_file():
            print(f"Error: source file does not exist: {args.source}", file=sys.stderr)
            return 2

        scrubbed = generate_template(args.source, args.output)
        if args.output is None:
            sys.stdout.write(scrubbed)
        else:
            print(f"Wrote sanitized template to {args.output}")
        return 0

    return 0
