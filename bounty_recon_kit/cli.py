"""CLI for bounty-recon-kit.

Usage:
    python -m bounty_recon_kit example.com [--wordlist words.txt] [--json out.json] [--delay 0.2]

Exit codes: 0 = done, 2 = error (bad domain, missing wordlist, ...).
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .recon import load_wordlist, run_pipeline

EXIT_OK = 0
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bounty-recon-kit",
        description=(
            "Bug-bounty recon pipeline: subdomains, live hosts, tech "
            "detection and redirect-param discovery for ONE authorized "
            "target domain. Read-only, low rate, no exploitation."
        ),
    )
    parser.add_argument("domain", help="target domain in scope, e.g. example.com")
    parser.add_argument(
        "--wordlist",
        default=None,
        help="wordlist file, one subdomain label per line (default: built-in list)",
    )
    parser.add_argument(
        "--json",
        default=None,
        metavar="FILE",
        help="also write the full ranked results as JSON to FILE",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.2,
        help="seconds between requests (default: 0.2)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="per-request timeout in seconds (default: 5.0)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _print_results(report: dict) -> None:
    print(f"\nTarget: {report['domain']}")
    print(f"Subdomains resolved: {len(report['subdomains'])}")
    print(f"Live hosts: {len(report['results'])}\n")
    if not report["results"]:
        print("No live hosts found. Nothing to rank.")
        return
    print("Ranked targets (live hosts with login surfaces and redirect params first):")
    for i, result in enumerate(report["results"], 1):
        print(f"\n  [{i}] {result['url']}  (score {result['score']})")
        print(f"      status: {result['status']}  title: {result['title'] or '-'}")
        if result.get("final_url") and result["final_url"] != result["url"]:
            print(f"      final URL: {result['final_url']}")
        if result["redirect_chain"]:
            print(f"      redirect chain: {' -> '.join(result['redirect_chain'])}")
        if result["tech"]:
            print(f"      tech: {', '.join(result['tech'])}")
        if result["redirect_params"]:
            print(f"      redirect params: {', '.join(result['redirect_params'])}")
        if result["login_surface"]:
            print("      login surface: yes")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.delay < 0 or args.timeout <= 0:
        print("error: --delay must be >= 0 and --timeout must be > 0", file=sys.stderr)
        return EXIT_ERROR
    try:
        words = load_wordlist(args.wordlist)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"error: cannot read wordlist: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        report = run_pipeline(
            args.domain, words=words, delay=args.delay, timeout=args.timeout
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _print_results(report)
    if args.json:
        try:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
            print(f"\nJSON written to {args.json}")
        except OSError as exc:
            print(f"error: cannot write JSON: {exc}", file=sys.stderr)
            return EXIT_ERROR
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
