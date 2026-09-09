#!/usr/bin/env python3
"""
recon.py - Automated subdomain reconnaissance using Subfinder + HTTPX.

Pipeline:
    domain -> subfinder (passive subdomain enumeration)
           -> subdomains.txt (intermediate)
           -> httpx (HTTP probing / metadata collection)
           -> JSONL results
           -> normalized JSON report

Intended for authorized security testing, bug bounty programs, and CTFs
where you have explicit permission to enumerate and probe the target.

Requires: subfinder and httpx (ProjectDiscovery), reachable on $PATH.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)

SUBFINDER_TIMEOUT_SECONDS = 900   # hard ceiling for the subfinder subprocess
HTTPX_TIMEOUT_SECONDS = 1800      # hard ceiling for the httpx subprocess
DEFAULT_THREADS = 25

# Known noise patterns from shared-hosting / cPanel-style wildcard DNS setups,
# where every hosting account gets an auto-generated subdomain such as
# "s50975.cursor.example.com" or "mail.s59267.cursor.example.com". These
# aren't meaningful attack surface for a given target and just add volume.
# Matched as a regex label anywhere in the hostname (case-insensitive).
DEFAULT_NOISE_PATTERNS = [
    r"\.cursor\.",
]

EXIT_OK = 0
EXIT_BAD_ARGS = 2
EXIT_MISSING_DEPENDENCY = 3
EXIT_NO_SUBDOMAINS = 4
EXIT_TOOL_FAILURE = 5
EXIT_INTERRUPTED = 130

SYSTEM_NAME = "subron"

# ANSI color codes. Disabled automatically when stdout isn't a real terminal
# (e.g. piped to a file) or when NO_COLOR is set, so output stays clean in logs.
_USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


class Ansi:
    CYAN = "36"
    BOLD_CYAN = "1;36"
    GREEN = "32"
    YELLOW = "33"
    RED = "31"
    BOLD = "1"
    DIM = "2"


# ASCII wordmark for "subron", shown once at startup.
ASCII_LOGO = r"""
    _____ __  ______  ____  ____  _   __
   / ___// / / / __ )/ __ \/ __ \/ | / /
   \__ \/ / / / __  / /_/ / / / /  |/ /
  ___/ / /_/ / /_/ / _, _/ /_/ / /|  /
 /____/\____/_____/_/ |_|\____/_/ |_/
"""

TAGLINE = "automated subdomain recon — subfinder + httpx"


def print_logo() -> None:
    """Print the subron startup banner."""
    print(_c(Ansi.BOLD_CYAN, ASCII_LOGO))
    width = 40
    print(_c(Ansi.DIM, TAGLINE.center(width)))
    print()


# --------------------------------------------------------------------------
# Logging helpers
# --------------------------------------------------------------------------

class Logger:
    """Small logging wrapper so verbosity is controlled from one place."""

    def __init__(self, verbose: bool = False) -> None:
        self.verbose = verbose

    def info(self, msg: str) -> None:
        if self.verbose:
            print(_c(Ansi.DIM, f"[INFO] {msg}"))

    def ok(self, msg: str) -> None:
        print(f"{_c(Ansi.GREEN, '[+]')} {msg}")

    def warn(self, msg: str) -> None:
        print(f"{_c(Ansi.YELLOW, '[!]')} {msg}")

    def error(self, msg: str) -> None:
        print(f"{_c(Ansi.RED, '[ERROR]')} {msg}", file=sys.stderr)

    def banner(self, text: str) -> None:
        line = "=" * 40
        print(_c(Ansi.CYAN, f"\n{line}\n{text.center(40)}\n{line}\n"))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse and return command-line arguments."""
    parser = argparse.ArgumentParser(
        prog=SYSTEM_NAME,
        description="subron — automated subdomain reconnaissance using Subfinder and HTTPX.",
    )
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument(
        "-o", "--output",
        metavar="OUTPUT",
        help="Output JSON file (default: results/<domain>.json)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=DEFAULT_THREADS,
        help=f"HTTPX concurrency (default: {DEFAULT_THREADS})",
    )
    parser.add_argument(
        "--keep-subdomains",
        action="store_true",
        help="Keep the intermediate subdomains.txt file instead of deleting it",
    )
    parser.add_argument(
        "--exclude-pattern",
        action="append",
        dest="exclude_patterns",
        metavar="REGEX",
        default=None,
        help=(
            "Additional regex pattern to exclude from subdomain results "
            "(repeatable). Applied on top of the built-in noise filters "
            f"({', '.join(DEFAULT_NOISE_PATTERNS)})."
        ),
    )
    parser.add_argument(
        "--no-filter",
        action="store_true",
        help="Disable all noise filtering, including the built-in patterns",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose [INFO] logging",
    )
    parser.add_argument(
        "--pdcp-api-key",
        metavar="KEY",
        default=None,
        help=(
            "ProjectDiscovery Cloud Platform (PDCP) API key, required for httpx's "
            "-asn flag to actually resolve ASN data. Falls back to the PDCP_API_KEY "
            "environment variable if not given. Get a free key at "
            "https://cloud.projectdiscovery.io/?ref=api_key"
        ),
    )
    return parser.parse_args(argv)


# --------------------------------------------------------------------------
# Validation & dependency checks
# --------------------------------------------------------------------------

def validate_domain(domain: str) -> str:
    """Validate and normalize a domain name.

    Raises ValueError with a human-readable message if invalid.
    """
    candidate = domain.strip().lower()
    # Strip an accidental scheme/path if the user pasted a URL.
    candidate = re.sub(r"^[a-z]+://", "", candidate)
    candidate = candidate.split("/")[0]

    if not candidate:
        raise ValueError("Domain cannot be empty.")
    if not DOMAIN_RE.match(candidate):
        raise ValueError(
            f"'{domain}' does not look like a valid domain name "
            "(expected something like 'example.com')."
        )
    return candidate


def check_dependencies(log: Logger) -> dict[str, str]:
    """Verify subfinder and httpx are installed and on PATH.

    Returns a dict mapping tool name -> resolved path.
    Exits the program with EXIT_MISSING_DEPENDENCY if anything is missing.
    """
    log.ok("Checking dependencies...")
    required = ["subfinder", "httpx"]
    resolved: dict[str, str] = {}
    missing: list[str] = []

    for tool in required:
        path = shutil.which(tool)
        if path:
            resolved[tool] = path
            log.ok(f"{tool}: {path}")
        else:
            missing.append(tool)

    if missing:
        for tool in missing:
            log.error(
                f"{tool} was not found in PATH.\n"
                f"Please install ProjectDiscovery {tool} and ensure it is "
                "accessible from your Linux PATH."
            )
        sys.exit(EXIT_MISSING_DEPENDENCY)

    log.ok("All dependencies satisfied.")
    return resolved


# --------------------------------------------------------------------------
# Stage 1: Subfinder
# --------------------------------------------------------------------------

def run_subfinder(domain: str, log: Logger) -> list[str]:
    """Run subfinder against `domain` and return a deduplicated subdomain list."""
    cmd = ["subfinder", "-d", domain, "-silent"]
    log.info(f"Running: {' '.join(cmd)}")

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=SUBFINDER_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        log.error("subfinder executable disappeared from PATH during execution.")
        sys.exit(EXIT_MISSING_DEPENDENCY)
    except subprocess.TimeoutExpired:
        log.error(
            f"subfinder timed out after {SUBFINDER_TIMEOUT_SECONDS}s for '{domain}'."
        )
        sys.exit(EXIT_TOOL_FAILURE)

    if proc.returncode != 0:
        log.error(f"subfinder exited with code {proc.returncode}.")
        if proc.stderr.strip():
            log.error(f"subfinder stderr: {proc.stderr.strip()}")
        sys.exit(EXIT_TOOL_FAILURE)

    if proc.stderr.strip():
        log.info(f"subfinder stderr: {proc.stderr.strip()}")

    subdomains = _clean_subdomain_lines(proc.stdout)

    if not subdomains:
        log.warn(f"No subdomains discovered for '{domain}'.")
        sys.exit(EXIT_NO_SUBDOMAINS)

    log.ok(f"Discovered {len(subdomains)} subdomains")
    return subdomains


def _clean_subdomain_lines(raw_output: str) -> list[str]:
    """Deduplicate and sanitize raw subfinder stdout lines."""
    seen: set[str] = set()
    cleaned: list[str] = []
    for line in raw_output.splitlines():
        candidate = line.strip().lower()
        if not candidate or candidate.startswith("#"):
            continue
        # Defensive: ignore anything that isn't a plausible hostname.
        if not DOMAIN_RE.match(candidate):
            continue
        if candidate not in seen:
            seen.add(candidate)
            cleaned.append(candidate)
    return sorted(cleaned)


def filter_noise_subdomains(
    subdomains: list[str], patterns: list[str], log: Logger
) -> list[str]:
    """Remove subdomains matching any of `patterns` (case-insensitive regex).

    Used to strip out repetitive, low-value auto-generated hosts (e.g.
    cPanel-style wildcard subdomains) before they get passed to httpx.
    Invalid regex patterns are logged and skipped rather than crashing.
    """
    if not patterns:
        return subdomains

    compiled: list[re.Pattern[str]] = []
    for pattern in patterns:
        try:
            compiled.append(re.compile(pattern, re.IGNORECASE))
        except re.error as exc:
            log.warn(f"Ignoring invalid --exclude-pattern '{pattern}': {exc}")

    if not compiled:
        return subdomains

    kept: list[str] = []
    removed = 0
    for sub in subdomains:
        if any(p.search(sub) for p in compiled):
            removed += 1
            continue
        kept.append(sub)

    if removed:
        log.ok(f"Filtered out {removed} noisy subdomain(s)")

    return kept


def save_subdomains(
    subdomains: list[str], keep: bool, results_dir: Path
) -> tuple[Path, bool]:
    """Persist subdomains to disk for httpx to consume.

    Returns (path, is_temporary). If `keep` is False, the file is written
    to a temp location and the caller is responsible for deleting it.
    """
    if keep:
        results_dir.mkdir(parents=True, exist_ok=True)
        path = results_dir / "subdomains.txt"
        path.write_text("\n".join(subdomains) + "\n", encoding="utf-8")
        return path, False

    fd, tmp_name = tempfile.mkstemp(prefix="recon_subdomains_", suffix=".txt")
    tmp_path = Path(tmp_name)
    with open(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(subdomains) + "\n")
    return tmp_path, True


# --------------------------------------------------------------------------
# Stage 2: HTTPX
# --------------------------------------------------------------------------

def run_httpx(
    subdomains_file: Path, threads: int, log: Logger, pdcp_api_key: str | None = None
) -> list[dict[str, Any]]:
    """Run httpx against the subdomain list file and return parsed JSONL records.

    `pdcp_api_key`, if provided, is passed to the httpx subprocess via the
    PDCP_API_KEY environment variable. This is required for the `-asn` flag
    to actually resolve ASN data, since ProjectDiscovery moved ASN lookups
    behind an authenticated API (asnmap) on their Cloud Platform (PDCP).
    Without it, `-asn` silently returns nothing rather than erroring.
    """
    jsonl_fd, jsonl_name = tempfile.mkstemp(prefix="recon_httpx_", suffix=".jsonl")
    os.close(jsonl_fd)
    jsonl_path = Path(jsonl_name)

    cmd = [
        "httpx",
        "-l", str(subdomains_file),
        "-silent",
        "-json",
        "-o", str(jsonl_path),
        "-sc",             # status code
        "-cl",             # content length
        "-ct",             # content type
        "-location",       # redirect location
        "-rt",             # response time
        "-title",          # page title
        "-server",         # web server header
        "-td",             # technology detection
        "-ip",             # resolved IP
        "-cname",          # CNAME
        "-asn",            # ASN info
        "-cdn",            # CDN/WAF detection
        "-threads", str(threads),
        "-timeout", "10",
        "-retries", "1",
    ]
    log.info(f"Running: {' '.join(cmd)}")

    env = os.environ.copy()
    if pdcp_api_key:
        env["PDCP_API_KEY"] = pdcp_api_key

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=HTTPX_TIMEOUT_SECONDS,
            check=False,
            env=env,
        )
    except FileNotFoundError:
        log.error("httpx executable disappeared from PATH during execution.")
        sys.exit(EXIT_MISSING_DEPENDENCY)
    except subprocess.TimeoutExpired:
        log.error(f"httpx timed out after {HTTPX_TIMEOUT_SECONDS}s.")
        jsonl_path.unlink(missing_ok=True)
        sys.exit(EXIT_TOOL_FAILURE)

    if proc.returncode != 0:
        log.warn(f"httpx exited with code {proc.returncode} (continuing with any partial results).")
        if proc.stderr.strip():
            log.info(f"httpx stderr: {proc.stderr.strip()}")

    results = parse_httpx_results(jsonl_path, log)
    jsonl_path.unlink(missing_ok=True)
    return results


def parse_httpx_results(jsonl_path: Path, log: Logger) -> list[dict[str, Any]]:
    """Parse httpx JSONL output into normalized result dictionaries.

    Malformed lines are skipped individually rather than aborting the run.
    """
    if not jsonl_path.exists():
        return []

    results: list[dict[str, Any]] = []
    with jsonl_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_num, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                log.warn(f"Skipping malformed httpx JSON on line {line_num}.")
                continue

            try:
                results.append(_normalize_httpx_record(record))
            except Exception as exc:  # noqa: BLE001 - one bad record must not kill the run
                log.warn(f"Skipping unparseable httpx record on line {line_num}: {exc}")
                continue

    return results


def _is_ip_address(value: Any) -> bool:
    """Return True if `value` is a valid IPv4/IPv6 address string."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _extract_ip(record: dict[str, Any]) -> str | None:
    """Pull the resolved IP address out of an httpx record.

    httpx has no field literally called "ip" despite the -ip CLI flag name.
    The resolved address(es) live in "a" (the A/AAAA record list). "host"
    is unreliable across httpx versions - depending on version it's held
    either the original hostname or the resolved IP, so it's only trusted
    here as a last-resort fallback, and only if it actually looks like an
    IP address (never a domain name).
    """
    a_records = record.get("a")
    if isinstance(a_records, list) and a_records:
        return a_records[0]

    host = record.get("host")
    if _is_ip_address(host):
        return host

    return None


def _normalize_httpx_record(record: dict[str, Any]) -> dict[str, Any]:
    """Map raw httpx JSON fields onto a stable, normalized schema."""
    return {
        "subdomain": record.get("input") or record.get("host"),
        "url": record.get("url"),
        "ip": _extract_ip(record),
        "all_ips": record.get("a") or [],
        "status_code": record.get("status_code"),
        "title": record.get("title"),
        "server": record.get("webserver"),
        "technologies": record.get("tech") or [],
        "content_length": record.get("content_length"),
        "content_type": record.get("content_type"),
        "response_time": record.get("response_time"),
        "final_url": record.get("final_url") or record.get("location"),
        "cname": record.get("cname"),
        "asn": (record.get("asn") or {}).get("as_number") if isinstance(record.get("asn"), dict) else record.get("asn"),
        "cdn_name": record.get("cdn_name") if record.get("cdn_name") else (record.get("cdn_type") or None),
    }


# --------------------------------------------------------------------------
# Report assembly & output
# --------------------------------------------------------------------------

def build_report(
    domain: str, subdomains: list[str], httpx_results: list[dict[str, Any]]
) -> dict[str, Any]:
    """Assemble the final structured report."""
    return {
        "target": domain,
        "scan_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "subdomains_found": len(subdomains),
        "hosts_alive": len(httpx_results),
        "results": httpx_results,
    }


def save_json(report: dict[str, Any], output_path: Path, log: Logger) -> None:
    """Write the report to disk as JSON, creating parent directories as needed."""
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        log.error(f"Permission denied creating directory: {output_path.parent}")
        sys.exit(EXIT_TOOL_FAILURE)

    if output_path.exists():
        log.warn(f"'{output_path}' already exists and will be overwritten.")

    try:
        with output_path.open("w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
    except PermissionError:
        log.error(f"Permission denied writing to: {output_path}")
        sys.exit(EXIT_TOOL_FAILURE)


def display_summary(report: dict[str, Any], output_path: Path) -> None:
    """Print a clean final summary to the terminal."""
    print()
    print(f"[+] Results saved to:\n    {output_path}")
    print()
    print(f"    Target:            {report['target']}")
    print(f"    Subdomains found:  {report['subdomains_found']}")
    print(f"    HTTP services up:  {report['hosts_alive']}")


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    log = Logger(verbose=args.verbose)

    print_logo()
    log.banner("SUBDOMAIN RECON")

    try:
        domain = validate_domain(args.domain)
    except ValueError as exc:
        log.error(str(exc))
        return EXIT_BAD_ARGS

    print(f"[+] Target: {domain}\n")

    check_dependencies(log)

    pdcp_api_key = args.pdcp_api_key or os.environ.get("PDCP_API_KEY")
    if pdcp_api_key:
        log.info("PDCP API key found; httpx ASN lookups will be authenticated.")
    else:
        log.warn(
            "No PDCP API key found (--pdcp-api-key or PDCP_API_KEY env var). "
            "The 'asn' field in results will likely be empty, since httpx's "
            "-asn flag requires an authenticated ProjectDiscovery Cloud "
            "Platform key. Get a free one at "
            "https://cloud.projectdiscovery.io/?ref=api_key"
        )

    results_dir = Path("results")
    if args.output:
        output_path = Path(args.output)
    else:
        output_path = results_dir / f"{domain}.json"

    subdomains_path: Path | None = None
    is_temp = True
    try:
        print("[1/2] Running Subfinder...")
        subdomains = run_subfinder(domain, log)

        if not args.no_filter:
            active_patterns = list(DEFAULT_NOISE_PATTERNS) + list(args.exclude_patterns or [])
            subdomains = filter_noise_subdomains(subdomains, active_patterns, log)
            if not subdomains:
                log.warn(
                    "All discovered subdomains were removed by noise filtering. "
                    "Re-run with --no-filter to see the unfiltered list."
                )
                return EXIT_NO_SUBDOMAINS

        subdomains_path, is_temp = save_subdomains(
            subdomains, keep=args.keep_subdomains, results_dir=results_dir
        )
        if args.keep_subdomains:
            log.ok(f"Subdomains saved to: {subdomains_path}")

        print("\n[2/2] Running HTTPX...")
        print("[+] Probing discovered subdomains...\n")
        httpx_results = run_httpx(subdomains_path, args.threads, log, pdcp_api_key)
        log.ok(f"HTTP services found: {len(httpx_results)}")

        report = build_report(domain, subdomains, httpx_results)
        save_json(report, output_path, log)
        display_summary(report, output_path)

        log.banner("SCAN COMPLETE")
        return EXIT_OK

    except KeyboardInterrupt:
        log.warn("Interrupted by user. Cleaning up...")
        return EXIT_INTERRUPTED

    finally:
        if subdomains_path is not None and is_temp and subdomains_path.exists():
            subdomains_path.unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(main())