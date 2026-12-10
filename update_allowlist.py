#!/usr/bin/env python3
"""
IP Allow-List Manager
---------------------
Keeps an access-control allow list up to date by removing IP addresses
that should no longer reach restricted content.

Extends the "Update a file through a Python algorithm" exercise from the
Google Cybersecurity Certificate with input validation, a backup before
every change, duplicate removal and an audit log.
"""

from __future__ import annotations

import argparse
import ipaddress
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

HEADER = "ip_address"


def read_ips(path: Path) -> tuple[list[str], list[str]]:
    """Return (valid_ips, invalid_entries) from a file, skipping the header."""
    valid, invalid = [], []
    for token in path.read_text().split():
        if token == HEADER:
            continue
        try:
            valid.append(str(ipaddress.ip_address(token)))
        except ValueError:
            invalid.append(token)
    return valid, invalid


def update_allow_list(allow: list[str], remove: set[str]) -> tuple[list[str], list[str]]:
    """Return (updated_list, removed). Keeps order and drops duplicates."""
    updated, removed, seen = [], [], set()
    for ip in allow:
        if ip in remove:
            removed.append(ip)
        elif ip not in seen:
            updated.append(ip)
            seen.add(ip)
    return updated, removed


def write_audit(log: Path, removed: list[str], invalid: list[str]) -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with log.open("a") as fh:
        for ip in removed:
            fh.write(f"{stamp} REMOVED {ip}\n")
        for bad in invalid:
            fh.write(f"{stamp} SKIPPED_INVALID {bad}\n")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Remove revoked IPs from an allow list.")
    p.add_argument("allow_list", type=Path)
    p.add_argument("remove_list", type=Path)
    p.add_argument("--log", type=Path, default=Path("audit.log"))
    p.add_argument("--dry-run", action="store_true", help="Show changes without writing")
    args = p.parse_args(argv)

    for f in (args.allow_list, args.remove_list):
        if not f.is_file():
            print(f"Error: file not found: {f}", file=sys.stderr)
            return 1

    allow, invalid = read_ips(args.allow_list)
    remove, invalid_remove = read_ips(args.remove_list)
    updated, removed = update_allow_list(allow, set(remove))
    not_found = sorted(set(remove) - set(removed))

    print(f"Allow list entries : {len(allow)}")
    print(f"Removed            : {len(removed)} -> {', '.join(removed) or 'none'}")
    if not_found:
        print(f"Not on allow list  : {', '.join(not_found)}")
    if invalid or invalid_remove:
        print(f"Invalid entries    : {', '.join(invalid + invalid_remove)}")
    print(f"Remaining          : {len(updated)}")

    if args.dry_run:
        print("Dry run - no files changed.")
        return 0

    backup = args.allow_list.with_suffix(args.allow_list.suffix + ".bak")
    shutil.copy2(args.allow_list, backup)
    args.allow_list.write_text(HEADER + "\n" + "\n".join(updated) + "\n")
    write_audit(args.log, removed, invalid + invalid_remove)
    print(f"Updated {args.allow_list} (backup: {backup.name}, audit: {args.log})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
