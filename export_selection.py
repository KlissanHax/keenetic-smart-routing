"""Export explicitly selected review entries to a new local text file only."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
from domain_policy import excluded_from_vpn, onion_name
from inventory_diff import read_bounded_file
from private_file import write_private_new

MAX_QUEUE_BYTES = 5 * 1024 * 1024


def domain_name(value):
    if not isinstance(value, str):
        raise ValueError("domain must be a string")
    name = value.lower()
    if name.endswith("."):
        name = name[:-1]
    if excluded_from_vpn(name):
        raise ValueError(".ru domains are excluded from VPN exports")
    if onion_name(name):
        raise ValueError(".onion names require Tor and are not ordinary VPN candidates")
    if len(name) > 253 or len(name.split(".")) < 2:
        raise ValueError("invalid domain")
    if name.endswith((".local", ".lan", ".home", ".internal", ".localhost", ".arpa")) or name.rsplit(".", 1)[1].isdigit():
        raise ValueError("local or numeric domain is not exportable")
    for label in name.split("."):
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
            raise ValueError("invalid domain")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError("IP addresses are not domain names")


def make_selection(queue, selected):
    if not isinstance(queue, dict) or not isinstance(queue.get("candidates"), list):
        raise ValueError("expected a review queue")
    if queue.get('demo') is True:
        raise ValueError('demo data cannot be exported or used for route proposals')
    available = {item.get("domain") for item in queue["candidates"]
                 if isinstance(item, dict) and item.get("decision") == "manual_review_only"}
    if not selected or len(selected) > 300:
        raise ValueError("select between 1 and 300 names")
    result = []
    for raw in selected:
        name = domain_name(raw)
        if name not in available:
            raise ValueError("selected domain is not in the review queue")
        if name not in result:
            result.append(name)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", type=Path)
    parser.add_argument("domains", nargs="+", help="domains explicitly selected for export")
    parser.add_argument("--out", type=Path, required=True, help="new local file; will not overwrite")
    args = parser.parse_args()
    try:
        queue = json.loads(read_bounded_file(args.queue, MAX_QUEUE_BYTES).decode("utf-8-sig"))
        selected = make_selection(queue, args.domains)
        write_private_new(args.out, "\n".join(selected) + "\n")
        print("Local file created. Review routing scope before importing; router settings were not changed.")
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
