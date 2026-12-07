"""Command line entry point: ``python3 -m netlab <command> ...``."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import addressing, firewall, pathcheck


def _read(path: str) -> str:
    return sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netlab", description="Offline network troubleshooting helpers.")
    sub = parser.add_subparsers(dest="command", required=True)

    plan = sub.add_parser("plan", help="VLSM plan from a JSON file: {\"base\": ..., \"subnets\": {name: hosts}}")
    plan.add_argument("file")

    host = sub.add_parser("host", help="check one interface address")
    host.add_argument("interface", help="address/prefix, e.g. 10.20.1.15/24")
    host.add_argument("--gateway")
    host.add_argument("--other", action="append", default=[], help="another reachable range, e.g. a VPN route")

    ping = sub.add_parser("ping", help="analyse saved ping output ('-' for stdin)")
    ping.add_argument("file")

    trace = sub.add_parser("trace", help="analyse saved traceroute/tracert output ('-' for stdin)")
    trace.add_argument("file")

    fw = sub.add_parser("firewall", help="evaluate a flow against ordered rules, or audit them")
    fw.add_argument("rules")
    fw.add_argument("--audit", action="store_true")
    fw.add_argument("--flow", nargs=4, metavar=("PROTO", "SRC", "DST", "PORT"))

    args = parser.parse_args(argv)
    try:
        if args.command == "plan":
            spec = json.loads(Path(args.file).read_text(encoding="utf-8"))
            result = [asdict(a) for a in addressing.plan_subnets(spec["base"], list(spec["subnets"].items()))]
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "host":
            check = addressing.check_host(args.interface, args.gateway, args.other)
            print(json.dumps({"address": check.address, "network": check.network, "ok": check.ok,
                              "findings": check.findings}, indent=2))
            return 0 if check.ok else 1
        if args.command == "ping":
            summary = pathcheck.parse_ping(_read(args.file))
            out = asdict(summary) | {"jitter_ms": summary.jitter_ms}
            out.pop("rtt_ms")
            print(json.dumps(out, indent=2))
            return 0 if not summary.findings else 1
        if args.command == "trace":
            summary = pathcheck.parse_trace(_read(args.file))
            print(json.dumps({
                "reached_destination": summary.reached_destination,
                "hops": [{"hop": h.number, "address": h.address, "best_ms": h.best_ms} for h in summary.hops],
                "findings": summary.findings,
            }, indent=2))
            return 0 if not summary.findings else 1
        if args.command == "firewall":
            rules = firewall.load_rules_file(args.rules)
            if args.audit:
                findings = firewall.audit(rules)
                print(json.dumps({"rules": len(rules), "findings": findings}, indent=2))
                return 0 if not findings else 1
            if not args.flow:
                parser.error("firewall needs --audit or --flow")
            proto, src, dst, port = args.flow
            if proto.lower() not in ("tcp", "udp", "icmp"):
                raise ValueError("flow protocol must be tcp, udp or icmp")
            flow = firewall.Flow(proto.lower(), ipaddress.ip_address(src), ipaddress.ip_address(dst), int(port))
            action, rule = firewall.evaluate(rules, flow)
            print(json.dumps({"action": action, "rule": rule}, indent=2))
            return 0
    except (ValueError, KeyError, json.JSONDecodeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
