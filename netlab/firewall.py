"""Ordered, first-match firewall rule evaluation and shadowed-rule audit.

Models the behaviour shared by most stateful firewalls and cloud security
groups that evaluate rules in order: the first matching rule decides, and an
implicit deny applies when nothing matches.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path

PROTOCOLS = {"tcp", "udp", "icmp", "any"}
ACTIONS = {"allow", "deny"}


@dataclass(frozen=True)
class Rule:
    name: str
    action: str
    protocol: str
    source: ipaddress.IPv4Network | ipaddress.IPv6Network
    destination: ipaddress.IPv4Network | ipaddress.IPv6Network
    ports: tuple[int, int]  # inclusive; (0, 65535) means any

    def matches(self, flow: "Flow") -> bool:
        return (self.protocol in ("any", flow.protocol)
                and flow.source in self.source
                and flow.destination in self.destination
                and (flow.protocol == "icmp" or self.ports[0] <= flow.port <= self.ports[1]))

    def overlaps(self, other: "Rule") -> bool:
        """True if at least one flow could match both rules."""
        return ((self.protocol == "any" or other.protocol in ("any", self.protocol))
                and self.source.version == other.source.version
                and self.source.overlaps(other.source)
                and self.destination.version == other.destination.version
                and self.destination.overlaps(other.destination)
                and self.ports[0] <= other.ports[1] and other.ports[0] <= self.ports[1])

    def intersection(self, other: "Rule") -> "Rule":
        """The traffic matched by both rules (call only when they overlap)."""
        def narrower(a, b):
            return a if a.subnet_of(b) else b
        return Rule(f"{self.name}&{other.name}", other.action,
                    other.protocol if self.protocol == "any" else self.protocol,
                    narrower(self.source, other.source), narrower(self.destination, other.destination),
                    (max(self.ports[0], other.ports[0]), min(self.ports[1], other.ports[1])))

    def covers(self, other: "Rule") -> bool:
        """True if every flow ``other`` can match is also matched by this rule."""
        return (self.protocol in ("any", other.protocol)
                and other.source.version == self.source.version
                and other.source.subnet_of(self.source)
                and other.destination.version == self.destination.version
                and other.destination.subnet_of(self.destination)
                and self.ports[0] <= other.ports[0] and other.ports[1] <= self.ports[1])


@dataclass(frozen=True)
class Flow:
    protocol: str
    source: ipaddress.IPv4Address | ipaddress.IPv6Address
    destination: ipaddress.IPv4Address | ipaddress.IPv6Address
    port: int = 0


def _ports(value: object) -> tuple[int, int]:
    if value in (None, "any"):
        return (0, 65535)
    if isinstance(value, int):
        low = high = value
    elif isinstance(value, str) and "-" in value:
        low, high = (int(part) for part in value.split("-", 1))
    elif isinstance(value, str) and value.isdigit():
        low = high = int(value)
    else:
        raise ValueError(f"invalid port specification: {value!r}")
    if not (0 <= low <= high <= 65535):
        raise ValueError(f"port range out of bounds: {value!r}")
    return (low, high)


def _network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    if value == "any":
        return ipaddress.ip_network("0.0.0.0/0")
    return ipaddress.ip_network(value, strict=True)


def load_rules(data: list[dict]) -> list[Rule]:
    rules: list[Rule] = []
    seen: set[str] = set()
    for index, raw in enumerate(data, start=1):
        if not isinstance(raw, dict):
            raise ValueError(f"rule {index}: must be an object")
        name = str(raw.get("name") or f"rule-{index}")
        if name in seen:
            raise ValueError(f"duplicate rule name: {name}")
        seen.add(name)
        action = str(raw.get("action", "")).lower()
        protocol = str(raw.get("protocol", "any")).lower()
        if action not in ACTIONS:
            raise ValueError(f"{name}: action must be allow or deny")
        if protocol not in PROTOCOLS:
            raise ValueError(f"{name}: unsupported protocol {protocol!r}")
        rules.append(Rule(name, action, protocol, _network(raw.get("source", "any")),
                          _network(raw.get("destination", "any")), _ports(raw.get("port"))))
    return rules


def load_rules_file(path: str | Path) -> list[Rule]:
    return load_rules(json.loads(Path(path).read_text(encoding="utf-8")))


def evaluate(rules: list[Rule], flow: Flow) -> tuple[str, str]:
    """Return (action, rule name) for the first matching rule, or the implicit deny."""
    for rule in rules:
        if rule.matches(flow):
            return rule.action, rule.name
    return "deny", "implicit-deny"


def audit(rules: list[Rule]) -> list[str]:
    """Find rules that can never match because an earlier rule covers them."""
    findings: list[str] = []
    for index, rule in enumerate(rules):
        for earlier in rules[:index]:
            if earlier.covers(rule):
                effect = "conflicts with" if earlier.action != rule.action else "is redundant with"
                findings.append(
                    f"'{rule.name}' ({rule.action}) is shadowed by earlier '{earlier.name}' "
                    f"({earlier.action}) and never takes effect; it {effect} that rule. "
                    "Move it above the broader rule or remove it.")
                break
        else:
            for earlier in rules[:index]:
                # An earlier deny overlapping a later allow is the normal "exceptions first"
                # pattern and fails safe. An earlier allow overlapping a later deny lets some of
                # the traffic the deny was written for through, which is the risky case.
                if earlier.action == "allow" and rule.action == "deny" and earlier.overlaps(rule):
                    # If a deny above the allow already blocks the overlapping traffic, nothing leaks.
                    shared = earlier.intersection(rule)
                    if any(prior.action == "deny" and prior.covers(shared)
                           for prior in rules[:rules.index(earlier)]):
                        continue
                    findings.append(
                        f"'{rule.name}' (deny) partly overlaps earlier '{earlier.name}' (allow); "
                        "for the overlapping traffic the earlier allow wins, so part of what the "
                        "deny was meant to block is still permitted.")
                    break
        if rule.action == "allow" and rule.source.prefixlen == 0 and rule.ports == (0, 65535):
            scope = "port on any protocol" if rule.protocol == "any" else f"{rule.protocol} port"
            findings.append(f"'{rule.name}' allows any source to every {scope} on "
                            f"{rule.destination}; confirm this is intended.")
    return findings
