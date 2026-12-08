"""Parse saved ping and traceroute/tracert output and explain the result.

The parsers work on text a user or technician pastes into a ticket, so the
analysis can be reproduced without sending any packets.
"""

from __future__ import annotations

import re
import statistics
from dataclasses import dataclass, field


@dataclass
class PingSummary:
    platform: str
    sent: int
    replies: int
    loss_percent: float
    rtt_ms: list[float]
    error_replies: int = 0
    findings: list[str] = field(default_factory=list)

    @property
    def jitter_ms(self) -> float | None:
        if len(self.rtt_ms) < 2:
            return None
        return round(statistics.pstdev(self.rtt_ms), 2)


_WIN_STATS = re.compile(r"Sent = (\d+), Received = (\d+), Lost = (\d+)")
_UNIX_STATS = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received(?:, \+(\d+) errors)?")
_UNIX_RTT = re.compile(r"time=([\d.]+) ms")
_WIN_RTT = re.compile(r"time[=<](\d+)ms")


def parse_ping(text: str, high_latency_ms: float = 100.0, jitter_ms: float = 30.0) -> PingSummary:
    if "Ping statistics for" in text:
        stats = _WIN_STATS.search(text)
        if not stats:
            raise ValueError("Windows ping output has no statistics line")
        sent = int(stats.group(1))
        # Windows counts "Destination host unreachable" answers from a router as
        # "Received", so count genuine echo replies from the reply lines instead.
        rtts = [float(m) for m in _WIN_RTT.findall(text)]
        errors = len(re.findall(r"Destination (?:host|net) unreachable|TTL expired", text, re.I))
        summary = PingSummary("windows", sent, len(rtts), 0.0, rtts, errors)
        if errors and int(stats.group(2)) > len(rtts):
            if rtts:
                summary.findings.append(
                    f"Windows counted {int(stats.group(2))} packets as received, but only {len(rtts)} were "
                    f"echo replies from the target; {errors} were router error messages. Loss below is "
                    "calculated from genuine replies.")
            else:
                summary.findings.append(
                    "Windows reported packets as received, but they were 'Destination host unreachable' "
                    "replies from a router, not from the target. Treat the target as unreachable.")
    else:
        stats = _UNIX_STATS.search(text)
        if not stats:
            raise ValueError("unrecognised ping output: no statistics line")
        sent, received = int(stats.group(1)), int(stats.group(2))
        errors = int(stats.group(3) or 0)
        all_rtts = [float(m) for m in _UNIX_RTT.findall(text)]
        platform = "macos" if "round-trip" in text else "linux"
        summary = PingSummary(platform, sent, received, 0.0, all_rtts, errors)

    if summary.sent <= 0:
        raise ValueError("ping sent no packets")
    summary.loss_percent = round(100.0 * (summary.sent - summary.replies) / summary.sent, 1)

    if summary.replies == 0:
        summary.findings.append(
            "No echo replies. ICMP may be filtered, so confirm with a TCP test to the service port "
            "before concluding the host is down.")
    elif summary.loss_percent > 0:
        summary.findings.append(
            f"{summary.loss_percent}% packet loss. Repeat with more packets and compare with a "
            "wired or known-good device to separate Wi-Fi or local problems from upstream ones.")
    if summary.rtt_ms:
        median = statistics.median(summary.rtt_ms)
        if median >= high_latency_ms:
            summary.findings.append(f"Median round trip {median:g} ms is above {high_latency_ms:g} ms.")
        if summary.jitter_ms is not None and summary.jitter_ms >= jitter_ms:
            summary.findings.append(
                f"Jitter (standard deviation) {summary.jitter_ms} ms. Voice and video calls degrade "
                "with variable latency even when the average looks acceptable.")
    return summary


@dataclass
class Hop:
    number: int
    address: str | None
    rtt_ms: list[float]
    unreachable: str | None = None  # router-reported ICMP unreachable kind, if any

    @property
    def responded(self) -> bool:
        return bool(self.rtt_ms)

    @property
    def best_ms(self) -> float | None:
        return min(self.rtt_ms) if self.rtt_ms else None


@dataclass
class TraceSummary:
    hops: list[Hop]
    reached_destination: bool | None  # None when the destination could not be identified
    findings: list[str] = field(default_factory=list)


_HOP_LINE = re.compile(r"^\s*(\d+)\s+(.*)$")
_IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)\b")


_LINUX_FLAGS = {"!H": "host", "!N": "network", "!P": "protocol", "!X": "administratively prohibited",
                "!S": "source route", "!F": "fragmentation needed"}


def _parse_hop(number: int, rest: str) -> Hop:
    if "Request timed out" in rest or re.fullmatch(r"[\s*]+", rest):
        return Hop(number, None, [])
    unreachable = None
    windows = re.search(r"reports: Destination (host|net|protocol) unreachable", rest, re.I)
    if windows:
        unreachable = {"net": "network"}.get(windows.group(1).lower(), windows.group(1).lower())
        rest = rest[:windows.start()]
    flag = re.search(r"!([HNPXSF])\b", rest)
    if flag:
        unreachable = _LINUX_FLAGS["!" + flag.group(1)]
        rest = re.sub(r"!\w*", " ", rest)
    rtts = [0.5 if lt else float(val) for lt, val in re.findall(r"(<)?([\d.]+)\s*ms", rest)]
    # Remove the RTT columns so the address search does not match numbers like "8.120".
    remainder = re.sub(r"<?[\d.]+\s*ms", " ", rest)
    bracketed = re.search(r"\[([^\]]+)\]", remainder)
    paren = re.search(r"\(([^)]+)\)", remainder)
    address = (bracketed or paren).group(1) if (bracketed or paren) else None
    if address is None:
        found = _IP.search(remainder)
        address = found.group(1) if found else None
    return Hop(number, address, rtts, unreachable)


def parse_trace(text: str, destination: str | None = None, jump_ms: float = 30.0) -> TraceSummary:
    header = re.search(r"(?:Tracing route to|traceroute to) \S+ [\[(]([^\])]+)[\])]", text)
    if destination is None and header:
        destination = header.group(1)
    elif destination is None:
        bare = re.search(r"Tracing route to (\S+)", text)
        destination = bare.group(1) if bare else None
    hops: list[Hop] = []
    for line in text.splitlines():
        if line.lstrip().startswith(("traceroute", "Tracing", "over a")):
            continue
        match = _HOP_LINE.match(line)
        if match:
            hops.append(_parse_hop(int(match.group(1)), match.group(2)))
    if not hops:
        raise ValueError("no hops found in trace output")

    if destination is None:
        reached = None
    else:
        reached = any(h.address == destination and h.responded and not h.unreachable for h in hops)
    summary = TraceSummary(hops, reached)
    if reached is None:
        summary.findings.append("The destination could not be identified from the output, so this "
                                "analysis cannot say whether it was reached.")
    responding = [h for h in hops if h.responded]
    last_responding = responding[-1].number if responding else 0
    blocked = None
    reporter = next((h for h in hops if h.unreachable), None)
    if reporter and last_responding > reporter.number:
        summary.findings.append(
            f"Hop {reporter.number} ({reporter.address}) reported destination {reporter.unreachable} "
            "unreachable for at least one probe, but later hops still answered, so the path is not "
            "blocked there. Treat it as intermittent and rerun before escalating.")
    elif reporter:
        blocked = reporter
        summary.findings.append(
            f"Hop {blocked.number} ({blocked.address}) reported destination {blocked.unreachable} unreachable "
            "and no later hop answered. A router or firewall at that hop is probably rejecting the traffic "
            "(routing or an ACL). Escalate with this hop.")

    silent_middle = [h.number for h in hops if not h.responded and h.number < last_responding]
    if silent_middle:
        summary.findings.append(
            f"Hop(s) {', '.join(map(str, silent_middle))} did not answer but later hops did. "
            "Routers often rate-limit or drop traceroute probes; this alone is not packet loss.")
    if reached is False and not blocked and responding and hops[-1].number == last_responding:
        summary.findings.append(
            f"The trace ended at hop {last_responding} without reaching {destination}, probably because "
            "the hop limit was reached. Rerun with a higher limit before concluding anything.")
    if reached is False and not blocked and responding and hops[-1].number > last_responding:
        summary.findings.append(
            f"Responses stop after hop {last_responding} ({responding[-1].address}). Either a firewall "
            "beyond it drops probes or the path breaks there. Test the service port with TCP, and "
            "share this hop with the network owner.")

    # A latency increase only matters if it persists to every later hop.
    for prev, cur in zip(responding, responding[1:]):
        increase = cur.best_ms - prev.best_ms
        if increase < jump_ms:
            continue
        confirmed_by_destination = reached and cur.address == destination
        if cur.number == last_responding and not confirmed_by_destination:
            summary.findings.append(
                f"Latency rises by about {increase:.0f} ms at hop {cur.number}, but no later hop answered, "
                "so this can't be told apart from a router answering traceroute slowly. Measure to the "
                "destination with ping or a TCP test.")
            continue
        later = [h.best_ms for h in responding if h.number >= cur.number]
        if min(later) - prev.best_ms >= jump_ms:
            summary.findings.append(
                f"Latency rises by about {increase:.0f} ms between hop {prev.number} and hop {cur.number} "
                "and stays high to the end of the trace. That is where delay is introduced "
                "(long-distance link, congestion or a slower provider path).")
    for hop in responding:
        if len(hop.rtt_ms) >= 3 and max(hop.rtt_ms) - hop.best_ms >= jump_ms:
            later = [h.best_ms for h in responding if h.number > hop.number]
            if later and min(later) - hop.best_ms < jump_ms:
                summary.findings.append(
                    f"Hop {hop.number} has one slow probe that later hops do not inherit. Routers "
                    "answer traceroute at low priority; ignore isolated spikes like this.")
    return summary
