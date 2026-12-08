"""Subnet planning and host addressing checks.

Uses only the standard library ``ipaddress`` module so results can be
reproduced anywhere Python 3.10+ is installed.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class Allocation:
    name: str
    hosts_required: int
    network: str
    gateway: str
    first_usable: str
    last_usable: str
    broadcast: str
    usable_hosts: int


def _hosts_for_prefix(prefix: int) -> int:
    if prefix == 32:
        return 1
    if prefix == 31:
        return 2  # RFC 3021 point-to-point
    return 2 ** (32 - prefix) - 2


def _prefix_for_hosts(hosts: int) -> int:
    for prefix in range(30, 0, -1):
        if _hosts_for_prefix(prefix) >= hosts:
            return prefix
    raise ValueError(f"{hosts} hosts cannot fit in an IPv4 subnet")


def plan_subnets(base: str, requirements: list[tuple[str, int]]) -> list[Allocation]:
    """Allocate IPv4 subnets largest-first (VLSM) from ``base``.

    The first usable address is reserved as the gateway, so each subnet must
    hold ``hosts + 1`` addresses. Largest-first keeps every block aligned on its
    own boundary and avoids fragmentation.
    """
    network = ipaddress.ip_network(base, strict=True)
    if network.version != 4:
        raise ValueError("VLSM planning here is IPv4 only; IPv6 LANs normally use a /64 each")
    names = [name for name, _ in requirements]
    if len(set(names)) != len(names):
        raise ValueError("subnet names must be unique")
    for name, hosts in requirements:
        if not isinstance(hosts, int) or hosts < 1:
            raise ValueError(f"{name}: host count must be a positive integer")

    ordered = sorted(requirements, key=lambda item: (-item[1], item[0]))
    cursor = int(network.network_address)
    end = int(network.broadcast_address)
    plan: list[Allocation] = []
    for name, hosts in ordered:
        prefix = _prefix_for_hosts(hosts + 1)  # +1 for the gateway
        size = 2 ** (32 - prefix)
        cursor = (cursor + size - 1) // size * size  # align to block boundary
        if cursor + size - 1 > end:
            raise ValueError(f"{name}: not enough space left in {base} for /{prefix}")
        subnet = ipaddress.IPv4Network((cursor, prefix))
        usable = list(subnet.hosts())
        plan.append(Allocation(
            name=name,
            hosts_required=hosts,
            network=str(subnet),
            gateway=str(usable[0]),
            first_usable=str(usable[1]) if len(usable) > 1 else str(usable[0]),
            last_usable=str(usable[-1]),
            broadcast=str(subnet.broadcast_address),
            usable_hosts=len(usable) - 1,
        ))
        cursor += size
    return plan


@dataclass
class HostCheck:
    address: str
    network: str
    findings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.findings


def check_host(interface: str, gateway: str | None = None,
               other_networks: list[str] | None = None) -> HostCheck:
    """Explain common addressing mistakes for one interface (``address/prefix``).

    ``other_networks`` are ranges reachable elsewhere, such as VPN-pushed routes,
    used to detect overlaps that send traffic out of the wrong interface.
    """
    iface = ipaddress.ip_interface(interface)
    net = iface.network
    ip = iface.ip
    result = HostCheck(address=str(ip), network=str(net))

    if ip.version == 4 and ip in ipaddress.ip_network("169.254.0.0/16"):
        result.findings.append(
            "Link-local (APIPA) address: DHCP did not answer. Check the switch port VLAN, "
            "DHCP scope exhaustion and the DHCP relay (ip helper) on the gateway.")
    elif ip.version == 6 and ip.is_link_local:
        result.findings.append(
            "Only an IPv6 link-local address is present; no router advertisement or DHCPv6 "
            "address was received. IPv6 traffic beyond the local link will fail.")
    if ip.version == 4 and net.prefixlen < 31:
        if ip == net.network_address:
            result.findings.append("Address is the subnet's network address and cannot be assigned to a host.")
        elif ip == net.broadcast_address:
            result.findings.append("Address is the subnet's broadcast address and cannot be assigned to a host.")
    if ip.version == 6 and net.prefixlen != 64 and not ip.is_link_local:
        result.findings.append(
            f"IPv6 prefix /{net.prefixlen} on a LAN interface; SLAAC requires /64, so other hosts may not autoconfigure.")

    if gateway is not None:
        gw = ipaddress.ip_address(gateway)
        if gw.version != ip.version:
            result.findings.append("Gateway is a different IP version from the interface address.")
        elif gw.version == 6 and gw.is_link_local:
            pass  # IPv6 routers are normally advertised by their link-local address; this is valid.
        elif gw not in net:
            result.findings.append(
                f"Gateway {gw} is outside {net}. The host cannot ARP for it, so only the local "
                "subnet will work. Check the subnet mask as well as the gateway.")
        elif gw == ip:
            result.findings.append("Gateway is the host's own address.")

    for other in other_networks or []:
        other_net = ipaddress.ip_network(other, strict=False)
        if other_net.version == net.version and other_net.overlaps(net):
            result.findings.append(
                f"Local subnet {net} overlaps {other_net}. Traffic for the overlapping range stays "
                "on the local link instead of the tunnel or route; common when a home router uses "
                "the same private range as the office.")
    return result
