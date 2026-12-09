# Network Troubleshooting Lab

[![Tests on main](https://github.com/azeemsaim/network-troubleshooting-lab/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/azeemsaim/network-troubleshooting-lab/actions/workflows/tests.yml?query=branch%3Amain)

Offline tools and an isolated container lab for the network problems a service desk sees every week: "the internet is slow", "I got a 169.254 address", "VPN is connected but nothing works", and "we added a firewall rule but it still doesn't work".

Everything runs locally against saved command output, fictional address plans or an internal-only Docker network. Nothing here scans or probes external networks.

[Scenarios](docs/scenarios.md) · [Run it](#run-it) · [What was tested](#what-was-tested) · [Limitations](#limitations)

## What it does

| Command | Support question it answers |
| --- | --- |
| `python3 -m netlab plan examples/branch-plan.json` | How should a /22 be split into VLANs for staff, voice, printers, guest Wi-Fi and management? (VLSM, largest first, gateway reserved) |
| `python3 -m netlab host 10.20.0.15/25 --gateway 10.20.0.129` | Is this host's address, mask and gateway consistent? Does the home LAN overlap a VPN route? Is it APIPA (DHCP failed) or IPv6 link-local only? |
| `python3 -m netlab ping saved-ping.txt` | How much loss and jitter is there? It also catches the Windows trap where *Destination host unreachable* replies count as "Received". |
| `python3 -m netlab trace saved-tracert.txt` | Where does latency start, and is it persistent or a harmless router spike? Are silent hops real loss or rate limiting? |
| `python3 -m netlab firewall rules.json --audit` | Which rules can never match because an earlier rule shadows them, and where does an earlier allow punch through a later deny? |
| `python3 -m netlab firewall rules.json --flow tcp 10.20.1.50 10.30.0.10 443` | Which rule decides this exact flow (first match, implicit deny)? |
| `lab/run-segmentation-demo.sh` | Run seven connectivity checks across three isolated Docker networks (staff, servers, management) with a dual-homed bastion container, and compare each result with the intended policy. |

Exit codes: `0` no findings, `1` findings to review, `2` invalid input.

## Example: a firewall change that "didn't work"

The fictional branch rule set adds a deny for RDP to servers, and a guest Wi-Fi deny for internal ranges. The audit shows why neither works:

```text
$ python3 -m netlab firewall examples/branch-firewall.json --audit
'block-staff-rdp-to-servers' (deny) is shadowed by earlier 'staff-to-servers-any' (allow) and never takes effect ...
'guest-block-internal' (deny) partly overlaps earlier 'guest-to-internet-web' (allow); for the overlapping
traffic the earlier allow wins, so part of what the deny was meant to block is still permitted.

$ python3 -m netlab firewall examples/branch-firewall.json --flow tcp 10.20.1.50 10.30.0.10 443
{ "action": "allow", "rule": "guest-to-internet-web" }      # guest Wi-Fi reaches an internal web server
```

The tests prove both bugs exist and that reordering the rules (exceptions first) removes both findings.

## Lab topology

```mermaid
flowchart LR
    subgraph staff["staff VLAN 172.31.10.0/24 (internal)"]
        S[staff-pc .50]
    end
    subgraph mgmt["mgmt 172.31.99.0/24 (internal)"]
        A[admin-pc .20]
        B1[bastion .5 :2222]
    end
    subgraph servers["servers 172.31.20.0/24 (internal)"]
        B2[bastion .5]
        APP[app-server .10 :8080]
    end
    A -- allowed --> B1
    B2 -- allowed --> APP
    S -. blocked .-> APP
    S -. blocked .-> B1
    A -. blocked .-> APP
```

The bastion is one **dual-homed** container attached to both `mgmt` and `servers`, standing in for a jump host. It doesn't route between networks. Containers run read-only with all Linux capabilities dropped and `no-new-privileges`. Seven observed checks from the run on 7 December 2026 ([full output](#what-was-tested)):

```text
PASS  bastion    -> app-server:8080        connected   jump host reaches the server VLAN
PASS  admin-pc   -> bastion:2222           connected   admin network reaches the bastion's admin listener
PASS  staff-pc   -> 172.31.99.5:2222       ENETUNREACH staff VLAN cannot reach the bastion
PASS  admin-pc   -> 172.31.20.10:8080      ENETUNREACH admin PC cannot bypass the bastion by IP
PASS  staff-pc   -> app-server:8080        dns-failed  staff VLAN cannot resolve server names
PASS  staff-pc   -> 172.31.20.10:8080      ENETUNREACH staff VLAN cannot reach the server by IP
PASS  app-server -> 203.0.113.10:443       ENETUNREACH no egress beyond the lab (documentation address)
```

## Run it

Python 3.10 or newer. No third-party packages.

```bash
python3 -m unittest discover -s tests -t . -v
python3 -m netlab trace tests/fixtures/tracert-windows-latency-jump.txt
```

The segmentation lab needs Docker with Compose and the `python:3.12-slim-bookworm` image (`docker pull python:3.12-slim-bookworm` once; the compose file never pulls):

```bash
bash lab/run-segmentation-demo.sh     # starts, tests and removes the lab; exit code = unexpected results
```

## What was tested

| Evidence | Result |
| --- | --- |
| Unit tests, macOS 14.5, Python 3.12.4 | 40 passed |
| Unit tests, `python:3.12-slim-bookworm` container with `--network none` | 40 passed |
| Segmentation lab, Docker 29.9.2 on macOS | 7 of 7 observed connectivity checks matched the intended policy |
| Real capture | `tests/fixtures/ping-macos-loopback.txt` is genuine macOS output |
| Fictional fixtures | Linux, Windows ping and traceroute outputs use documentation addresses (RFC 5737). Their formats follow the standard tools but were written by hand, not captured. |

A GitHub Actions workflow (Ubuntu and macOS) is included but has not run yet, because the repository is unpublished.

## Design decisions

- **Parse saved output instead of sending packets.** A technician can analyse what a user pasted into a ticket, and the analysis is reproducible in tests.
- **Count genuine replies, not the tool's summary.** Windows `ping` reports router *unreachable* messages as received packets, which hides a failure.
- **Trust only persistent latency.** A slow hop that later hops don't inherit is usually the router deprioritising traceroute replies, not a fault.
- **Warn on allow-before-deny, not deny-before-allow.** An earlier deny overlapping a later allow is the normal "exceptions first" pattern and fails safe. The reverse silently permits traffic, unless a deny further up already blocks the overlapping traffic, which the audit checks.
- **Internal-only Docker networks.** The lab cannot reach the internet, so a mistake in it cannot touch someone else's network.

## Limitations

- The firewall model is stateless five-tuple first-match. It does not model NAT, zones, application-layer rules, stateful return traffic or object groups.
- VLSM planning is IPv4 only. IPv6 LANs normally get a /64 each, and the host checker covers that rule.
- The Docker lab observes seven specific TCP and DNS paths on one Docker host. It shows Docker bridge-network isolation behaving as intended for those paths. It is not an exhaustive scan, and it doesn't model VLAN tagging (802.1Q), routing or firewalls between real network segments.
- Traceroute interpretation is a heuristic. Asymmetric return paths and MPLS can mislead it, as they mislead people.

## Implementation note

Claude Code (an AI engineering agent) wrote the code and ran the tests and the Docker lab. Codex reviewed it independently. I set the requirements and boundaries, reviewed the evidence and findings, and approved the release.

[MIT licence](LICENSE)
