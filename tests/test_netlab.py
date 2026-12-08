import ipaddress
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from netlab import addressing, firewall, pathcheck
from netlab.__main__ import main

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"


def fixture(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


class SubnetPlanTests(unittest.TestCase):
    def test_branch_plan_is_aligned_non_overlapping_and_sized_with_gateway(self):
        spec = json.loads((ROOT / "examples" / "branch-plan.json").read_text())
        plan = addressing.plan_subnets(spec["base"], list(spec["subnets"].items()))
        nets = [ipaddress.ip_network(a.network) for a in plan]
        base = ipaddress.ip_network(spec["base"])
        for a, net in zip(plan, nets):
            self.assertTrue(net.subnet_of(base))
            self.assertGreaterEqual(a.usable_hosts, a.hosts_required)
            self.assertEqual(a.gateway, str(next(net.hosts())))
        for i, left in enumerate(nets):
            for right in nets[i + 1:]:
                self.assertFalse(left.overlaps(right), f"{left} overlaps {right}")
        self.assertEqual(plan[0].network, "10.20.0.0/24")  # largest first

    def test_gateway_reservation_pushes_six_hosts_into_a_slash_28(self):
        plan = addressing.plan_subnets("192.0.2.0/24", [("mgmt", 6)])
        self.assertEqual(plan[0].network, "192.0.2.0/28")

    def test_exhausted_space_and_bad_input_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "not enough space"):
            addressing.plan_subnets("192.0.2.0/25", [("a", 100), ("b", 50)])
        with self.assertRaises(ValueError):
            addressing.plan_subnets("192.0.2.1/24", [("a", 10)])  # host bits set
        with self.assertRaisesRegex(ValueError, "unique"):
            addressing.plan_subnets("192.0.2.0/24", [("a", 10), ("a", 5)])
        with self.assertRaisesRegex(ValueError, "positive"):
            addressing.plan_subnets("192.0.2.0/24", [("a", 0)])
        with self.assertRaisesRegex(ValueError, "IPv4 only"):
            addressing.plan_subnets("2001:db8::/48", [("a", 10)])


class HostCheckTests(unittest.TestCase):
    def test_valid_host_has_no_findings(self):
        self.assertTrue(addressing.check_host("10.20.0.15/24", "10.20.0.1").ok)

    def test_apipa_points_to_dhcp(self):
        result = addressing.check_host("169.254.10.20/16")
        self.assertIn("DHCP", result.findings[0])

    def test_gateway_outside_subnet_is_explained(self):
        result = addressing.check_host("10.20.0.15/25", "10.20.0.129")
        self.assertIn("outside 10.20.0.0/25", result.findings[0])

    def test_network_and_broadcast_addresses_are_not_assignable(self):
        self.assertIn("network address", addressing.check_host("10.20.0.0/24").findings[0])
        self.assertIn("broadcast", addressing.check_host("10.20.0.255/24").findings[0])
        self.assertTrue(addressing.check_host("10.20.0.0/31").ok)  # point-to-point link

    def test_home_network_overlapping_vpn_route(self):
        result = addressing.check_host("192.168.1.40/24", "192.168.1.1", ["192.168.0.0/16"])
        self.assertIn("overlaps 192.168.0.0/16", result.findings[0])

    def test_ipv6_link_local_only_and_non_64_prefix(self):
        self.assertIn("link-local", addressing.check_host("fe80::1/64").findings[0])
        self.assertIn("SLAAC", addressing.check_host("2001:db8:10::5/56").findings[0])
        self.assertTrue(addressing.check_host("2001:db8:10::5/64", "2001:db8:10::1").ok)

    def test_ipv6_link_local_gateway_equal_to_host_is_rejected(self):
        result = addressing.check_host("fe80::5/64", "fe80::5")
        self.assertFalse(result.ok)
        self.assertIn("own address", " ".join(result.findings))

    def test_ipv6_link_local_gateway_is_valid(self):
        self.assertTrue(addressing.check_host("2001:db8:10::5/64", "fe80::1").ok)

    def test_mixed_family_gateway(self):
        self.assertIn("different IP version", addressing.check_host("10.0.0.5/24", "2001:db8::1").findings[0])


class PingTests(unittest.TestCase):
    def test_real_macos_loopback_capture(self):
        s = pathcheck.parse_ping(fixture("ping-macos-loopback.txt"))
        self.assertEqual((s.platform, s.sent, s.replies, s.loss_percent), ("macos", 5, 5, 0.0))
        self.assertEqual(s.findings, [])

    def test_linux_loss_and_jitter(self):
        s = pathcheck.parse_ping(fixture("ping-linux-loss.txt"))
        self.assertEqual((s.sent, s.replies, s.loss_percent), (20, 17, 15.0))
        self.assertEqual(len(s.rtt_ms), 17)
        joined = " ".join(s.findings)
        self.assertIn("15.0% packet loss", joined)
        self.assertIn("Jitter", joined)

    def test_linux_unreachable_counts_errors(self):
        s = pathcheck.parse_ping(fixture("ping-linux-unreachable.txt"))
        self.assertEqual((s.replies, s.error_replies, s.loss_percent), (0, 5, 100.0))

    def test_windows_unreachable_replies_are_not_counted_as_success(self):
        s = pathcheck.parse_ping(fixture("ping-windows-unreachable-counted.txt"))
        self.assertEqual(s.replies, 0)
        self.assertEqual(s.loss_percent, 100.0)
        self.assertIn("not from the target", s.findings[0])

    def test_windows_healthy_including_sub_millisecond(self):
        s = pathcheck.parse_ping(fixture("ping-windows-healthy.txt"))
        self.assertEqual((s.sent, s.replies, len(s.rtt_ms)), (4, 4, 4))
        self.assertEqual(s.findings, [])

    def test_windows_mixed_replies_and_unreachable_are_not_contradictory(self):
        text = ("Pinging 192.0.2.20 with 32 bytes of data:\n"
                "Reply from 192.0.2.20: bytes=32 time=4ms TTL=127\n"
                "Reply from 192.0.2.20: bytes=32 time=5ms TTL=127\n"
                "Reply from 192.0.2.5: Destination host unreachable.\n"
                "Reply from 192.0.2.5: Destination host unreachable.\n\n"
                "Ping statistics for 192.0.2.20:\n"
                "    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),\n")
        s = pathcheck.parse_ping(text)
        self.assertEqual((s.replies, s.error_replies, s.loss_percent), (2, 2, 50.0))
        joined = " ".join(s.findings)
        self.assertIn("only 2 were echo replies", joined)
        self.assertNotIn("Treat the target as unreachable", joined)
        self.assertNotIn("No echo replies", joined)

    def test_high_latency_threshold(self):
        text = "\n".join(f"64 bytes from 192.0.2.1: icmp_seq={i} ttl=60 time=180.0 ms" for i in range(5))
        text += "\n5 packets transmitted, 5 received, 0% packet loss, time 4005ms\n"
        self.assertIn("Median round trip 180", pathcheck.parse_ping(text).findings[0])

    def test_unrecognised_text_is_rejected(self):
        with self.assertRaises(ValueError):
            pathcheck.parse_ping("hello")


class TraceTests(unittest.TestCase):
    def test_windows_latency_jump_and_silent_middle_hop(self):
        t = pathcheck.parse_trace(fixture("tracert-windows-latency-jump.txt"))
        self.assertTrue(t.reached_destination)
        self.assertEqual(t.hops[-1].address, "198.51.100.40")
        joined = " ".join(t.findings)
        self.assertIn("Hop(s) 3 did not answer", joined)
        self.assertIn("between hop 2 and hop 4", joined)

    def test_linux_trace_stops_and_isolated_spike_is_ignored(self):
        t = pathcheck.parse_trace(fixture("traceroute-linux-stops.txt"))
        self.assertFalse(t.reached_destination)
        self.assertEqual(t.hops[0].address, "192.168.1.1")
        joined = " ".join(t.findings)
        self.assertIn("Responses stop after hop 4", joined)
        self.assertIn("Hop 3 has one slow probe", joined)
        self.assertNotIn("Latency rises", joined)

    def test_tracert_to_bare_ip_destination(self):
        text = ("Tracing route to 198.51.100.40 over a maximum of 30 hops\n\n"
                "  1    <1 ms    <1 ms    <1 ms  192.168.1.1\n"
                "  2     9 ms     8 ms     9 ms  198.51.100.40\n\nTrace complete.\n")
        t = pathcheck.parse_trace(text)
        self.assertTrue(t.reached_destination)
        self.assertEqual(t.findings, [])

    def test_windows_router_reports_destination_unreachable(self):
        text = ("Tracing route to 198.51.100.40 over a maximum of 30 hops\n\n"
                "  1    <1 ms    <1 ms    <1 ms  192.168.1.1\n"
                "  2     9 ms     8 ms     9 ms  203.0.113.1 reports: Destination host unreachable.\n\nTrace complete.\n")
        t = pathcheck.parse_trace(text)
        self.assertFalse(t.reached_destination)
        self.assertEqual(t.hops[1].unreachable, "host")
        self.assertIn("Hop 2 (203.0.113.1) reported destination host unreachable", t.findings[0])

    def test_linux_administratively_prohibited_flag(self):
        text = ("traceroute to 198.51.100.40 (198.51.100.40), 30 hops max, 60 byte packets\n"
                " 1  192.168.1.1 (192.168.1.1)  0.5 ms  0.4 ms  0.4 ms\n"
                " 2  203.0.113.1 (203.0.113.1)  8.1 ms !X  8.0 ms !X  7.9 ms !X\n")
        t = pathcheck.parse_trace(text)
        self.assertFalse(t.reached_destination)
        self.assertEqual((t.hops[1].address, t.hops[1].unreachable), ("203.0.113.1", "administratively prohibited"))

    def test_unreachable_hop_followed_by_destination_is_not_called_blocking(self):
        text = ("traceroute to 198.51.100.40 (198.51.100.40), 30 hops max, 60 byte packets\n"
                " 1  192.168.1.1 (192.168.1.1)  0.5 ms  0.4 ms  0.4 ms\n"
                " 2  203.0.113.1 (203.0.113.1)  8.1 ms !H  8.0 ms  7.9 ms\n"
                " 3  198.51.100.40 (198.51.100.40)  9.1 ms  9.0 ms  9.2 ms\n")
        t = pathcheck.parse_trace(text)
        self.assertTrue(t.reached_destination)
        joined = " ".join(t.findings)
        self.assertNotIn("cannot continue", joined)
        self.assertIn("later hops still answered", joined)

    def test_latency_rise_at_last_responding_hop_is_not_concluded(self):
        text = ("traceroute to 198.51.100.40 (198.51.100.40), 30 hops max, 60 byte packets\n"
                " 1  192.168.1.1 (192.168.1.1)  0.5 ms  0.4 ms  0.4 ms\n"
                " 2  203.0.113.1 (203.0.113.1)  90.1 ms  90.0 ms  90.2 ms\n"
                " 3  * * *\n")
        joined = " ".join(pathcheck.parse_trace(text).findings)
        self.assertNotIn("stays high to the end", joined)
        self.assertIn("no later hop answered", joined)

    def test_trace_that_hits_the_hop_limit_is_reported(self):
        text = ("traceroute to 198.51.100.40 (198.51.100.40), 2 hops max, 60 byte packets\n"
                " 1  192.168.1.1 (192.168.1.1)  0.5 ms  0.4 ms  0.4 ms\n"
                " 2  203.0.113.1 (203.0.113.1)  8.1 ms  8.0 ms  7.9 ms\n")
        t = pathcheck.parse_trace(text)
        self.assertFalse(t.reached_destination)
        self.assertIn("hop limit", t.findings[0])

    def test_unknown_destination_is_not_reported_as_unreached(self):
        t = pathcheck.parse_trace(" 1  192.168.1.1 (192.168.1.1)  0.5 ms  0.4 ms  0.4 ms\n")
        self.assertIsNone(t.reached_destination)
        self.assertIn("could not be identified", t.findings[0])

    def test_empty_trace_is_rejected(self):
        with self.assertRaises(ValueError):
            pathcheck.parse_trace("traceroute to x (192.0.2.1), 30 hops max\n")


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self.rules = firewall.load_rules_file(ROOT / "examples" / "branch-firewall.json")

    def flow(self, proto, src, dst, port=0):
        return firewall.Flow(proto, ipaddress.ip_address(src), ipaddress.ip_address(dst), port)

    def test_first_match_wins_and_implicit_deny(self):
        self.assertEqual(firewall.evaluate(self.rules, self.flow("udp", "10.20.0.9", "10.30.0.53", 53)),
                         ("allow", "staff-dns"))
        self.assertEqual(firewall.evaluate(self.rules, self.flow("udp", "10.20.0.9", "10.30.0.54", 53)),
                         ("deny", "implicit-deny"))

    def test_audit_finds_shadowed_deny_and_ordering_exception(self):
        findings = firewall.audit(self.rules)
        self.assertEqual(len(findings), 2)
        self.assertIn("'block-staff-rdp-to-servers' (deny) is shadowed", findings[0])
        self.assertIn("'guest-block-internal' (deny) partly overlaps", findings[1])

    def test_the_bugs_the_audit_describes_are_real(self):
        # RDP is allowed despite the deny rule, and guest Wi-Fi reaches an internal web server.
        self.assertEqual(firewall.evaluate(self.rules, self.flow("tcp", "10.20.0.25", "10.30.0.10", 3389))[0], "allow")
        self.assertEqual(firewall.evaluate(self.rules, self.flow("tcp", "10.20.1.50", "10.30.0.10", 443))[0], "allow")

    def test_fixing_the_order_fixes_both_findings(self):
        raw = json.loads((ROOT / "examples" / "branch-firewall.json").read_text())
        by_name = {r["name"]: r for r in raw}
        order = ["block-staff-rdp-to-servers", "staff-to-servers-any", "guest-block-internal",
                 "guest-to-internet-web", "mgmt-ssh-to-network-devices", "staff-dns"]
        fixed = firewall.load_rules([by_name[n] for n in order])
        self.assertEqual(firewall.audit(fixed), [])
        self.assertEqual(firewall.evaluate(fixed, self.flow("tcp", "10.20.0.25", "10.30.0.10", 3389)),
                         ("deny", "block-staff-rdp-to-servers"))
        self.assertEqual(firewall.evaluate(fixed, self.flow("tcp", "10.20.1.50", "10.30.0.10", 443)),
                         ("deny", "guest-block-internal"))
        self.assertEqual(firewall.evaluate(fixed, self.flow("tcp", "10.20.1.50", "203.0.113.80", 443)),
                         ("allow", "guest-to-internet-web"))

    def test_icmp_ignores_ports_and_any_any_allow_is_flagged(self):
        rules = firewall.load_rules([{"name": "open", "action": "allow", "protocol": "any"}])
        self.assertEqual(firewall.evaluate(rules, self.flow("icmp", "192.0.2.1", "198.51.100.1"))[0], "allow")
        self.assertIn("any source to every port on any protocol on 0.0.0.0/0", firewall.audit(rules)[0])

    def test_no_overlap_warning_when_an_earlier_deny_already_blocks_the_overlap(self):
        rules = firewall.load_rules([
            {"name": "deny-guest-internal", "action": "deny", "protocol": "any", "source": "10.20.1.0/25", "destination": "10.0.0.0/8"},
            {"name": "guest-web", "action": "allow", "protocol": "tcp", "source": "10.20.1.0/25", "destination": "any", "port": 443},
            {"name": "deny-guest-lab", "action": "deny", "protocol": "tcp", "source": "10.20.1.0/25", "destination": "10.30.0.0/24"},
        ])
        findings = firewall.audit(rules)
        self.assertEqual(len(findings), 1)
        self.assertIn("'deny-guest-lab' (deny) is shadowed", findings[0])  # redundant, but nothing leaks
        self.assertNotIn("partly overlaps", " ".join(findings))

    def test_same_action_shadow_is_reported_as_redundant(self):
        rules = firewall.load_rules([
            {"name": "web", "action": "allow", "protocol": "tcp", "source": "10.0.0.0/8", "destination": "any", "port": "80-443"},
            {"name": "https", "action": "allow", "protocol": "tcp", "source": "10.20.0.0/24", "destination": "any", "port": 443},
        ])
        self.assertIn("is redundant with", firewall.audit(rules)[0])

    def test_invalid_rules_are_rejected(self):
        for bad in ([{"action": "permit"}], [{"action": "allow", "protocol": "gre"}],
                    [{"action": "allow", "port": "90-80"}], [{"action": "allow", "port": 70000}],
                    [{"action": "allow", "source": "10.0.0.1/8"}],
                    [{"name": "x", "action": "allow"}, {"name": "x", "action": "deny"}], ["nope"]):
            with self.assertRaises(ValueError, msg=bad):
                firewall.load_rules(bad)


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes_distinguish_clean_findings_and_errors(self):
        self.assertEqual(self.run_cli("ping", str(FIX / "ping-macos-loopback.txt"))[0], 0)
        self.assertEqual(self.run_cli("ping", str(FIX / "ping-linux-loss.txt"))[0], 1)
        code, _, err = self.run_cli("ping", str(FIX / "does-not-exist.txt"))
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_firewall_flow_and_host_commands(self):
        code, out, _ = self.run_cli("firewall", str(ROOT / "examples" / "branch-firewall.json"),
                                    "--flow", "udp", "10.20.0.9", "10.30.0.53", "53")
        self.assertEqual((code, json.loads(out)["rule"]), (0, "staff-dns"))
        code, out, _ = self.run_cli("host", "10.20.0.15/24", "--gateway", "10.20.1.1")
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["ok"])
        self.assertEqual(self.run_cli("firewall", str(ROOT / "examples" / "branch-firewall.json"),
                                      "--flow", "gre", "10.0.0.1", "10.0.0.2", "0")[0], 2)


if __name__ == "__main__":
    unittest.main()
