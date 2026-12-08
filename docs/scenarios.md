# Fictional network support scenarios

Each scenario uses the files in this repository. Addresses are private ranges or RFC 5737 documentation ranges. The method is the same each time: **collect, isolate a layer, test, interpret, act safely, escalate with evidence, document.**

## 1. "My laptop has no network on the new floor"

- **Collect:** `ipconfig /all` (Windows) or `ifconfig` / `ip addr`. Note the address, mask, gateway and DNS, and which switch port or SSID the device is on.
- **Isolate:** an address of `169.254.x.x` means the device never got a DHCP lease, so the problem is before IP routing.
- **Test:** `python3 -m netlab host 169.254.10.20/16`
- **Interpret:** APIPA points to the VLAN on the switch port, DHCP scope exhaustion, or a missing DHCP relay (`ip helper-address`) on the new VLAN's gateway.
- **Safe action:** try a known-good port or another device on the same port. Don't assign a static IP to "make it work", because that hides the fault and risks conflicts.
- **Escalate:** to the network team with the port or SSID, VLAN expected, and the APIPA result.
- **Document:** port, VLAN, result of known-good comparison and the fix.

## 2. "I can reach things on my floor but not the internet or other sites"

- **Test:** `python3 -m netlab host 10.20.0.15/25 --gateway 10.20.0.129`
- **Interpret:** the gateway `10.20.0.129` is outside `10.20.0.0/25`. The host can't ARP for it, so only same-subnet traffic works. Usually the mask is wrong (/25 instead of /24), not the gateway.
- **Safe action:** fix the static config to match the approved [plan](../examples/branch-plan.json), or move the device to DHCP.

## 3. "VPN is connected but the file share won't open — only at home"

- **Test:** `python3 -m netlab host 192.168.1.40/24 --gateway 192.168.1.1 --other 192.168.0.0/16`
- **Interpret:** the home LAN overlaps a range the VPN routes. Traffic for the overlap stays on the home network.
- **Safe action:** confirm by testing from another network (for example, a phone hotspot). The real fix is on the VPN or addressing design side.
- **Escalate:** to network with the overlapping ranges. Don't ask the user to re-address their home router without guidance.

## 4. "Teams calls are choppy" / "The CRM is slow from Brisbane"

- **Collect:** `ping -n 50 <gateway>` and `ping -n 50 <service>` (Windows `-n`, Linux and macOS `-c`), and `tracert <service>`. Save the output to the ticket.
- **Test:** `python3 -m netlab ping tests/fixtures/ping-linux-loss.txt` and `python3 -m netlab trace tests/fixtures/tracert-windows-latency-jump.txt`
- **Interpret:** the sample shows 15% loss and about 56 ms jitter, and the trace shows latency added between hop 2 and hop 4 that persists to the destination. The silent hop 3 is not loss. Loss to the **local gateway** points to Wi-Fi or local cabling. Loss that starts upstream and persists points to the provider path.
- **Safe action:** compare wired vs Wi-Fi, and one user vs many at the same site.
- **Escalate:** the provider or WAN team, with the timestamps, both ping summaries and the hop where latency starts.

## 5. "We added a firewall rule but it still doesn't work"

- **Test:** `python3 -m netlab firewall examples/branch-firewall.json --audit`
- **Interpret:** a new rule placed below a broader rule never matches. Use `--flow` to show exactly which rule handles the traffic.
- **Safe action:** propose the reordered rule set through change control and include the before and after `--flow` results as evidence.

## 6. "Is the server network isolated from staff for the paths we care about?"

- **Test:** `bash lab/run-segmentation-demo.sh`
- **Interpret:** in the seven observed checks, the expected path (admin → bastion, and bastion → server from the dual-homed container) works, and each tested bypass fails with `ENETUNREACH` or a DNS failure. A segmentation check must include an allowed path that works. Otherwise "blocked" might just mean "broken". The result covers only the paths tested, on Docker bridge networks.
