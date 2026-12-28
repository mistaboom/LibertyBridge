# Virtual bridge and accounting lab

From the source directory on the Debian 13 lab machine, run the integrated test as a **regular user**, without sudo or arguments.

```sh
bash tools/run-bridge-lab.sh
```

This requires the [portal's Debian packages](../README.md#software-and-tests), nftables, iputils-ping, iproute2, procps, coreutils, bash and util-linux. The kernel needs unprivileged user namespaces, nested network namespaces, veth, bridges, IPv6 and bridge nftables with named quotas, counters and timed sets. If the isolation checks fail, stop. Do not relax the machine's network or namespace settings for this test.

The launcher discards the caller's environment. It checks its single unprivileged UID mapping, private PID, network, mount and user namespaces and a loopback-only starting state. The supervisor creates only virtual ports. A child router enables forwarding only inside its new namespace. There is no default route or physical uplink. The host kernel may load modules for these virtual links. The capability-free portal worker uses in-process forms, an isolated application clock and a temporary SQLite store. It communicates with the supervisor over inherited pipes. TCP probes use literal test addresses. Exiting the private PID namespace removes its children and their network state.

```text
phone   laptop   second member   guest   infrastructure
              virtual crew switch
                     |
                    lan
               LibertyBridge
                    wan
                     |
              virtual router
                     |
    local service           simulated internet
     192.0.2.10              198.51.100.1
```

Both TCP targets are on the far side of the bridge for testing routed local services. The illustration represents two addresses on one test server. Same-segment traffic that never reaches the bridge needs no forwarding decision.

## Acceptance checks

- Install a full-sized test policy for 140 people and 280 devices before creating ports. Verify the kernel's shared quota count and directional counters. This measures policy capacity. The packet tests use five virtual clients.
- Submit real form requests for signup, signature, approval, login, custom and unlimited allowances, pause, removal, suspension, agreement renewal and ending a disposable patrol. Bind browser registrations to known virtual MAC and IPv4 observations in the harness. Compare accepted upload and download counts with the rendered crew dashboard and the separate infrastructure totals.
- Check local access for guests, pending, paused and exhausted devices. Keep external IPv6 blocked while local IPv6 works. Rotate a virtual private MAC, sign in again and retain the existing person's balance.
- Use TCP transfers and sized ICMP packets to fill a shared decimal 10 MB allowance exactly. Check both devices are cut off and denied packets add no usage. Exercise a second unlimited member and infrastructure. Reload the rules and then advance only the test application clock across month end. Check that the billing reset restores the allowance.
- Retry collection from a new controller and from a restored snapshot with the same kernel counters. Exercise a stale reading and expiry of forwarding permissions. Confirm that local access survives each fault. A signed administrator can keep using the console after patrol closure and must sign again for personal internet.

Success ends with `PASS  Virtual bridge lab complete`. TCP and IP overhead varies between runs. The exact cutoff test uses 28 bytes for ICMPv4 and IPv4 headers and sizes the final upload so only its reply is denied.

## Accounting model and limits

[Policy snapshots](../libertybridge/grants.py) resolve approved registrations and current acceptance against saved local prefixes, exceptions and remaining balances. [The engine](../libertybridge/engine.py) holds external forwarding while draining or replacing a generation of counters. [The virtual rules](../tools/bridge_rules.py) match MAC and IP together. Both directions consult one quota per person. Counters advance only after admission. A denied packet can consume the tail of the kernel quota without being billed. The exact-fill test controls packet size. Under ordinary traffic there may be a small unusable remainder.

New policies start closed and load in batches of 32 attachments to fit the default netlink buffers. The supervisor checks the complete set of zero counters before opening a timed permission for both ports. Checkpoints renew that permission after a successful database commit. The normal timeout is 15 seconds. The fault test shortens it to 300 milliseconds. When it expires the kernel stops external forwarding, including infrastructure in this lab, while local rules remain available.

[The collector](../libertybridge/collector.py) stores cumulative checkpoints and applies only new deltas in the same SQLite transaction. It refuses changed identities, missing counters, regressions, generations from other rulesets and unsplit data across billing windows. Stop and collect before changing policy, registrations or billing boundaries. A generation with lost counters must be reconciled independently. No software can reconstruct bytes that never reached durable storage. Generation IDs and usage history currently accumulate. Set retention, compaction and power-loss policy before production.

This is a scripted integration test. The registration mapping, grant changes and reset scheduling are controlled by the harness. Production still needs verified attachment discovery, coordination with concurrent requests and clock changes, continuous supervision and independent reconciliation. See [inline testing](inline.md) for physical ports, VLANs, IPv6, hardware offload, throughput and provider verification. No live traffic is metered.

## Service estimates and portal status

The simulated phone sends a fixed HTTP request containing a synthetic service name through the virtual bridge. The lab server recognizes the request and returns only its service key and payload counts. No public service is contacted. The test attaches the payload counts to the existing device delta, leaves overhead and other traffic unclassified, replays the attribution, and checks both members’ dashboards for isolation.

The offline [classifier](../libertybridge/classify.py) accepts an initial HTTP/1 request header or a complete TLS ClientHello with visible server name. Unit tests use locally generated TLS handshakes. Its small catalog covers Instagram, Facebook, WhatsApp, YouTube and Netflix. Client-supplied names do not prove app activity. Shared domains, hidden names, unsupported protocols, opaque tunnels and incomplete headers may leave substantial traffic unclassified. There is no live capture, decryption or stored hostname, URL or packet content. Each estimate references an existing usage record. Summed uploads and downloads must each fit the corresponding recorded direction.

The [captive portal API](https://www.rfc-editor.org/rfc/rfc8908.html) is exercised in process against verified test bindings. A capped, admitted attachment receives its remaining shared bytes. An unknown or blocked attachment sees a captive state. The LAN listener has no active API endpoint. [Discovery](https://www.rfc-editor.org/rfc/rfc8910.html) still requires network configuration, a trusted HTTPS endpoint, verified identity and a current forwarding state.

The separate scale fixture runs 168 hourly readings for each of 280 devices in a temporary database. It measures data storage and page rendering. At sustained 15-second sampling, 280 continuously active devices could produce 48,384,000 usage rows in 30 days before service estimates. Design and test bounded aggregation, recovery and retention before enabling continuous collection.

## Earlier standalone smoke test

Use an isolated Debian 13 lab machine. One physical NIC is enough, and it can
stay unplugged. This script tests a small example ruleset independently of the
application. It never attaches a physical interface or contacts the internet.

Review [the script](../tools/test-bridge-lab.sh) first. It needs root, Bash,
coreutils, util-linux, iproute2, nftables, iputils-ping and Python 3. The kernel
must support namespaces, veth, bridging, IPv6, nftables bridge filtering and
named quotas. From the project root, run this as root on the lab machine.

```sh
bash tools/test-bridge-lab.sh
```

The script creates private network, mount and PID namespaces. It checks that
the network and mount namespaces changed, that the lab shell is PID 1 and that
only loopback exists before creating any links. Four child network namespaces
each connect to a software bridge through a veth pair. The test uses no named
namespace mounts, persistent rules or default routes. On exit the shell stops
the child processes. The private PID namespace also ensures cleanup if its
init process dies. The kernel may autoload networking modules.

## What to expect

Alice, Bob and a simulated infrastructure device face a fourth host on the WAN
port. That host owns both the local addresses (`192.0.2.10` and
`2001:db8:1::10`) and simulated external addresses (`198.51.100.1` and
`2001:db8:2::1`). These addresses are reserved for documentation. Even a local
ping to this host crosses the bridge.

- An unknown device can reach the local subnet. Its external IPv4 ping fails.
- Two enrolled devices share one 9,000-byte IPv4 quota. External IPv6 stays
  blocked while local IPv6 works.
- Pausing Alice leaves local access and Bob's external access available.
- After four successful metered pings with 1,000-byte payloads, the script
  checks the quota against the sum of upload and download counters. Packet
  headers push the next request over the limit.
- Both clients then lose external access and retain local access. The
  infrastructure device has external IPv4 access before and after exhaustion.

Each expected denial needs both a no-reply result and an increment on the
matching nftables counter. Success ends with `PASS  Bridge smoke test complete`
and exit code 0. A missing feature or failed check stops the test. Keep the
isolation checks in place when investigating failures.

This is a smoke test for bridge forwarding and kernel quota behavior. It
doesn't test real NICs, routing through an ISP, identity verification, billing
accuracy, state recovery, or the application loading its own rules. The fake
MAC addresses are trusted solely for the test.

## Verify application accounting and recovery

Run this pipeline from the project root as a regular user with sudo access on the Debian lab host. Only the isolated network script runs as root.

```bash
set -o pipefail
sudo bash tools/test-bridge-lab.sh | tee /dev/stderr | python3 -B -m tools.check_samples
```

The bridge script prints four counters for accepted traffic, in the order Alice up, Alice down, Bob up, Bob down. It checks that those counters remain unchanged after the exhausted attempts and the additional free local and infrastructure traffic. The first packet larger than the remaining kernel quota can be dropped even when a few bytes remain. Do not use the quota object's consumed field alone to bill dropped attempts.

The unprivileged replay creates a temporary account, records a signed agreement, approves it and registers two devices. It imports the counters, creates a snapshot and restores it under another temporary directory. It checks that a retry adds no usage, a login code did not survive the restore, and the agreement, password and remaining balance are intact. The disposable directories are removed on exit. No real account or device is attached.
