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

## Production traffic workers

Run `bash tools/test-kernel-counters.sh` to check local exclusions, native and tagged IPv4 and IPv6, access rules, a live timed rollover and recovery when the counter set fills. This test uses a private network namespace and a short simulated billing cycle.

Run `bash tools/test-traffic-workers.sh` as a regular user with the Debian packages above. This separate integration test runs the production monitor and controller as individual processes in disposable namespaces, with only their respective raw packet or network administration capability. The lab mounts a private, read-only sysfs view for virtual ports and a temporary state directory. It uses a synthetic approved account and a prelinked virtual device. It leaves host interfaces, services and databases alone.

The lab stops the packet observer in Monitor only, waits until its last heartbeat expires and sends native and tagged IPv4 traffic through the bridge. It compares kernel accounting with the personal ledger and vessel totals in both directions. It also stops the controller, sends another packet and checks that a restart collects only the outstanding bytes. It sends a final personal charge, detaches the LAN and verifies the shutdown reading. A replacement virtual port with a different name, MAC and kernel index joins behind the startup gate. The test restarts both workers, verifies the totals again, switches to quotas, confirms the linked device can use its remaining balance and verifies that both the unlinked and exhausted devices are denied internet while local traffic stays available. Each successful echo exchange contributes exactly 84 bytes in each direction for the simulated internet endpoint. Local and denied traffic must add zero.

This test uses Linux virtual ports and the real worker entry points. Check systemd startup, power loss, physical port recovery, client registration and provider reconciliation separately before relying on the appliance inline.

## Classifier load tests

Run performance tests on the development laptop only. Never run them on a commissioned bridge, even inside a network namespace. A namespace isolates network traffic while CPU, memory bandwidth and interrupts still share hardware.

Run these commands as an ordinary user in a development checkout with the same packages and namespace support as the worker tests.

For a Python-only baseline use a clean checkout. On Linux x86-64 or ARM64 with `gcc`, `libc6-dev` and `python3-dev`, run `python3 -B -m tools.build_packet_reader` in the development checkout to build the optional reader, then repeat the same trials. Check which reader a new process will use with `python3 -B -c 'from libertybridge import packet_ring as r; print("native" if r._scan else "Python")'`. Remove the generated `libertybridge/_packet_reader.abi3.so` from the checkout to return to Python. Signed release builds compile the tracked source independently. No compiler is needed on the appliance.

- `bash tools/test-classifier-load.sh` sends synthetic UDP traffic over VLAN 2 with quota enforcement active. Three rounds each cover 1,500-byte downloads at about 100 Mbps and 288-byte packets at 50,000 packets per second in each direction separately. Half the packets have advancing RTP sequence numbers and half are deliberately unidentified. Check the actual packet rate, received count, capture drops, service totals and CPU seconds for each four-second trial. CPU time includes draining queued copies. This test excludes database writes.
- `bash tools/test-traffic-workers.sh --classifier` runs both workers with a temporary database in Monitor only. It sends 360,000 packets in 18 seconds. Compare the dashboard's vessel total with 103,680,000 IP bytes. The reported `rtp_coverage_pct` is the percentage of the 51,840,000 known RTP bytes that retained the protocol label after reconciliation. It can fall below 100% even with zero capture drops, especially when a transfer begins or ends between worker polls.

For a repeatable inspection check, specify the IP rate per direction. The following examples compare one busy client with three active client addresses, then exercise both production workers including the database.

```sh
bash tools/test-classifier-load.sh --mbps 1000 --direction up --readers 1 --clients 1 --seconds 10 --repeats 3 --strict
bash tools/test-classifier-load.sh --mbps 1000 --direction duplex --readers 3 --clients 3 --seconds 10 --repeats 3 --strict
bash tools/test-traffic-workers.sh --readers 3
bash tools/test-traffic-workers.sh --readers 3 --classifier
python3 -B -m tools.meter_stress
```

The UDP test receivers try Linux `recvmmsg` on 64-bit x86 and ARM. Each call can return up to 32 individual datagrams. The receiver retains separate packet buffers, the same idle timeout and the same delivery requirement. If the system cannot prepare this mode, the receiver switches to individual reads before the run starts. To compare against older tests, repeat with `--receiver single`. Check `receiver_modes` for the methods actually used. Compare software versions with the same test endpoints.

Each direction reports `receiver_buffer_errors`, the change in Linux's UDP receive buffer error count in the private destination namespace. It covers all clients in that direction. A missing kernel counter produces `null`. Compare it with the number sent minus the number received. The kernel can count a forwarded packet that the destination later loses. Separate those losses from missing inspection copies, physical interface drops and accounting warnings. A receiver loss still fails a strict test.

When a per-socket limit causes receiver losses, try `--receiver pooled` on a compatible Linux lab host. The destination shares the same UDP port across eight sockets with `SO_REUSEPORT`. Each socket requests one eighth of the original 4 MiB, so a low per-socket cap may allow more total queue space. The sender, flow count, packet sizes and scoring stay the same. This explicit diagnostic requires batched receives and fails during setup if unavailable. It does not change the system buffer limits.

To compare CPU placement, repeat a multi-reader trial with `--placement spread`. The result lists the applied `reader_cpus` groups. An empty list means Linux chose placement. To compare memory budgets, repeat the same trial with `--ring-mib 8`. The default is 16 MiB per port per reader. Change one setting at a time and retain failed runs.

For a high-rate trial, first measure the sender, virtual forwarding and receiver together with `--forwarding-only`. Then repeat the workload with the readers enabled. Keep the client count, size, direction, rate and duration the same.

```sh
bash tools/test-classifier-load.sh --mbps 10000 --direction down --clients 6 --seconds 2 --repeats 1 --forwarding-only
bash tools/test-classifier-load.sh --mbps 10000 --direction down --clients 6 --seconds 2 --repeats 1 --readers 6 --strict
```

Compare `at_rate`, `delivery_complete` and `inspection_complete` separately. The diagnostic keeps quota enforcement and exact kernel byte checks, opens no packet readers and always returns `complete=false`. Only an inspected run can pass `--strict`. If the diagnostic itself misses the rate, investigate the virtual endpoints and forwarding costs before attributing the whole shortfall to inspection. The watchdog allows a slow sender to finish for measurement. Its additional time reduces the reported rate.

Try `--mbps 2500` or `--mbps 10000` on capable lab hosts. Repeat with a realistic packet mix and smaller datagrams, such as `--size 288`. A strict trial requires at least 99% of the requested rate per direction, every packet received and inspected, exact per-client directional agreement with kernel counters, no drops or unsupported frames and the expected advancing RTP streams. Initial RTP confirmation can cross an interval boundary. Inspect `reader_packets` for imbalances. More readers than busy addresses can leave cores idle. Endpoint generation, reception, forwarding and inspection all compete for CPU here. Packet counts and IP rates exclude Ethernet overhead.

The separate meter stress test feeds 30 cumulative counter snapshots through the real database commit and permission checks with 280 devices and a week of synthetic history. It deliberately omits service observations every third checkpoint and verifies exact directional usage.

These tests exercise the virtual bridge and classifier. Physical adapters, user traffic patterns and CPU load can change the results. To assess a commissioned system, compare the [two-minute coverage sample](monitoring.md) and the provider's counters during ordinary use. Never run synthetic load through the live uplink.

## Performance tests

Use the same isolation checks for the optional [performance runs](performance.md). The launcher accepts one mode at a time. `--sustain` targets 10 Gb/s simultaneously in each direction for 30 seconds. `--packets` limits virtual TCP segmentation and repeats the test with a small maximum segment size. `--throughput` includes free local transfers, paced and unpaced transfers, a larger roster and the segment-size trials. The 280 and 1,120 entries are policies for the entire roster. Four devices actively transfer data. The software bridge reports TCP payload rate separately from metered IP bytes.

The portal test creates a new loopback HTTPS server with a temporary certificate, users and sessions. `--meter` adds independent synthetic counter updates to that same test database. `--overlap` starts the authentication bursts during the mixed phase. The portal and ledger tools accept no network target. Run them as a regular user in a private, disk-backed temporary directory when measuring storage.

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

The [captive portal API](https://www.rfc-editor.org/rfc/rfc8908.html) is exercised in process against verified test bindings. A capped, admitted attachment in this simulation receives its remaining shared bytes. The [installed portal](operations.md#captive-portal) omits balances and requires a recent direct LAN observation. Run `bash tools/test-traffic-rules.sh` to exercise the live gate in isolated networks, including network-wide prompts, original HTTP destinations, lease expiry, TLS isolation and zero billed portal bytes.

The separate scale fixture runs 168 hourly readings for each of 280 devices in a temporary database. It measures data storage and page rendering.

## Sustained accounting and storage

Run these comparisons as an ordinary user. Set `TMPDIR` to a private location on the filesystem you want to measure if the system normally keeps temporary files in RAM. The harness creates a new temporary database for each run and removes it on exit.

```sh
python3 -B -m tools.ledger_stress --history-hours 672
python3 -B -m tools.ledger_stress --history-hours 672 --aggregate
```

Each run starts with 28 days of hourly history for 140 people with two devices each. The harness then feeds the accounting engine 120 sets of synthetic cumulative counters as quickly as possible. Each set advances the test clock by five seconds at 10 Gb/s combined, or 6.25 GB. Half of those bytes go to one shared allowance and 1% to infrastructure. The remaining users are unlimited. Two concurrent readers check that account totals and the collector position agree. The run checks both directions for every device, stale and simultaneous retries, shared exhaustion, a held billing boundary and the following cycle. No packets are sent. The configured rate describes byte counts and cannot establish network throughput.

The JSON gives checkpoint latency through commit, concurrent read latency, the number of writes taking at least five seconds, new device usage rows and main database file growth. Timing excludes initial data generation and final verification. The sample sets represent ten minutes and 750 GB at default settings. Increase `--users`, `--devices` (per person), `--checkpoints`, `--readers` or `--gbps` to vary the workload. The tool bounds each run to two million device samples including history.

Exact storage remains the default. At five-second checkpoints, 280 continuously busy devices would add 145,152,000 device rows in 30 days. The opt-in `Engine(backend, aggregate=True)` mode keeps exact cumulative counters and combines unclassified deltas for the same device into hourly rows in the same transaction. A stable uninterrupted run can approach 201,600 device rows in 30 days. A change of controller, generation, policy, local calendar day or provider reporting window can start additional rows. Infrastructure stays exact. Retention for closed generations and old usage still needs an operational policy.

Use aggregation only when this collector is the sole source of usage for the devices. Bucket timestamps represent the first delta, so a historical query partway through a bucket may include later bytes in that bucket. Keep exact mode for timestamp-level audits, independent meter imports and service attribution. No mode purges existing records. The portal preview has no continuous collector.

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
