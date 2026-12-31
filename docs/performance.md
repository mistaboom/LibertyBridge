# LibertyBridge capacity tests

## 0.27 packet inspection and accounting · 31 December 2026 UTC

On a four-core, eight-thread i7-1065G7 running Debian 13 and Python 3.13, the 30-second single-reader trials inspected every packet at 1 Gbit/s in each direction tested separately. **Reliable 2.5 or 10 Gbit/s inspection remains unverified.** The earlier 10 Gbit/s forwarding result below measured a different workload. No physical NIC or appliance capacity rating follows from either test.

The first [five consecutive results](benchmarks/inspection-0.27.json) use the updated packet decoder with the original 8 MiB queues and include the failed trials. Each used a synchronized ten-second workload, 1,500-byte UDP/IP packets over VLAN 2, quota enforcement and one client address per reader. Half the packets carried advancing RTP headers. The rest were intentionally opaque. The strict checks compared captured bytes, packet counts, client, direction and protocol classification with the transmitted workload. Every datagram reached its destination and Linux counted every byte, even when the observer fell behind.

| Target per direction | Clients / readers | Measured IP Mbit/s per direction | Bytes inspected | Dropped copies | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| 1,000 upload | 1 | 999.994 | 100% | 0 | Pass |
| 1,000 download | 1 | 999.994 | 100% | 0 | Pass |
| 1,000 simultaneous | 3 | 999.989 each | 100% | 0 | Pass |
| 2,500 download | 4 | 2,280.701 | 95.56% | 92,547 | Fail |
| 2,500 upload | 4 | 2,098.928 | 87.18% | 534,164 | Fail |

One earlier four-reader download reached 2,499.986 Mbit/s with no losses. Earlier gigabit trials also dropped copies under load. Capture drops can include both LAN ingress and router egress copies of an upload. Sender, receiver, switch, bridge and inspection processes shared one CPU package. These trials exclude database writes and Ethernet overhead. Smaller packets, unevenly distributed clients, complex traffic and long runs can change the result considerably. Repeat the [isolated lab](lab.md#classifier-load-tests) on intended hardware and check the [reader and memory settings](monitoring.md#tuning-packet-inspection). Require repeatable clean results under concurrent portal and worker load before relying on a capacity figure.

### Longer gigabit runs and queue size

The [30-second trials](benchmarks/inspection-0.27-sustained.json) targeted 1,000 IP Mbit/s per direction. Upload and download each sent 2.5 million packets. Duplex sent 5 million. Every packet arrived and the kernel totals were exact in all eight runs.

| Direction | Readers | 8 MiB inspected | 16 MiB inspected | 16 MiB dropped copies |
| --- | ---: | ---: | ---: | ---: |
| Duplex | 3 | 95.0151% | 93.3421% | 673,835 |
| Up | 1 | 99.9738% | 100.0% | 0 |
| Down | 1 | 99.9808% | 100.0% | 0 |
| Duplex | 4 | 99.19% | 98.8954% | 108,297 |

The release uses 16 MiB per port per reader. Larger queues provide more time to absorb brief stalls. They cannot compensate for sustained CPU contention. The two single-direction runs passed at 999.998 Mbit/s each. Duplex coverage varied by reader count and run, so these results do not establish sustained lossless full-duplex inspection. Reproduce with the same client and reader counts and `--seconds 30 --repeats 1 --strict`.

A separate run with three readers, the real monitor, controller and SQLite sent 360,000 smaller packets at 20,000 packets/s. It recorded all 103,680,000 IP bytes with zero capture drops. The dashboard retained 98.7% of the known RTP bytes as RTP after matching asynchronous reports. Inspection, service identification and billable bytes are different measurements.

### Where CPU time changed

- Compared with `794d678`, median CPU time in three paired in-memory packet replays fell from 7.31 to 4.58 microseconds per packet for alternating RTP and opaque UDP, 4.16 to 3.88 for TCP and 3.34 to 3.02 for a stream with a TLS handshake. Each trial replayed 120,000 synthetic packets through the ring block reader and classifiers. These numbers isolate decoder costs.
- In three paired synthetic meter runs with 280 devices, 168 hours of history and 30 checkpoints, CPU time per poll fell from 50.5 to 39.7 ms. Median commit time fell from 32.1 to 24.6 ms. Device and vessel totals stayed exact with every third observation absent.
- With 140 people and 168,000 hourly readings, median CPU time for direct page renders fell by 27% for crew dashboards, 45% for Overview, 41% for Accounts and 54% for Inbox. The administrator's own dashboard rose from 3.4 to 32.7 ms because the new badge checks pending items across the roster. These timings exclude the browser and HTTP transport.
- In a Chromium navigation sequence through sign-in, tips, registration, setup and back to sign-in, static transfers fell from 30 to 10 and static body bytes from 223,340 to 57,761. The first sign-in page needs one additional stylesheet. Only versioned public assets receive long cache lifetimes.

## Earlier Debian 13 capacity test · 28 December 2026

The benchmark host supported the simulated 140-person workload. The most noticeable delay came when everyone signed in at once. Forwarding performance depends heavily on packet size. Test both physical ports in isolation before putting an appliance inline.

The Debian 13 test host had an i5-13500, 14 cores, 20 hardware threads, 15,685 MiB of usable RAM and NVMe storage. The original application was commit `01e0fce`. The comparison runs used successive 0.11 builds. A normal user ran all loads against synthetic data on the SSD. The test portal listened only on loopback. Isolated Linux network namespaces provided the virtual switch, router, bridge and endpoints.

## What the crew would notice

The standard fixture contains 140 approved people, 280 devices, 25 days of history, 168,000 hourly usage rows and 168,000 service estimates. Times below are the 95th percentile among successful requests unless marked as a median. With 280 clients each round starts all 280 requests together and waits for the last one before repeating. Results describe the application server and local TLS transport. Ship Wi-Fi, external DNS, browser painting and static downloads would add time.

| Workload | Original | 0.11 |
| --- | ---: | ---: |
| 280 new connections, TLS and sign-in page | 2.14 s | 1.57 s |
| One dashboard, median | 5.2 ms | 3.2 ms |
| 20 simultaneous dashboards | 1.25 s | 43 ms |
| 140 simultaneous dashboards | 3.37 s | 310 ms |
| 280 simultaneous dashboards | 3.08 s | 603 ms |
| 280 mixed page requests at once | 2.98 s | 587 ms |
| Mixed requests per second | 64.5 | 453.7 |
| 140 correct simultaneous sign-ins | 35 accepted, 105 throttled | 140 accepted |
| 140 simultaneous new registrations | Unmeasured | 140 accepted |

A full sign-in burst took 5.51 seconds. The registration burst took 5.57 seconds. Each action includes the actual password work, session rotation and a follow-up dashboard with the expected username. Registration includes a typed signature and PDF receipt. Both start with a prepared guest session. Mixed rounds include one overview, one accounts directory, about 10% data guides and otherwise crew dashboards. The comparison used two warm rounds per level after separate setup and cold-page trials. Times vary between runs.

The 140-user directory shrank from 390 KB to 223 KB. The single-request median server time for that page rose from 36 to 52 ms across four requests. In a separate Chromium test on the development laptop, the median time through initial layout at 560 active accounts fell from 503 to 222 ms. Forms are shared and loaded on demand. Large groups of matching names open a full comparison for the selected account. The ordinary HTML links still work without scripts.

## What broke and what changed

- Every successful sign-in used to count against the same 35 attempts per minute. A valid user could be turned away after the first 35 people signed in. Completed sign-ins, signups and setup-code redemptions now free their own slot after the database commits. The [current limits](operations.md) still apply to failures. New account submissions have a separate 180-per-minute ceiling.
- Pages used to compete for the exclusive SQLite writer. Established sessions can now read concurrently with a bounded queue. The portal groups daily usage and service totals in SQLite, retrieves account details in batches and indexes the time and both byte counts together. It computes credentials outside the write transaction and rechecks the session, account and password record before granting access.
- During enrollment with 280 other clients refreshing pages, 14 of 140 valid registrations still got HTTP 429. A queue now limits the number of password operations waiting for a commit. All 140 sign-ins and 140 registrations succeeded on the repeat.
- Two writes in that repeat exceeded the one-second test target. The slowest took 1.89 seconds. SQLite now checks for a free write slot every 2 ms for up to eight seconds. Only the initial attempt to acquire the transaction is retried. The next 45-second run completed all 13,720 mixed requests, all 280 authentication actions and 46 accounting checkpoints. The longest checkpoint took 167 ms. During this burst the mixed page p95 rose to 2.12 seconds, with a worst case of 4.59 seconds.

## Combined and oversized runs

A 110-second run with 280 simultaneous clients, accounting and intermittent virtual forwarding completed 41,440 mixed requests with no errors. The p95 was 747 ms, with 111 checkpoints and a maximum checkpoint time of 256 ms. Authentication ran separately at the end of this run.

In the final 90-second run, the portal handled 280 devices refreshing pages, while 140 additional sign-ins and then 140 additional registrations competed with accounting, sustained duplex traffic and the throughput sweep. The summary includes the entire mixed phase. The largest transfers ran for part of that time.

| Final combined run | Result |
| --- | ---: |
| Mixed pages | 27,720 of 27,720 successful |
| Median / p95 / worst page response | 416 ms / 1.13 s / 4.57 s |
| Simultaneous sign-ins | 140 of 140 in 8.02 s |
| Simultaneous registrations | 140 of 140 in 7.51 s |
| Accounting checkpoints | 91 of 91 in under one second, slowest 340 ms |
| Whole-host CPU, mean / peak | 24.6% / 73.8% |
| Highest sampled CPU package temperature | 82 °C |
| Lowest available RAM / highest swap use | 13.8 GiB / 0 MiB |

[Host measurements](benchmarks/dell-2026-12-28/host.json) were sampled once per second during the final process, including setup. CPU is averaged across the 20 threads, excluding idle and I/O wait. The host also ran the client processes and all virtual endpoints. A short run cannot establish sustained temperatures inside the eventual installation.

With 1,000 users, 2,000 devices, 1.2 million hourly rows and as many service estimates, 600 concurrent clients completed all 7,800 mixed requests over 20 seconds. The p95 was 1.48 seconds. The slowest of 21 accounting writes was 548 ms. A separate 280-person simultaneous login took 10.96 seconds. The portal process peaked at 527 MiB of resident memory. This excludes the kernel, cache, test clients and other processes. The 1,000-person accounts page reached 1.55 MB. Consider pagination if rosters ever approach that size.

## Forwarding and small packets

The 30-second large-transfer test moved 75 GB of payload at 10.00 Gb/s **in each direction simultaneously**. It reconciled 75.12 GB of IP counters including overhead with the shared quotas. In the throughput sweep the local transfer charged zero bytes. A stray multicast membership report initially triggered a generic rejection check. The lab counts unmatched IGMP multicast drops separately and continues to reject them.

| Four active virtual devices | Upload | Download | Combined metered packets/s |
| --- | ---: | ---: | ---: |
| 1,120 configured entries, one segment at a time, 1,500-byte endpoints | 18.75 Gb/s | 15.71 Gb/s | 3.66 million |
| Same roster, 256-byte maximum TCP segment size | 2.26 Gb/s | 2.10 Gb/s | 3.22 million |

These are two-second stress trials with four transmitting devices sharing two accounts. The virtual ports can batch many TCP segments together. Even the single-segment test uses local software endpoints that compete with the bridge for CPU. The very high unpaced figures in the logs are bounded memory transfers. They cannot establish physical line rate. A small-packet workload can hit a packet-processing limit well below 10 Gb/s. Neither live classification nor physical interrupts, VLAN trunks or hardware offloads were measured.

## Accounting and storage

Each synthetic checkpoint advanced 280 device counters and infrastructure totals by 6.25 GB combined every five simulated seconds. Tests started with 28 days of hourly records. The two 120-checkpoint runs each reconciled 750 GB without missing a five-second interval. The larger run modeled 6.25 TB in 100 checkpoints. These are accelerated counter inputs. During combined tests the software bridge and database workloads ran independently on the same computer. The separate integrated lab checks the path from kernel counters to the portal.

| History mode | Devices | Simulated rate | p95 commit | Slowest commit | New device rows | Main file growth |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Exact | 280 | 10 Gb/s | 32 ms | 41 ms | 33,600 | 4,677,632 bytes |
| Hourly | 280 | 10 Gb/s | 22 ms | 29 ms | 280 | 49,152 bytes |
| Hourly | 1,120 | 100 Gb/s | 86 ms | 112 ms | 1,120 | 241,664 bytes |

Exact history is still the default. At full duty, 280 active devices generate 145 million five-second rows in 30 days. The [hourly option](lab.md#sustained-accounting-and-storage) preserves the byte totals and sacrifices detail within an hour. It is intended for exclusive, unclassified streams. Decide retention and how to store service estimates before enabling a continuous collector. The file sizes above exclude journal writes, backups and patrol archives.

The integrated test checked a 10,000,000-byte shared cutoff, continued LAN access, infrastructure bypass, retries, snapshot restore, loss of the forwarding lease, private address changes, agreement renewal, a billing reset and end of patrol. The separate account fixture reconciled 47,040 readings and exported the agreement ZIP. The tests created no live crew or usage records.

## Reproduce on a test host

Follow the [lab prerequisites](lab.md). Run as a regular user. These tests use substantial CPU and disk. Use private disk-backed temporary storage for SSD comparisons. Each command cleans up its own temporary fixture. To reproduce the simultaneous run, start the sustained bridge command in a second shell as the timed mixed phase starts, then run the throughput sweep.

```sh
export TMPDIR="$(mktemp -d "$HOME/lb-test.XXXXXXXX")"
python3 -B -m tools.portal_stress --logins 140 --joins 140
python3 -B -m tools.portal_stress --levels 140,280 --seconds 45 --meter --logins 140 --joins 140 --overlap
python3 -B -m tools.portal_stress --users 1000 --levels 1,140,280,600 --rounds 3 --seconds 20 --meter --logins 280
python3 -B -m tools.portal_stress --levels 20,140,280 --rounds 3 --seconds 110 --meter --logins 140 --joins 140
python3 -B -m tools.portal_stress --levels 20,140,280 --seconds 90 --meter --logins 140 --joins 140 --overlap
python3 -B -m tools.ledger_stress --history-hours 672
python3 -B -m tools.ledger_stress --history-hours 672 --aggregate
python3 -B -m tools.ledger_stress --users 560 --history-hours 672 --checkpoints 100 --gbps 100 --readers 4 --aggregate
python3 -B -m tools.scale_check
bash tools/run-bridge-lab.sh
bash tools/run-bridge-lab.sh --sustain
bash tools/run-bridge-lab.sh --throughput
bash tools/run-bridge-lab.sh --packets
rmdir "$TMPDIR" && unset TMPDIR
```

See the [portal measurements](benchmarks/dell-2026-12-28/portal.json), [ledger measurements](benchmarks/dell-2026-12-28/ledger.json) and [virtual network and export results](benchmarks/dell-2026-12-28/lab.txt). The portal file retains the failed baseline and intermediate runs. The baseline used the same HTTPS harness with only the login burst added to the standard read trials. The 0.11 comparison and 1,000-person tests preceded the final lock retry adjustment.

## When the NIC arrives

Use two independent traffic hosts on an isolated bench. Confirm negotiated link speed, duplex, MTU and the actual LAN and router port assignments. Repeat the bidirectional bulk, mixed-size and small-packet tests while measuring latency, NIC errors and drops, CPU use, temperatures, accounting delay and the portal. Exercise all expected VLANs and verify upload plus download against independent host counters. Check denied traffic, reboot, link removal and recovery with an external management path. Run a multi-hour soak before connecting the cutter LAN. Keep the preview out of the forwarding path until those checks pass.
