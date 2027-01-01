# LibertyBridge capacity tests

## Live portal · 1 January 2027 UTC

The [measurements](benchmarks/portal-live.csv) cover a single portal process on the 16-vCPU, 16 GiB Debian bridge VM on Unraid. All clients used private loopback HTTPS with a temporary database. Each of 512 crew members had two devices and one open dashboard. Five administrators watched each of Overview, Accounts, Inbox, Alert history and Status. All 537 signed-in clients also loaded their full page every 30 seconds. Timings include the HTTP response on the VM. They exclude Wi-Fi latency, browser layout and sign-in. Local Chromium tests cover the interactions and layouts separately.

The simulated controller committed 3.75 GB every three seconds through the normal accounting code. The test verified per-person and vessel totals, commit deadlines, reported dashboard bytes against completed commits, SQLite integrity and foreign keys. The later runs also checked the account directory against individual balances. This simulates 10 Gbit/s of accounting demand. No packets passed through the bridge for these trials. See the separate forwarding results below.

In the first expanded run, the 95th percentile for crew page loads reached 380 ms. Reusing read-only SQLite connections with new transactions brought it to 232 ms. Reserving capacity for interactive navigation brought it to 44 ms. The late-cycle test exposed more work in the charts. A live chart now uses the indexed directional totals and skips grouping by device. A second simultaneous background reader reduced some queueing but increased CPU time and pushed the 95th percentile for meter writes from 95 to 707 ms. The implementation keeps one background read active per portal process. Other reads can proceed alongside it.

The table uses the 95th percentile in milliseconds, except for the slowest background response. The one-day baseline uses the previous request schedule from `4154034`, which had no crew refreshes. The 25-day tests seed 614,400 hourly rows and direct 5% of new usage to one account. The burst test deliberately reconnects every client at once and keeps all their timers synchronized. Browsers stagger their first requests and back off with jitter on failure.

| Workload | Crew page | Admin page | Crew refresh | Slowest refresh |
| --- | ---: | ---: | ---: | ---: |
| One day, previous schedule | 22 | 197 | — | 311 |
| One day, default cards | 40 | 252 | 85 | 300 |
| 25 days, default cards | 71 | 242 | 154 | 347 |
| 25 days, open cards, 60 seconds | 48 | 265 | 1,869 | 2,482 |
| 25 days, open cards, 120 seconds | 48 | 236 | 1,583 | 1,839 |
| 25 days, open cards, synchronized reconnect | 42 | 240 | 5,256 | 7,180 |

All 15,036 requests in the two-minute run succeeded. The meter recorded exactly 150 GB across 40 scheduled commits. The rapid alert appeared in the Inbox and alert history and increased all 25 admin badges. The synchronized reconnect test got close to the eight-second request timeout. Keep the staggered checks and closed cards, especially on smaller hardware. These are individual trials, so small differences between page timings can reflect background activity.

In the CSV, `first` and `first-open` describe the initial implementation, `opt-open` adds connection reuse, and `priority-*` reserves interactive capacity. `candidate-normal` includes the shared roster and health improvements. `charts-*` adds indexed chart reads. `lanes-month` is the two-reader experiment. CPU time and peak resident memory cover the portal process including warm-up. `read_behind` counts crew snapshots older than the last commit completed when the request started. A zero still allows for time between scheduled checks.

To repeat on an isolated host with the portal dependencies installed, use an unprivileged account outside the appliance service environment. The harness creates its own certificate, server and test accounts. Use `--baseline` with the earlier source and the current stress tools to reproduce the previous request schedule.

```sh
python3 -B -m tools.portal_live_stress
python3 -B -m tools.portal_live_stress --hours 600 --hot
python3 -B -m tools.portal_live_stress --hours 600 --hot --open
python3 -B -m tools.portal_live_stress --hours 600 --hot --open --seconds 120
python3 -B -m tools.portal_live_stress --hours 600 --hot --open --burst
```

## Three-guest inspection tests · 1 January 2027 UTC

The [trial data](benchmarks/inspection-virtual.csv) compares 0.29.0 (`ef0cb93`) with the inspection changes in 0.29.1. **10 Gbit/s with complete delivery and inspection failed.** A passing run requires at least 99% of the requested IP rate in each direction, all sequence numbers received exactly once in order, exact directional byte counts in both the usage ledger and the inspector, expected labels, and zero new capture drops, unsupported frames, worker faults or accounting gaps. The receiver rate uses the longer of the transmit and receive times.

Three Debian 13 guests used separate cores on a Xeon E5-2660 v3 host. The two endpoints had eight virtual CPUs each and the bridge had 16. Only isolated virtual ports carried load. The bridge ran in Monitor only with eight spread readers and 32 MiB per port per reader. The test used larger virtual queues and receive buffers and disabled transmit steering on the endpoints. These are lab settings. No physical port capacity or appliance default follows from them.

Each of 16 client IPs carried eight advancing media streams and eight opaque UDP streams. Client addresses distributed evenly across the readers. The sender batched datagrams and the receiver tracked every sequence number. The bridge used the regular forwarding counters and a monitor probe that summed packets and labels before database reconciliation. The test permits the first two packets per media stream to await confirmation. Reconciliation can still leave bytes unattributed. The three-guest test used synthetic traffic and no registered accounts.

| Demand | Traffic | Duration | Result |
| --- | --- | ---: | --- |
| 1 Gbit/s | One client, 1,500-byte packets | 10 s each way | Passed |
| 1 Gbit/s | 16 clients, 288-byte packets | 10 s each way | Passed |
| 2.5 Gbit/s each way | Simultaneous, 1,500-byte packets | 20 s | Passed |
| 5 Gbit/s each way | Simultaneous, 1,500-byte packets | 8 s | Failed in both directions |
| 5 Gbit/s | 1,500-byte packets | 30 s each way | Passed |
| 6 Gbit/s | 1,500-byte packets | 20 s then 60 s each way | Passed all four trials |
| 7 Gbit/s | 1,500-byte packets | 9 s then 30 s each way | Both short trials passed. Both longer trials lost packets |
| 8 and 10 Gbit/s | 1,500-byte packets | 10 s and 8 s each way | Failed |

The two 60-second runs delivered and inspected 30 million packets per direction, with 45 GB per direction in the ledger. The two 10 Gbit/s forwarding controls delivered all datagrams with exact ledger totals when inspection was stopped. The endpoints alone also delivered all datagrams. With full packet copies enabled and blocks immediately returned without classification, the endpoints already lost 540,451 upload packets and 23,337 download packets. Controls cannot qualify as inspection passes.

At 10 Gbit/s with inspection, the receiver averaged 7.60 Gbit/s up and 7.94 Gbit/s down in separate runs. The equivalent 0.29.0 runs delivered 7.23 and 7.46 Gbit/s. Short runs vary with VM scheduling. Forwarding counters measure traffic at the Linux accounting hook. Loss before that point can reduce the ledger relative to the sender, while packets lost later can already be counted. In the 30-second 7 Gbit/s upload the ledger matched the sender even though the receiver missed 42,883 packets. The CSV reports each component independently. The ledger column in a failed run describes that difference from offered load.

An earlier six-reader 0.29.0 overload left one reader stalled. When the lab reduced demand to 300 Mbit/s, all 100,000 packets arrived and all bytes were counted, but only 83,328 packets were inspected. With the [recovery changes](architecture-review.md#bound-the-packet-reader), the 1 Gbit/s trials immediately after 10 Gbit/s overload delivered and inspected all 500,000 packets per direction without restarting the readers.

During the 5 Gbit/s test window all 144 fresh HTTPS requests from the bridge guest to its crew sign-in page succeeded. Median duration was 33 ms and the 95th percentile was 53 ms. These requests include TLS and exclude browser rendering and the external network.

The repository's [classifier load test](lab.md#classifier-load-tests) used isolated quota rules, eight clients, eight readers, pooled receivers and five-second targets. In this test the endpoints and forwarding path shared the bridge VM. It passed 1 Gbit/s simultaneously each way and 2.5 Gbit/s separately each way. At targets of 5 and 10 Gbit/s the senders reached only 3.74–3.86 Gbit/s. The monitor inspected every forwarded byte. At the 10 Gbit/s download target the receiver missed 1,414 datagrams. These are separate tests from the three-guest comparison.

In a separate [worker test](lab.md) a live observer restart and a controller restart preserved byte totals. A classifier run captured 360,000 packets with no lost copies and reconciled 103,680,000 bytes, with 98.65% of the expected RTP bytes credited as media. Both [accounting stress tests](lab.md#sustained-accounting-and-storage) committed 120 simulated five-second checkpoints for 140 users and 280 devices over 28 days of history. Each verified 750 GB and zero missed intervals. These tests exercise the accounting and permission paths independently of network throughput.

### CPU costs outside the forwarding path

In a development-host comparison with 140 users, 280 devices, 188,160 hourly rows and 201,600 minute rows, median CPU time for a single portal permission check fell from 0.630 to 0.169 ms. Checking rapid usage warnings after one person's usage changed fell from 2.908 to 0.765 ms for an hour and from 75.660 to 15.611 ms for a day. Whole-crew sweep times stayed within 4% of baseline.

An in-memory comparison isolated the IPv6 cache change with the same Python classifiers, before the LAN prefix optimization. Median CPU per 1,500-byte IPv6 packet fell from 3.59 to 2.47 µs down and from 5.38 to 2.67 µs up. IPv4 timings were within 2%. These measurements used repeated fixed headers with alternating RTP and opaque UDP. They exclude kernel forwarding, capture and the database.

## 0.28.1 inspection and receiver tests · 31 December 2026 UTC

The [trial data](benchmarks/inspection-0.28.1.json) includes failures. The [lab](lab.md) used the same i5-13500 with a private virtual network and isolated quota rules. Synthetic senders, receivers, kernel forwarding and the readers shared a seven-CPU quota on eight eligible processors. The lab counted every forwarded IP byte. A strict pass also requires at least 99% of the target rate in each direction, complete delivery and full inspection without capture losses. Rates are IP bit rates.

- All standard trials through 2.5 Gbit/s inspected every packet. Some packets were lost at the virtual destinations. The UDP receive-buffer error count accounted for those losses.
- With pooled receivers, 30 seconds of 1 Gbit/s upload, download and simultaneous traffic in both directions passed. So did 10 seconds of 2.5 Gbit/s separately in each direction. These tests used 1,500-byte IP packets. The duplex run used three clients and readers. Each 2.5 Gbit/s run used four.
- At 5 Gbit/s the pooled tests inspected every packet but the virtual sinks missed 16 downloads and 81 uploads. Standard six-reader 10 Gbit/s bursts reached 6.42 Gbit/s down and 6.43 Gbit/s up. Inspection coverage was 94.05% and 94.47%, respectively.
- In a separate trial the isolated lab could use ten processors with a ten-CPU quota. Six clients and readers passed 5 Gbit/s for six seconds separately in each direction using pooled receivers. With 32 MiB rings and spread placement the 10 Gbit/s bursts achieved 9.39 Gbit/s down and 8.76 Gbit/s up with full inspection. Both failed delivery. No production settings changed.

The lab generates equal numbers of advancing RTP and deliberately unidentified UDP packets, apart from rounding. In the separate monitor and controller trial, the test ledger recorded all 103,680,000 IP bytes with no capture drops. Reconciliation labeled 98.66% of the known RTP bytes. A complete scan does not guarantee a service label. The measurements do not establish physical link capacity or generalize to a different mix of traffic.

## 0.28.0 architecture review

The [architecture review](architecture-review.md) covers both optimization passes. The [0.28.0 appliance results](benchmarks/inspection-architecture-review.json) repeat the [earlier workloads](benchmarks/inspection-second-pass.json) on 31 December 2026 UTC, including all failures. The same i5-13500, eight eligible threads, seven-CPU quota, nice 19 and CPU weight 1, 768 MiB memory cap and 16 MiB rings were used. Sender, receiver, virtual bridge and readers shared these resources. All synthetic packets stayed on virtual ports. Each build ran once per trial, so small differences can reflect scheduling or background load.

**All 22,937,497 packets in the standard trials through 2.5 Gbit/s were inspected.** Linux counted every forwarded IP byte. Every 30-second gigabit run and both 2.5 Gbit/s runs still failed strict delivery. The receiving endpoints reported fewer datagrams than the forwarding counters. The tests do not isolate where those packets were lost after being counted. Use the results to compare CPU costs and coverage, without assigning a physical link rating.

The baseline is version 0.27.0. The prototype copied blocks and packets. The reviewed reader uses borrowed views. CPU measurements sum seconds across the readers. Missing packets in the last column are from the reviewed run. Duplex rates are per direction.

| Workload | Seconds | Readers | 0.27.0 CPU | Prototype CPU | Reviewed CPU | CPU reduction vs 0.27.0 | Missing at receiver |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 288 bytes, 50k packets/s down | 4 | 1 | 1.034 | 0.574 | 0.854 | 17% | 0 |
| 288 bytes, 50k packets/s up | 4 | 1 | 1.907 | 1.091 | 0.722 | 62% | 0 |
| 1 Gbit/s up | 10 | 1 | 4.660 | 3.754 | 3.368 | 28% | 1 |
| 1 Gbit/s down | 10 | 1 | 3.178 | 2.208 | 2.078 | 35% | 0 |
| 1 Gbit/s duplex | 10 | 3 | 12.401 | 9.057 | 9.174 | 26% | 27 |
| 1 Gbit/s up | 30 | 1 | 15.646 | 11.206 | 11.891 | 24% | 154 |
| 1 Gbit/s down | 30 | 1 | 9.295 | 6.487 | 6.287 | 32% | 55 |
| 1 Gbit/s duplex | 30 | 3 | 36.182 | 27.267 | 26.852 | 26% | 392 |
| 1 Gbit/s duplex | 30 | 4 | 43.409 | 32.166 | 31.697 | 27% | 305 |
| 2.5 Gbit/s down | 10 | 4 | 15.127 | 10.266 | 10.113 | 33% | 67 |
| 2.5 Gbit/s up | 10 | 4 | 19.137 | 10.916 | 10.814 | 43% | 239 |

At the 10 Gbit/s target, the generator reached 6.947 Gbit/s down and 6.871 Gbit/s up. Linux counted all 2,500,000,500 bytes per run. The receiver missed 580,894 and 668,942 datagrams respectively. The reader inspected 83.65% down and 90.91% up, compared with 64.92% and 70.83% on 0.27.0 and 88.55% and 85.09% on the prototype. Both the rates and amount of completed work differed. These results do not establish lossless 10 Gbit/s inspection.

The separate three-reader production-worker test delivered 360,000 of 360,000 packets, counted exactly 103,680,000 IP bytes and recorded zero capture drops. Reconciliation retained 98.63% of known RTP bytes as RTP. The meter test verified totals and grants with every third observation absent. CPU time per poll fell from 18.071 ms in 0.27.0 and 18.649 ms in the prototype to 15.347 ms.

In a separate development-host fixture with 140 people, 280 devices and 168,000 readings, daily summaries lowered median CPU time for the live Inbox count from 18.65 to 1.37 ms and the operator dashboard from 22.42 to 5.20 ms. Updating usage for 280 devices and evaluating warnings went from 33.79 to 10.26 ms. The cost of updating usage alone rose from 4.53 to 7.51 ms. The daily summary adds a write per affected row. These timings exclude browser and network overhead.

### Optional placement and safety limit

After completing the standard sequence, one extra ten-second run with three readers and `--placement spread` passed at 999.99 Mbit/s in each direction, with 1,666,666 of 1,666,666 packets received and inspected. It used 8.109 reader CPU seconds, compared with 9.174 under normal scheduling. This one run does not establish sustained performance.

The safety guard stopped the next optional 2.5 Gbit/s download when the gigabit adapter's missed-receive counter increased by 30. No valid measurement was produced. The optional upload was cancelled. Both physical links stayed up, with no new monitor capture drops or controller accounting gaps reported. The cause of the hardware misses is unknown. Network namespaces keep test packets off the physical links, but shared CPU and memory can still affect other workloads. Use offline hardware for further saturation testing.

## Appliance comparison

On 31 December 2026 UTC, the second pass cut packet reader CPU time by **28% on upload and 30% on download** in separate 30-second gigabit runs. Both passed at 999.998 IP Mbit/s with one reader. **Lossless full duplex, 2.5 Gbit/s delivery and 10 Gbit/s inspection remain unproven.** All rates here measure virtual ports.

The [paired results](benchmarks/inspection-second-pass.json) include every trial, including failures. We ran 0.27.0 (`4739604`) first, then the same [classifier and worker tests](lab.md#classifier-load-tests) with the new Python code and compiled packet reader. Each configuration ran once per version. The i5-13500 had 14 cores and 20 hardware threads. Each isolated trial shared eight selected threads across senders, receivers, virtual forwarding and readers, with a seven-CPU quota, nice 19, CPU weight 1 and 768 MiB of memory. The virtual networks had no physical ports and the workers used a disposable database. The 1,500-byte tests used one client per reader, alternating RTP and opaque UDP. Duplex targets apply to **each** direction.

Every row below had exact Linux byte counts, **100% of forwarded packets and bytes inspected** and zero capture drops on both builds. The last two columns count sent datagrams missing at the receiving endpoint. Any nonzero entry failed the strict delivery check. CPU seconds are summed across the readers, including drain time.

| Target | Seconds | Readers | CPU before | CPU after | Reduction | Missing before | Missing after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 Gbit/s up | 10 | 1 | 4.660 | 3.754 | 19% | 0 | 0 |
| 1 Gbit/s down | 10 | 1 | 3.178 | 2.208 | 31% | 0 | 0 |
| 1 Gbit/s duplex | 10 | 3 | 12.401 | 9.057 | 27% | 7 | 163 |
| 1 Gbit/s up | 30 | 1 | 15.646 | 11.206 | 28% | 0 | 0 |
| 1 Gbit/s down | 30 | 1 | 9.295 | 6.487 | 30% | 386 | 0 |
| 1 Gbit/s duplex | 30 | 3 | 36.182 | 27.267 | 25% | 0 | 44 |
| 1 Gbit/s duplex | 30 | 4 | 43.409 | 32.166 | 26% | 162 | 41 |
| 2.5 Gbit/s down | 10 | 4 | 15.127 | 10.266 | 32% | 147 | 16 |
| 2.5 Gbit/s up | 10 | 4 | 19.137 | 10.916 | 43% | 201 | 258 |

The 2.5 Gbit/s runs sent 2,083,333 datagrams each. The 30-second duplex runs sent 5,000,000 each. The smaller 288-byte trials sent 200,000 packets per direction in separate four-second runs. Both passed on both builds. Reader CPU time fell from 1.034 to 0.574 seconds down and 1.907 to 1.091 seconds up.

At the 10 Gbit/s target, the generator took longer than the requested two seconds to send 1,666,667 datagrams. Six readers inspected more of the traffic on the second pass. Both versions missed copies, both receivers lost packets and neither sender reached the target. Linux counted all 2,500,000,500 IP bytes per run. Differences in rates and completed work make CPU comparisons misleading here.

| Direction | IP Gbit/s before | IP Gbit/s after | Inspected before | Inspected after | Missing at receiver before | Missing at receiver after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Down | 6.479 | 6.633 | 64.92% | 88.55% | 559,338 | 674,150 |
| Up | 5.675 | 6.747 | 70.83% | 85.09% | 572,836 | 626,127 |

In separate runs with three readers, the monitor, controller and SQLite, all 360,000 packets arrived. Both builds recorded exactly 103,680,000 IP bytes with zero capture drops. After reconciliation, 98.59% and 98.62% of known RTP bytes retained the RTP label. The synthetic meter test also verified all directional totals and grants with every third service report absent. Its CPU time per poll rose from 18.071 to 18.649 ms. Single paired runs cannot establish whether small differences persist.

The measurements predate a Python wrapper fix that preserves timestamp ordering when two ports signal readiness and only one has a retired block. The compiled module stayed byte-identical. The corrected wrapper passed the local dual-port ordering test, a four-second gigabit download and the isolated three-reader worker test.

### Scope of the earlier prototype

The earlier prototype parsed packet descriptors and reused matching IPv4 envelope results. Python still validates new headers and processes transport evidence. Repeated LAN attachment observations can be combined, while portal requests and captured egress packets are still visited individually. That build copied a retired block before returning it to Linux. The reviewed build above holds one retired block per port while classifying.

In the prototype, CPU placement applied to the lab as a whole. The portal used indexed cycle totals for the Inbox and account balances. The reviewed build adds optional reader placement and transactional daily summaries. Pending items are still evaluated on each request.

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
