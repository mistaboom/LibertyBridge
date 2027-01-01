# Architecture review of inspection and usage accounting

This review covers packet inspection and accounting improvements since `794d678`. See the [capacity tests](performance.md) for delivery, coverage and CPU costs.

## Keep billing independent of classification

The controller samples Linux forwarding counters and commits directional deltas. The monitor reads passive packet copies, classifies services and supplies device evidence. Packet readers hold no SQLite connection. A counter discrepancy is an accounting issue. A missing service label is an attribution issue.

- [Kernel meter](../libertybridge/kernel_meter.py) validates each attachment's direction totals against forwarding counters. The service savepoint lets it discard inconsistent estimates and record the same bytes as unclassified. A failed ledger write must stop checkpoint advancement.
- [Capture pool](../libertybridge/capture_pool.py) keeps reading during supervisor writes and merges complete reports. Both directions of a client stay on one reader. A delayed LAN copy cannot confirm an attachment before its registration or refresh an expired portal hint. The reader compares the capture age against monotonic registration and patrol boundaries, so a wall clock correction cannot suppress new evidence until the prior time returns.
- Quota enforcement still relies on fresh worker health. Independent billing does not turn off those access safeguards. The [worker lab](lab.md) checks enforcement, missing observations, restarts and recovery with disposable state.

## Bound the packet reader

The original native prototype copied a block and then copied individual frames. The current [reader](../native/packet_reader.c) borrows at most one retired block per port. Python releases both on exit, including callback failure. The merge preserves capture order and breaks timestamp ties by input order. The C implementation checks sizes before following offsets and uses memory barriers around borrowed data. It has no instruction-set extensions, host CPU numbers, service rules or database access.

Before waiting on a socket, the reader checks the ownership word at each ring cursor. After an overrun the socket can be quiet while retired blocks are still waiting. On the first check of a poll or a stale socket notification, the reader also looks across gaps and rechecks earlier slots before advancing. It never reads packet data from a kernel-owned block. A waiting supervisor can still interrupt the backlog between blocks. Loss counters remain cumulative.

On a two-port bridge, LAN ingress supplies device and portal evidence. The forwarded copy on the other port supplies upload inspection. After fanout starts, a capable native reader asks Linux to copy just the first 160 bytes of eligible IPv4 ingress frames. This fits Ethernet and maximum-length IPv4 and TCP headers. Inline VLAN tags and IPv6 keep full copies. A VLAN stripped by the NIC still has its tag in metadata. The filter runs on the passive socket and always requests full outbound frames.

The reader accepts a shorter copy only on the opted-in LAN ring, for the expected packet types, EtherType and exact prefix length. Header reuse also checks the original frame length. Python validates the IP length against that original length and bounds all access by the captured bytes. A failed filter installation, an older module, the portable implementation and single-port observers all retain full copies. A new consumer that needs ingress payloads must revisit that contract.

With one ready port, the reader visits records in capture order. With two, it checks each block for backwards timestamps and merges ordered blocks in a single pass. An inversion in either block triggers a full sort using the original capture index to break ties. The seconds value can be shared by adjacent records. Nanoseconds, VLAN metadata and minute transitions still belong to each record.

A detector may inspect a frame only during its callback. Never retain a view or slice into a ring. Copy only bounded evidence needed beyond the callback, such as an incomplete handshake. This removes full frame and block copies from the native application path. Linux still copies packets into the capture rings. Slow callbacks can fill a ring, so inspect dropped copies under load.

- [Python decoding](../libertybridge/packet_decode.py) validates IP envelopes. The native reader can reuse a validated IPv4 header without options or a fixed IPv6 header followed directly by TCP or UDP. IPv6 extension headers, fragments and neighbor discovery always go through decoding. Reuse stays within one block, port, direction, VLAN and UTC minute. Each port and direction keeps 16 slots per scan so interleaved clients can reuse a decode. Every hit requires a full match of the relevant header fields. A collision triggers a fresh decode. Each minute transition and the end of each scan release all slots. A repeated non-portal ingress observation can add the same attachment only once. Every captured egress frame goes through the visitor.
- Add protocol detectors through [protocols](../libertybridge/protocols.py), with tests for header selection, unrelated packets, expiry and state resets. A detector that must see mismatches belongs in the recheck index. Changing a detector does not require C changes.
- The [portable implementation](../libertybridge/packet_ring.py) retains owned frame copies and provides the reference for differential tests. Exercise full and partial blocks, invalid descriptors, simultaneous ports, VLAN metadata, reset boundaries and callback errors when changing either implementation.

## Reuse evidence without skipping inspection

[Datagram evidence](../libertybridge/datagram_evidence.py) updates a single sequence in place until a second source, protocol or direction needs the bounded queue. Each datagram still undergoes the same sequence, wrap, duplicate and restart checks. [DNS hints](../libertybridge/dns_hints.py) resolve the service and site independently for each device and peer. A new paired answer invalidates both results immediately. The first lookup at an expiry boundary recalculates them from the remaining answers. Every matched packet contributes its own byte count.

### Update an identification rule

- For a service that changes its domains, update the [service catalog](../libertybridge/classify.py) and test the new names and unrelated lookalikes. Preserve existing label keys for historical totals. For routing changes, refresh the [offline provider data](../tools/update_providers.py). A network owner alone cannot establish which app sent the traffic.
- For a new UDP signature, register its module in the [protocol list](../libertybridge/protocols.py). A module can omit `FIRST_BYTES` to inspect every candidate. If it supplies a narrower index, test every accepted first byte, any port exceptions and resets on unrelated headers. The dispatcher forwards the current packet's first payload byte even when its IP envelope repeats.
- Exercise the same address and device before, during and after a unique DNS binding. [Observer tests](../tests/test_observe.py) cover conflicting replies within one poll. [Reader tests](../tests/test_packet_native.py) compare the native and Python paths. Check both service totals and total bytes, including fallback labels. Apply catalog and snapshot changes through a normal software update.

## Keep hardware choices outside application logic

Linux chooses scheduling by default. Optional [reader placement](../libertybridge/reader_placement.py) uses the allowed CPU set and discovered topology at startup. It affects only the new reader children and never increases their number. The [memory and scheduling settings](monitoring.md#tuning-packet-inspection) are independent. Reducing ring size saves memory at the cost of tolerance for scheduling delays.

[Release builds](updates.md#verify-the-release-build) compile one source for amd64 and arm64. The installer puts only the matching artifact on the import path. The Python fallback remains available for other architectures and source uploads. Emulation tests correctness. Measure throughput on the actual target CPU and adapters in isolation before commissioning.

## Cache stable inputs to the Inbox

The old summary query visited each eligible person's hourly rows on every request. [Daily summaries](../libertybridge/usage_totals.py) aggregate complete UTC days. Partial days read exact ledger ranges. Schema 24 backfills existing installations and updates affected summaries in the ledger transaction. This adds work on writes. Test migrations, replacements, moves, deletions, resets, large directional totals and rollbacks against the original readings.

The Inbox, directory and warning sweep share these sums. Current permissions, limits, reviews, settings and expiring alerts are evaluated for each request. No rendered badge or account data is shared across sessions. Enforcement continues to read the ledger. The shared badge and versioned public assets remain separate from page-specific controls. Browser checks cover administrator and crew views, mobile layouts and script-free actions.

A portal permission check loads the daily reset schedule for the verified account only. A controller sweep still shares one query across all limited accounts. Rapid usage warnings filter the minute window before grouping when few people have changed. A full sweep, a large update or an exhausted SQLite parameter budget can use the original range scan.
