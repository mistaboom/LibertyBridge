# Architecture review of inspection and usage accounting

This review covers the changes from `794d678` through 0.27.0 and the following optimization pass. See the [appliance measurements](performance.md#architecture-review) for delivery, coverage and CPU costs.

## Keep billing independent of classification

The controller samples Linux forwarding counters and commits directional deltas. The monitor reads passive packet copies, classifies services and supplies device evidence. Packet readers hold no SQLite connection. A counter discrepancy is an accounting issue. A missing service label is an attribution issue.

- [Kernel meter](../libertybridge/kernel_meter.py) validates each attachment's direction totals against forwarding counters. The service savepoint lets it discard inconsistent estimates and record the same bytes as unclassified. A failed ledger write must stop checkpoint advancement.
- [Capture pool](../libertybridge/capture_pool.py) keeps reading during supervisor writes and merges complete reports. Both directions of a client stay on one reader. New registrations require fresh evidence. Switching patrols invalidates cached evidence.
- Quota enforcement still relies on fresh worker health. Independent billing does not turn off those access safeguards. The [worker lab](lab.md) checks enforcement, missing observations, restarts and recovery with disposable state.

## Bound the packet reader

The original native prototype copied a block and then copied individual frames. The current [reader](../native/packet_reader.c) borrows at most one retired block per port. Python releases both on exit, including callback failure. The merge preserves capture order and breaks timestamp ties by input order. The C implementation checks sizes before following offsets and uses memory barriers around borrowed data. It has no instruction-set extensions, host CPU numbers, service rules or database access.

A detector may inspect a frame only during its callback. Never retain a view or slice into a ring. Copy only bounded evidence needed beyond the callback, such as an incomplete handshake. This removes full frame and block copies from the native application path. Linux still copies packets into the capture rings. Slow callbacks can fill a ring, so inspect dropped copies under load.

- [Python decoding](../libertybridge/packet_decode.py) validates IP envelopes. Only a matching, validated fixed IPv4 envelope can be reused within the same block, port, direction, VLAN and UTC minute. A repeated non-portal ingress observation can add the same attachment only once. Every captured egress frame goes through the visitor.
- Add protocol detectors through [protocols](../libertybridge/protocols.py), with tests for header selection, unrelated packets, expiry and state resets. A detector that must see mismatches belongs in the recheck index. Changing a detector does not require C changes.
- The [portable implementation](../libertybridge/packet_ring.py) retains owned frame copies and provides the reference for differential tests. Exercise full and partial blocks, invalid descriptors, simultaneous ports, VLAN metadata, reset boundaries and callback errors when changing either implementation.

## Keep hardware choices outside application logic

Linux chooses scheduling by default. Optional [reader placement](../libertybridge/reader_placement.py) uses the allowed CPU set and discovered topology at startup. It affects only the new reader children and never increases their number. The [memory and scheduling settings](monitoring.md#tuning-packet-inspection) are independent. Reducing ring size saves memory at the cost of tolerance for scheduling delays.

[Release builds](updates.md#verify-the-release-build) compile one source for amd64 and arm64. The installer puts only the matching artifact on the import path. The Python fallback remains available for other architectures and source uploads. Emulation tests correctness. Measure throughput on the actual target CPU and adapters in isolation before commissioning.

## Cache stable inputs to the Inbox

The old summary query visited each eligible person's hourly rows on every request. [Daily summaries](../libertybridge/usage_totals.py) aggregate complete UTC days. Partial days read exact ledger ranges. Schema 24 backfills existing installations and updates affected summaries in the ledger transaction. This adds work on writes. Test migrations, replacements, moves, deletions, resets, large directional totals and rollbacks against the original readings.

The Inbox, directory and warning sweep share these sums. Current permissions, limits, reviews, settings and expiring alerts are evaluated for each request. No rendered badge or account data is shared across sessions. Enforcement continues to read the ledger. The shared badge and versioned public assets remain separate from page-specific controls. Browser checks cover administrator and crew views, mobile layouts and script-free actions.
