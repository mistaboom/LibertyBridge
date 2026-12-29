# Maintaining service estimates

The [service catalog](../libertybridge/classify.py) ships with the application. The same suffixes work for visible TLS server names, HTTP hosts and paired DNS answers. A match identifies the service contacted. Downloads, embedded content and background sync can all contribute, even when someone never opened the app. A relay label only identifies the relay.

## Adding a service

1. Check the provider's network documentation. Pick a dedicated hostname or a domain the service controls. For a shared CDN, use only the specific host documented for that service. For example, [Epic lists a dedicated download host](https://www.epicgames.com/help/c-36624475/c-35761596/which-domains-need-to-be-whitelisted-to-reach-the-epic-servers-a15422130) on Akamai. Other Akamai customers must stay separate.
2. Add the lowercase ASCII suffix to `_CATALOG` under the existing service key where possible. Use a new key for a distinct service. Keep previous keys and labels available to read historical totals. Match whole labels, with the most specific suffix taking precedence. A shared delivery network can have a separate `net_` estimate in `_DELIVERY`.
3. Add a positive example, a lookalike and a sibling on shared hosting to [the catalog tests](../tests/test_service_catalog.py). Use synthetic data. Run `python3 -B -m unittest discover -s tests -q` before release.

The service catalog is independent of the [policy lists](domain-sources.md). It needs no online lookups or appliance subscriptions. Review entries when providers change download hosts. Broader labels such as Microsoft downloads cover more than one possible product.

## Protocol estimates

The classifier combines catalog evidence across all services. `with_protocol` keeps an app intact or combines a delivery network with a recognized protocol. `estimate` fills gaps from the offline network table and the IP protocol field. A row such as `net_aws__quic` uses the same accounting and export path as earlier `net_aws` rows. The suffix provides detail within the network group. `unknown_tcp` and `unknown_udp` still count as unclassified. Keep these keys stable. Never build keys from a hostname, port or address.

The [protocol checks](../libertybridge/protocols.py) inspect bounded, visible fields. QUIC checks use the public Initial header layouts for [version 1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.2) and [version 2](https://www.rfc-editor.org/rfc/rfc9369.html#section-3.2). Other checks include the [STUN header](https://www.rfc-editor.org/rfc/rfc8489.html#section-5), [NTP packet fields](https://www.rfc-editor.org/rfc/rfc5905.html#section-7.3) and [SSH identification string](https://www.rfc-editor.org/rfc/rfc4253.html#section-4.2). Keep protocol labels separate from service and provider names. Include incomplete messages, lookalikes, expiry and conflicting evidence when testing a new detector.

### Adding a datagram detector

Register a module in `protocols._DATAGRAM` with fixed `LABELS`, short network suffixes in `SHORT` and a `detect(flow, frame, start, end, server, down, now)` function. Return a registered protocol key on a match and `None` otherwise. Place specific framing checks ahead of estimates. Test overlap with the other detectors, including TURN channels whose first byte can resemble OpenVPN.

[Datagram evidence](../libertybridge/datagram_evidence.py) separates devices, endpoints and ports. For counter-based detection, `flow.advance` tracks a stream identifier in one direction and requires three distinct advancing values. Only the same run can relabel its own provisional bytes during a poll. The cache holds at most 4,096 flows and 16 streams per flow, with a 60-second flow idle limit. Keep detector state bounded and discard it on patrol changes. Never save packet bodies.

- [Tunnel checks](../libertybridge/tunnels.py) cover [WireGuard](https://www.wireguard.com/protocol/), [IKE](https://www.rfc-editor.org/rfc/rfc7296.html#section-3.1), [UDP encapsulation of ESP](https://www.rfc-editor.org/rfc/rfc3948.html#section-2) and the [OpenVPN data channel](https://build.openvpn.net/doxygen/group__data__crypto.html) when a packet ID is visible.
- [Media checks](../libertybridge/media.py) support direct and [TURN-relayed](https://www.rfc-editor.org/rfc/rfc8656.html#section-12) [RTP and RTCP](https://www.rfc-editor.org/rfc/rfc3550.html), public SRTCP indices in [standard](https://www.rfc-editor.org/rfc/rfc3711.html#section-3.4) and [AEAD](https://www.rfc-editor.org/rfc/rfc7714.html#section-9.2) layouts, and [DTLS records](https://www.rfc-editor.org/rfc/rfc6347.html#section-4.1).
- [Midstream QUIC](../libertybridge/short_quic.py) requires bidirectional packets, varied flags and lengths, and a repeated prefix in the possible connection ID position. [Midstream TLS](../libertybridge/tls_records.py) requires two consecutive record headers when the first starts at a segment boundary. For large unaligned segments, the tracker checks at most the first 2 KiB for one header candidate. That record must span segments and correctly predict two more headers. Keep both estimates distinct from handshake evidence.

## Refreshing network estimates

The [bundled address table](../libertybridge/provider_data.py) uses the [IPtoASN combined IPv4 and IPv6 feed](https://iptoasn.com/) under PDDL 1.0. Each `net_` entry identifies a network that announced a destination address at snapshot time. Hosting providers, CDNs and residential networks can serve many unrelated customers. A transfer to a Starlink address, for instance, says nothing about which application the customer used. Missing ranges stay unmapped.

Review autonomous system numbers and holder names in [the generator](../tools/update_providers.py) on a development machine. Run `python3 -B -m tools.update_providers` to fetch and rebuild, or add `--source path/to/ip2asn-combined.tsv.gz` to reproduce a saved snapshot offline. Compare the generated source date, checksum and network labels, then run `python3 -B -m unittest discover -s tests -p test_providers.py`. Investigate changed owners and missing origins before replacing the bundled table. The appliance makes no per-destination requests.

## Reference examples

- [Apple network requirements](https://support.apple.com/en-us/101555) distinguish software updates, store content and iCloud Private Relay. [Android network requirements](https://support.google.com/work/android/answer/10513641) include shared Google download hosts.
- [Windows endpoints](https://learn.microsoft.com/en-us/windows/privacy/windows-11-endpoints-non-enterprise-editions) and [Delivery Optimization](https://learn.microsoft.com/en-us/windows/deployment/do/delivery-optimization-configure) explain shared update and Store delivery.
- The [OneDrive](https://learn.microsoft.com/en-us/sharepoint/required-urls-and-ports), [Dropbox](https://help.dropbox.com/security/official-domains) and [Box](https://support.box.com/hc/en-us/articles/360043696434-Configuring-A-Firewall-For-Box-Applications-and-Services) references include separate file transfer domains. [Steam](https://help.steampowered.com/en/faqs/view/2ea8-4d75-da21-31eb) and [Docker](https://docs.docker.com/desktop/enterprise/allow-list/) also publish their content hosts.
- Netify's public domain references help check dedicated media hosts for [Netflix](https://www.netify.ai/resources/applications/netflix), [Amazon Video](https://www.netify.ai/resources/applications/amazon-prime), [Hulu](https://www.netify.ai/resources/applications/hulu), [TikTok](https://www.netify.ai/resources/applications/tiktok), [YouTube](https://www.netify.ai/resources/applications/youtube) and [Spotify](https://www.netify.ai/resources/domains/spotifycdn.com). Shared media hosts remain separate from individual apps.
