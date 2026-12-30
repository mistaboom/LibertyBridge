# Policy catalog and automatic updates

LibertyBridge tests a visible hostname against local copies of the lists in each [enabled policy](operations.md#policy-alerts). It returns the listed registrable name, matching policy names and list labels. A lookup or handshake can be caused by an ad, prefetch, redirect or background process. It does not establish what anyone viewed or intended. Treat every result as a lead for human review. This classifier has no access to forwarding rules, account status or usage limits.

## Automatic updates

On a commissioned appliance, `deploy/enable-monitor.sh` starts `libertybridge-catalog.timer` and requests an initial refresh. Every day between 10:25 and 10:55 UTC the timer checks the age of the last successful online build. It downloads again after about seven days, or on the next daily check after a failure. A missed check runs after boot. **Administration → Settings → Policy alerts** shows counts, the latest build time and the source. An imported copy is eligible immediately. Normal operation needs no list editing, credentials or subscription.

The **Check lists** and **Save policy** actions queue new custom sources through `libertybridge-catalog.path`. The portal writes only public list addresses and preview expiry information to `/var/lib/libertybridge-policy-requests/feeds.json`. Unsaved previews expire after one day. The commissioned worker checks for changes independently of the weekly refresh. A standalone preview installation can save policies and use manual lists and the packaged fallback. Remote lists need the worker.

Use a direct public HTTPS address on port 443 for each custom list. Credentials, query strings, fragments, IP literals and redirects are rejected. The downloader checks all resolved addresses and connects to a public address while verifying the certificate for the requested hostname. It accepts plain domains, hosts entries and simple rules such as `||example.org^`. It skips unsupported entries such as URL paths, browser-specific filters and exceptions. Use the policy’s **Exceptions** field for exclusions. Check the source’s terms and its supported domain count before relying on it.

Custom lists use the appliance’s installed public suffix data. A source may contain up to 1,250,000 eligible domains. The combined custom cache supports up to 4,000,000 entries including previews. Empty lists, a drop below 70% of the prior count or an increase above both twice the prior size and 100 additional domains cause the worker to keep the last good copy. Individual failed sources retry independently. A missing list contributes no votes and never lowers a saved threshold.

The restricted `libertybridge-catalog` account fetches two plain domain lists each from [ShadowWhisperer](https://github.com/ShadowWhisperer/BlockLists) and [HaGeZi](https://github.com/hagezi/dns-blocklists), plus the [Public Suffix List](https://publicsuffix.org/list/). The appliance requires DNS and outbound TCP 443 to `raw.githubusercontent.com` and `publicsuffix.org`. Its own management address and MAC must be permitted by the upstream gateway. Weekly transfer size varies. The updater requests gzip compression, verifies HTTPS certificates, refuses redirects and limits each feed to 32 MiB compressed and decompressed. Requests are identical regardless of crew activity. It has no access to the application database or signing material.

The updater checks each category against the packaged count (70–400%) and, after the first refresh, the previous count (85–150%). A damaged, implausibly small or unusually large feed can delay a refresh. New data is checked, flushed and atomically installed as a binary index at `/var/lib/libertybridge-catalog/catalog.bin`. The same worker publishes a separate sorted digest index for each list in that directory. The monitor checks for replacements every minute. New connections use the refreshed indexes. Until individual source data is available, an unchanged pair requiring two votes can use its previous combined catalog or the packaged snapshot. Neither combined copy provides individual list totals or an Any count. Updates never change filtering mode, rewrite past transfers, update application code or install router rules.

If the status stays overdue, check upstream access and the timer. Feed format or availability changes may eventually require an application update. To check service state and trigger an immediate retry when due, run the following on the appliance.

```sh
systemctl list-timers libertybridge-catalog.timer
sudo systemctl start libertybridge-catalog.service
sudo journalctl -u libertybridge-catalog.service -n 10 --no-pager
```

[HaGeZi's license](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) is GPL-3.0. The live index is generated for local use. It stays outside the source tree, database backups and patrol exports. The repository packages only the separate fallback below.

## How names qualify

- Each list votes once per eligible name. **Any list** needs one vote, **All lists** requires every vote, and **At least** requires the selected number. An exception overrides all votes for that policy. The Adult and Gambling defaults require both sources. Online builds use ShadowWhisperer and HaGeZi. The packaged fallback uses ShadowWhisperer and [The Block List Project](https://github.com/blocklistproject/Lists). These compilations can share upstream sources. Agreement reduces noise but cannot establish independent corroboration.
- Separate policies can overlap. The older combined fallback omits conflicting classifications. All lists reject malformed names, IP literals, wildcard rules, public suffixes, private hosting suffixes and selected shared services. Use the [Public Suffix List](https://publicsuffix.org/list/) during generation only. Unsupported suffixes and exceptions can cause missed matches.
- Match the listed name or a child at a complete DNS label boundary. There are no keyword, substring, address-range or URL-path rules. The classifier does not resolve the supplied name, visit sites, parse content or keep a history.
- The packaged index contains sorted 96-bit SHA-256 prefixes and a category byte. Build-time collisions abort generation. Digests reduce size, and anyone with the source lists can reproduce them. They do not provide confidentiality or eliminate the possibility of a false match.

## Packaged fallback and notices

The December 29, 2026 UTC build includes 199,620 adult and 9,548 gambling entries. ShadowWhisperer's source dates were December 21 and 18. The Block List Project's source dates were July 18 and 6. The latter project was archived in October 2026. Scheduled builds do not rely on this archived source. The public suffix data was dated December 23. Source checksums, counts and the build date are in [policy_data.py](../libertybridge/policy_data.py).

[ShadowWhisperer](https://github.com/ShadowWhisperer/BlockLists/blob/master/LICENSE) and [The Block List Project](https://github.com/blocklistproject/Lists/blob/main/LICENSE) publish repository-level Unlicense notices. The Block List Project's individual files also specify MIT. The generated module includes the MIT permission and warranty notice. The [Mozilla Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat) is used under [MPL 2.0](https://www.mozilla.org/en-US/MPL/2.0/). Its source is not bundled.

## Rebuild the packaged fallback on a development machine

Run `python3 -B -m tools.update_policy_domains` and review the changes, then run `python3 -B -m unittest discover -s tests -p test_policy_domains.py`. The [updater](../tools/update_policy_domains.py) reads only its five fixed HTTPS sources. It never requests any listed site. For a reproducible offline build, supply `--sources PATH --date YYYY-MM-DD` with original feed files named `sw_a`, `sw_g`, `bl_a`, `bl_g` and `psl`. Check their SHA-256 values against the packaged metadata.
