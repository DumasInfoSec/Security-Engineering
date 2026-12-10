# ES|QL queries

Elastic ES|QL hunting and triage queries, split by platform like the KQL queries. The current set covers IIS worker-process (w3wp.exe) child-process triage and two IIS flaws Microsoft patched on 8 December 2026:

- **NemesIIS (CVE-2026-142748):** pre-auth RCE in classic ASP.NET on .NET Framework under IIS. In CISA KEV and under mass exploitation.
- **IIS2Bleed / iis2bleed (CVE-2026-145705):** HTTP.sys HTTP/2 and HTTP/3 multi-range over-read that can leak a cached web.config, including its machineKey.

## Data sources

| Source | Data streams |
|---|---|
| Elastic Defend | `logs-endpoint.events.process-*`, `.file-*`, `.network-*`, `.registry-*` |
| Defender XDR (M365 Defender integration) | `logs-m365_defender.event-*` |
| IIS integration | `logs-iis.access-*` |
| Network Packet Capture | `logs-network_traffic.http-*`, `.tls-*`, `.flow-*`, `.dns-*` |
| System integration (optional) | `logs-system.application-*`, `logs-system.system-*` |

Endpoint queries read Elastic Defend and Defender XDR in the same `FROM`. The `data_stream.dataset` column shows which sensor reported each row. Packet capture decodes only cleartext HTTP/1.x, so it is used only for plain-HTTP requests, TLS ALPN exposure, flows and DNS.

## Using the queries

- Lines marked `// EDIT` need your values: host names, app pool names and server IPs.
- `?_tstart` and `?_tend` take the Kibana time picker range. Set it to about ±15 minutes around the alert.
- Run each query once with `| LIMIT 10` first. If a field isn't mapped in any index named in the `FROM`, ES|QL returns an unknown-column error; remove that field and run the query again.
- The IOC lists (IPs, domains, hashes) are as published on 10 December 2026. Refresh them before running.

## Queries in `queries/windows/`

| File | Purpose |
|---|---|
| `iis_nemesiis_iis2bleed_host_sweep.esql` | **Start here.** Enter host names; returns every NemesIIS / IIS2Bleed indicator per host, ranked critical to context |
| `w3wp_children_alert_window.esql` | Children of one app pool in the alert window |
| `w3wp_children_baseline_30d.esql` | 30-day baseline of one app pool's children, rarest first |
| `w3wp_child_identity_check.esql` | Children that ran as something other than `IIS APPPOOL\<pool>` |
| `w3wp_file_writes_alert_window.esql` | Script, config and binary files written by w3wp.exe |
| `w3wp_shell_lolbin_children_hunt.esql` | Shell and LOLBin children of any app pool |
| `w3wp_new_public_egress.esql` | Public IPs w3wp.exe started talking to after 8 Dec 2026 |
| `iis_requests_alert_window.esql` | IIS requests to a host in the alert window |
| `iis_new_script_pages_7d.esql` | Script pages first requested in the last 7 days |
| `cleartext_http_to_host_pcap.esql` | Cleartext HTTP to a server from packet capture |
| `nemesiis_exploit_requests_iis.esql` | Scored NemesIIS request patterns in IIS logs |
| `nemesiis_exploit_requests_pcap.esql` | The same scoring for cleartext packet capture |
| `nemesiis_execution_markers.esql` | PoC markers, loader output, canaries, encoded PowerShell |
| `nemesiis_machinekey_credential_theft.esql` | machineKey, config and secret harvesting |
| `nemesiis_persistence_payloads.esql` | WinComponent persistence, side-loads, dropped payloads |
| `nemesiis_run_key_persistence.esql` | Run-key persistence from Defend registry events |
| `nemesiis_webshell_drops.esql` | Web shells and staging files written by IIS |
| `nemesiis_first_vb_compile_per_pool.esql` | App pools that started compiling VB after 8 Dec 2026 |
| `nemesiis_ioc_network.esql` | Connections to reported infrastructure |
| `nemesiis_ioc_command_lines.esql` | Reported domains, URLs and IPs in command lines |
| `nemesiis_ioc_hashes.esql` | Reported SHA-256 hashes |
| `nemesiis_ioc_dns.esql` | DNS lookups of reported domains |
| `iis2bleed_shortname_probe_then_206.esql` | 8.3 short-name 404 probe followed by 206 from the same client |
| `iis2bleed_shortname_recon.esql` | Short-name recon across all sites |
| `iis2bleed_partial_content_bursts.esql` | 206 bursts on small static files |
| `iis2bleed_h2_exposure_pcap.esql` | Servers that negotiate HTTP/2 (exposure) |
| `iis2bleed_httpsys_protocol_changes.esql` | HTTP/2 and HTTP/3 setting changes in HTTP.sys |
| `iis2bleed_viewstate_failures.esql` | ASP.NET event 1316 ViewState verification failures |
| `iis2bleed_httpsys_bugchecks.esql` | Repeated 0x3B bugchecks |

## Remediation notes

- Patch, then restart. The NemesIIS fix is a .NET Framework update and IIS2Bleed is in the Windows cumulative update.
- Rotate machineKeys on any server that had an execution hit (NemesIIS can read auto-generated keys) or a probe-then-206 hit with an explicit key in web.config (IIS2Bleed). Patching does not invalidate leaked keys.
- If activity went beyond discovery commands (web shell, dropped binary, persistence, SYSTEM), rebuild from a known-good image.

## References

- [Huntress: Exploitation of NemesIIS](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Field Effect: Mass exploitation of NemesIIS](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748)
- [Equixly: iis2bleed (CVE-2026-145705)](https://equixly.com/blog/2026/12/08/iis2bleed-cve-2026-145705-how-an-http-sys-crash-became-rce-on-iis/)
- [Threadlinqs: IIS2Bleed (TL-2026-7757)](https://intel.threadlinqs.com/threat/TL-2026-7757)

These queries have not been validated against production data. Tune them for your environment before using them as alerts.
