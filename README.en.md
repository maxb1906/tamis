# Tamis

[Français](README.md) · **English**

[![CI](https://github.com/maxb1906/tamis/actions/workflows/ci.yml/badge.svg)](https://github.com/maxb1906/tamis/actions/workflows/ci.yml)
[![Licence: GPL-3.0](https://img.shields.io/badge/licence-GPL--3.0-blue.svg)](LICENSE)

> **[Casse](https://github.com/maxb1906/casse) suite** — troubleshooting suite — printing, peripherals, displays, connectivity, traffic, hardware, slowness (formerly in Géomètre). Driven by the `casse.exe` console (“Network” (Casse) and “Incident” (Établi) profiles); still usable on its own. Common suite contract: [socle v2](https://github.com/maxb1906/socle/blob/main/CONTRACT.md).

A **lightweight** sniffer and local protocol analyser for **Windows**. Tamis listens on a network interface and keeps only the metadata useful for troubleshooting and security. It answers one question: *"What is this machine saying on the network, and what is wrong?"*

It is not Wireshark: no full dissection tree, no payload storage. It is a dashboard in a single executable, with a native GUI (WebView2), a CLI, and text exports.

## ⚖️ Legal notice

Only listen to networks you administer or are explicitly authorised to monitor. In Belgium, intercepting third-party communications is punishable under article 314bis of the Criminal Code. Tamis **only observes**: it blocks nothing, injects nothing and keeps **no payload** by default. Promiscuous mode is off by default; enabling it shows this notice once per session.

## What Tamis detects

| Detector | Signal | Severity |
|---|---|---|
| **Cleartext DNS** | Outgoing UDP/TCP 53 queries, resolver in use, NXDOMAIN rate. DoT (853) and DoH (known public resolvers) are reported as good practice. | Info / Low |
| **Obsolete TLS** | ClientHello or ServerHello with SSL 3, TLS 1.0 or 1.1 (real version read from `supported_versions`), weak suites (RC4, 3DES, NULL, EXPORT). Process, SNI, server IP, JA4 fingerprint. | High |
| **Suspicious ARP** | IP↔MAC change (gateway first) against the system ARP table, a MAC claiming several IPs, bursts of unsolicited replies, repeated gratuitous ARP. VRRP/HSRP recognised. | Critical for the gateway |
| **LLMNR / NBT-NS / mDNS** | Queries sent by the host (to harden, see [Aplomb](https://github.com/maxb1906/aplomb) SYS-004/SYS-005) and third-party answers to `wpad`, to names unknown to DNS, or to many names: Responder signature. | Medium / Critical |
| **Hostile IPv6** | Unexpected router advertisements, DHCPv6 server on an IPv4-only network, server naming itself as DNS: mitm6 signature. | Critical |
| **Noisy broadcasts** | Rate per source and protocol (SSDP, mDNS, NetBIOS, DHCP, ARP…), top talkers. | Info |
| **Per-process topology** | Flow (5-tuple) → PID → exe, publisher, service → domain/SNI → bytes. | — |

Each alert carries its evidence (decoded fields), a one-sentence explanation and a remediation hint. The packets that triggered it can be decoded field by field in the GUI.

## Getting started

1. Download `tamis.exe` (amd64 or arm64) from the Releases.
2. Run it: Windows asks for elevation (UAC), required for capture.
3. Pick the interface, the backend and, if needed, promiscuous mode, then **Start**.

### Capture backends

| Backend | Layer 2 (ARP, NDP) | Requirement |
|---|---|---|
| **Npcap** | ✅ | [Npcap](https://npcap.com) installed (not redistributable without an OEM licence) |
| **PktMon (ETW)** | ✅ | Windows 10 2004+ / Server 2022, no third-party driver |
| **Raw socket** | ❌ (IP only, ARP detector disabled) | none |

In automatic mode Tamis uses Npcap if installed, otherwise PktMon, otherwise the raw socket. The active backend is always shown.

### Command line

The same binary is also a CLI:

```
tamis capture -i Ethernet --duration 5m --report report.html --ndjson events.ndjson
tamis capture --source pktmon --pcap-alerts evidence.pcapng --anonymize
tamis read capture.pcapng --local-ip 192.168.1.50 --gateway 192.168.1.1=66:77:88:99:aa:bb --ipv6 none
tamis interfaces
```

Outputs: **NDJSON** events (SIEM, `jq`), standalone **HTML report**, **pcapng** of alert packets only (open it in Wireshark). `--anonymize` hashes third-party IP and MAC addresses.

## Development

Go without cgo, Wails v2 + Svelte/Vite, GPL-3.0. Decoding, flows, detectors and sinks are portable and tested on Linux by replaying the `testdata/pcap` corpus. Windows code lives in `_windows.go` files.

```
make test        # tests (including attack scenario replays)
make fuzz        # one fuzz test per decoder
make bench       # pipeline throughput
make corpus      # regenerates testdata/pcap
make gui         # wails build -platform windows/amd64,windows/arm64
```

## Licence

GPL-3.0. See [LICENSE](LICENSE).

## Suite mode (Géomètre console)

`tamis suite info --json` and `tamis suite run --profile <id> --out <folder> --data <folder>` implement the [suite contract v1](https://github.com/maxb1906/socle/blob/main/CONTRACT.md): no window, NDJSON events on stdout, native reports and `result.json` in `--out`, exit codes 0 to 4. This is how the [Géomètre](https://github.com/maxb1906/geometre) console drives the tool, locally or remotely. Conformance is checked in CI with the socle kit.
