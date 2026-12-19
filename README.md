# Aether Network Control

[Michael Systems](https://mickpro.net/en/) · [Product page](https://mickpro.net/en/software/aether-network-control/) · [Русский](README.ru.md) · [The story](https://mickpro.net/en/journal/router-said-connected/)

Which program is using the network? Can the router still reach a DNS server? Aether Network Control puts per-process traffic, DNS checks and Windows Firewall controls in one small Windows 11 x64 tray application. Native C++17, Win32 and GDI+. MIT license.

![Dashboard with demo counters](screenshots/en-0.png)

*0.2.0 pre-release. Images show the shared interface in the offline test renderer with synthetic readings. Fonts may differ on Windows.*

## Get started

Extract the ZIP. Check the executable against SHA256SUMS.txt. Windows requests administrator approval for kernel event tracing and firewall controls. The public preview is unsigned. On first use it observes traffic locally. Automatic probes and automatic blocking are off.

Open **Settings → Language** for Russian or English. The choice is saved immediately. Hover over Michael Systems to preview the address. A click opens the language-specific home page in your default browser. The link has no tracking parameters.

![Settings](screenshots/en-4.png)

- **Overview** shows current transfer rates, 100 recent samples and estimated monthly Windows traffic.
- **Network Diagnostics** checks your router, an optional ISP hop and an external address via ICMP. It sends DNS A queries for ya.ru over UDP 53 to configured targets and public resolvers (AdGuard, Cloudflare and Yandex). Tests use the current route. DNS redirection and VPNs may affect results. Edit IPv4 addresses in Settings. Blank router and extra DNS fields use adapter detection. A blank ISP hop is skipped.
- **Traffic Inspector** groups inbound, outbound and local bytes by executable path for the current day. Click a row for its last observed address, alerts and outbound control.
- **Windows Control** manages persistent outbound blocks for executables or individual services (Windows Update, Delivery Optimization, BITS and DiagTrack). A rule covers all profiles, including LAN. Blocking services can delay security updates. Keep monitoring enabled without blocking until you understand the traffic.
- **Settings** also controls tray startup, notifications, spike threshold (0.25/1/5/10 MB/s) and probe interval (30/60/120/300 seconds). The default spike threshold is 1 MB/s of combined external traffic per process. Repeated spikes for the same path are suppressed for five minutes.

Click the reporting period to cycle between today, 7 days and 30 days, then choose Markdown or JSON. Use 1–5 for tabs, F5 to check now and Ctrl+Q to exit. Closing the window hides it in the tray. Use `--tray` or `--show` when launching manually. No startup task is installed.

## Data and limits

The app sees TCP and UDP events while running. Counters are estimates. VPN traffic may be counted twice or attributed to a tunnel. Short-lived processes may be unknown. LAN classification uses address ranges. The Windows estimate includes System, executables under the Windows directory and the Defender program data directory. It cannot identify telemetry inside every shared service.

500 MB means 500,000,000 bytes received and sent per calendar month. The optional action adds outbound blocks for wuauserv and DoSvc at the threshold. Other services continue. This cannot enforce a precise cap. Rules survive exit and month rollover.

Daily records in `%LOCALAPPDATA%\AetherNetworkControl` are kept for 35 calendar days. Reports can expose local paths and IP addresses. Review them before sharing. The app does not upload logs. The optional probes contact the specified network targets.

## Update or remove

Exit via the tray. Back up your old executable and data directory, then replace the EXE. Existing 0.1.0 targets are retained and the previous Russian interface is respected. The TCP receive classification fix only affects new events. Historical totals cannot be reconstructed.

Before uninstalling, use **Windows Control → Remove all Aether blocks**. If the app is unavailable, exit it and use `wf.msc` to review and remove only your outbound rules starting with `Aether NC | `. Then remove the app and its data directory.

See [build and verification](TEST_REPORT.md).
