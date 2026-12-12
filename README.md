# DnsLens

Unified AdGuard Home and Pi-hole (v6 & v5) DNS cockpit for the [Omarchy](https://omarchy.org) desktop shell.

![DnsLens preview](preview.png)

## Features

- **Live Telemetry, 24h Sparkline & Guarded Pause (`Overview` tab):** Shows queries today, blocked count, blocked ratio, average latency / blocklist size, a 24-hour query & blocked-volume bar sparkline (AdGuard Home & Pi-hole v6), and live protection state with action-bound 2-click **Pause 5m / 15m / 30m** and **Resume** controls (plus an optional `readOnlyMode` setting that hides and refuses all mutating calls).
- **Searchable Query Log & 2-Click Allow/Block (`Query Log` tab):** Filter live DNS queries by domain, client, or type (`All` / `Blocked` / `Allowed`), and allowlist blocked hostnames or block allowed hostnames directly with exact-hostname-only rules and action-bound 2-click confirmation across AdGuard Home, Pi-hole v6, and Pi-hole v5.
- **Top Lists (`Top Lists` tab):** Visual bar charts of Top Blocked Domains and Top Clients.
- **Bar Countdown Badge:** Compact status-tinted icon by default (turns amber and displays a live countdown badge automatically whenever protection is paused), or toggle the inline `Icon` / `Pill` switcher in the header to show the live blocked percentage in the bar.
- **Unified Multi-Provider Support:** Works with **AdGuard Home** (session cookie login), **Pi-hole v6** (`X-FTL-SID` session auth with clean logout), and **Pi-hole v5** (POST form auth).
- **7 built-in languages:** English, Danish, German, Spanish, French, Japanese, and Brazilian Portuguese.

## Security & Privacy

- **Strict HTTPS-only transport:** All connections require `https://` so passwords, session tokens, and API keys never traverse any LAN or VPN in cleartext.
- **Pre-request TOFU TLS certificate pinning:** Self-signed LAN certificates prompt you to verify and pin the SHA-256 leaf fingerprint, and DnsLens verifies the peer certificate before transmitting any login or session credentials.
- **Origin- & provider-bound credentials:** Saved credentials are never reused if the normalized `(scheme, host, port)` origin or server provider changes.
- **Private `0600` credential storage:** Credentials are passed to the helper strictly over `stdin` (never command-line arguments) and saved atomically (`mkstemp` + `fsync` + `os.replace`) in `~/.config/omarchy/dns-lens/config.json` with `0600` permissions, `O_NOFOLLOW | O_NONBLOCK`, owner-UID verification, permissive-file auto-remediation, and verified deletion.
- **No-redirect & wall-clock bounded HTTPS:** Redirects (`3xx`) are rejected, response bodies are capped at 512 KiB, and `read1()` chunk reads enforce strict monotonic wall-clock deadlines.
- **Bounded clipboard credential paste:** The setup drawer intercepts native paste shortcuts (`Ctrl+V`, `Shift+Insert`, middle-click) and provides a `Paste` button backed by a bounded helper (`wl-paste`, 512-byte cap, 1.5s wall-clock deadline, printable ASCII validation).
- **Action-bound 2-click confirmations:** Pause/Resume and Query Log Allow/Block confirmations are strictly bound to exact targets and actions, reject stale state flips, and clear automatically on live updates.

## Configuration

| Setting | Default | Description |
| --- | --- | --- |
| `barDisplay` | `icon` | `icon` (compact icon) or `pill` (blocked % or pause countdown). Also toggleable inside the panel header. |
| `refreshIntervalSec` | `20` | Telemetry poll interval in seconds (`10`–`300`). |
| `readOnlyMode` | `false` | Hide Pause/Resume and Query Log Allow/Block controls and refuse all mutating API calls. |

## Requirements

- `python3` (standard library only, no third-party packages)
- AdGuard Home, Pi-hole v6, or Pi-hole v5 reachable over HTTPS
- Optional: `wl-paste` (from `wl-clipboard`, for bounded clipboard credential paste) and `xdg-open` (for opening the server Web UI)

## Installation & Removal

Install from the Omarchy Plugin Marketplace (or clone into `~/.config/omarchy/plugins/io.github.yanntalhouarne.dns-lens` and add `io.github.yanntalhouarne.dns-lens` to your Omarchy bar):

```bash
omarchy plugin install io.github.yanntalhouarne.dns-lens
```

To remove DnsLens, uninstall via Omarchy and optionally remove `~/.config/omarchy/dns-lens/config.json`:

```bash
omarchy plugin remove io.github.yanntalhouarne.dns-lens
```

## License

MIT — see [LICENSE](LICENSE).
