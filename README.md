# porkbun-tui

A terminal UI for managing DNS records on [Porkbun](https://porkbun.com). Pick a domain from your account, browse its records, and add, edit, or delete any record type the Porkbun dashboard supports.

```
 porkbun-tui  example.com
┌ example.com — 3 records ─────────────────────────────────────────────┐
│Type    Host        Answer                    TTL     Prio   Notes    │
│▶ A     @           203.0.113.10              600                   │
│  CNAME www         example.com               600            web     │
│  MX    @           mail.example.com          600     10             │
└──────────────────────────────────────────────────────────────────────┘
3 records
↑↓ move · a add · e edit · d delete · r refresh · Esc back · q quit
```

## Features

- Domain picker with filtering, API-access status, and expiry dates.
- Full record list per domain, with host names shown relative to the zone.
- Record detail view that wraps and scrolls long values such as TXT and DKIM records.
- Add, edit, and delete records without leaving the terminal.
- All 16 record types accepted by the Porkbun API: `A`, `AAAA`, `CNAME`, `ALIAS`, `TXT`, `MX`, `NS`, `SRV`, `CAA`, `TLSA`, `SSHFP`, `HTTPS`, `SVCB`, `DS`, `SMIMEA`, `OPENPGPKEY`.
- Per-type answer validation before anything is sent.
- Priority field appears only for `MX` and `SRV`.
- API warnings (Cloudflare proxy, externally managed domains) are shown in the status line.
- Credentials stay in a local config file and are sent only to the Porkbun API.

## Install

Requires Rust 1.88 or newer.

```sh
cargo build --release
# binary at target/release/porkbun-tui
```

Or install it into `~/.cargo/bin`:

```sh
cargo install --path .
```

## Configure

Create an API key at <https://porkbun.com/account/api>. The key needs at least the `read` and `dns` permissions. Make sure the domains you want to manage are opted in to API access (there is an **Opt In All Domains** switch on the API settings page).

Create `~/.config/porkbun-tui/config.toml` (or `$XDG_CONFIG_HOME/porkbun-tui/config.toml`):

```toml
api_key = "pk1_your_public_key"
secret_key = "sk1_your_secret_key"
```

Protect it:

```sh
chmod 600 ~/.config/porkbun-tui/config.toml
```

Optional settings:

```toml
# Point at a sandbox or mock server. Defaults to the real API.
base_url = "https://api.porkbun.com/api/json/v3"

# Pre-filled TTL for new records. Defaults to 600.
default_ttl = 600

# HTTP timeout in seconds. Defaults to 20.
timeout_secs = 20
```

Use a different file with `--config`:

```sh
porkbun-tui --config ./porkbun.toml
```

Environment overrides are also supported: `PORKBUN_API_KEY`, `PORKBUN_SECRET_KEY`, `PORKBUN_API_BASE`, and `PORKBUN_TUI_CONFIG`.

## Use

```sh
porkbun-tui
```

### Domains

| Key | Action |
| --- | --- |
| `↑` / `↓`, `j` / `k` | Move |
| `Enter` | Open the selected domain |
| `/` | Filter domains |
| `r` | Refresh |
| `Esc` | Clear the filter |
| `?` | Help |
| `q` | Quit |

Domains that are not opted in to API access are marked `no` and cannot be opened.

### Records

| Key | Action |
| --- | --- |
| `↑` / `↓`, `j` / `k` | Move |
| `Enter` | Open the record detail view |
| `a` | Add a record |
| `e` | Edit the selected record |
| `d` | Delete the selected record |
| `r` | Refresh |
| `Esc` | Back to domains |
| `q` | Quit |

### Record detail

`Enter` on a record opens a detail view with the full answer, notes, and record ID. Long values wrap and can be scrolled.

```
┌ Record detail — example.com ─────────────────────────────┐
│ Type      TXT                                            │
│ Host      _dmarc                                         │
│ TTL       600                                            │
│ Notes     DKIM key                                       │
│                                                          │
│ Answer                                                   │
│ v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A...    │
│ ...                                                      │
│ Record ID 12345                                          │
│                                                          │
│ ↑↓/PgUp/PgDn scroll · e edit · d delete · Esc close      │
└──────────────────────────────────────────────────────────┘
```

| Key | Action |
| --- | --- |
| `↑` / `↓`, `j` / `k` | Scroll one line |
| `PgUp` / `PgDn` | Scroll ten lines |
| `Home` / `End` | Jump to the start / end |
| `e` | Edit this record |
| `d` | Delete this record |
| `Enter`, `Esc`, `q` | Close the detail view |

### Record form

| Key | Action |
| --- | --- |
| `Tab` / `Shift-Tab`, `↑` / `↓` | Move between fields |
| `←` / `→` | Change record type (when the Type field is focused) |
| `Enter` | Save |
| `Esc` | Cancel |

The Host field is the subdomain only. Leave it blank or enter `@` for the apex; a fully-qualified name such as `www.example.com` is accepted and normalized to `www`.

## Answer formats

| Type | Answer |
| --- | --- |
| `A` | IPv4 address, e.g. `203.0.113.10` |
| `AAAA` | IPv6 address, e.g. `2001:db8::1` |
| `CNAME`, `ALIAS`, `NS`, `MX` | Hostname, e.g. `target.example.com` |
| `TXT` | Any text, e.g. `v=spf1 include:example.com ~all` |
| `SRV` | `weight port target`, e.g. `5 443 server.example.com` |
| `CAA` | `flags tag value`, e.g. `0 issue letsencrypt.org` |
| `TLSA`, `SMIMEA` | `usage selector matching-type certificate-data` |
| `SSHFP` | `algorithm fingerprint-type fingerprint` |
| `HTTPS`, `SVCB` | `priority target [params]`, e.g. `1 . alpn=h2,h3` |
| `DS` | `keytag algorithm digest-type digest` |
| `OPENPGPKEY` | Base64 public key |

`MX` and `SRV` also use the Priority field. TTL is in seconds; Porkbun raises values below your account minimum automatically.

## Notes

- If a domain is delegated to nameservers other than Porkbun's, or has Cloudflare proxy enabled, Porkbun still accepts DNS writes but they may not affect what resolves. The status line shows the API's warning when this happens.
- The API's `prio` field is only sent for `MX` and `SRV` records.
- Deleting a record asks for confirmation and cannot be undone.

## Development

```sh
cargo test
cargo clippy --all-targets
cargo fmt --check
```

The API client reads `base_url` from the config, so it can be pointed at a local mock server for integration testing.
