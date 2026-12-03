# porkbun-tui

[![CI](https://github.com/jershbytes/porky-tui/actions/workflows/ci.yml/badge.svg)](https://github.com/jershbytes/porky-tui/actions/workflows/ci.yml)

A terminal UI for managing DNS records on [Porkbun](https://porkbun.com). Pick a domain from your account, browse its records, and add, edit, or delete any record type the Porkbun dashboard supports.

Source: <https://github.com/jershbytes/porky-tui>

```
 porkbun-tui  example.com
┌ example.com — 3 records ─────────────────────────────────────────────┐
│Type    Host        Answer                    TTL     Prio   Notes    │
│▶ A     @           203.0.113.10              600                   │
│  CNAME www         example.com               600            web     │
│  MX    @           mail.example.com          600     10             │
└──────────────────────────────────────────────────────────────────────┘
3 records
↑↓ move · Enter detail · a add · e edit · d delete · n dnssec · r refresh · Esc back · q quit
```

## Features

- Domain picker with filtering, API-access status, and expiry dates.
- Full record list per domain, with host names shown relative to the zone.
- Record detail view that wraps and scrolls long values such as TXT and DKIM records.
- Add, edit, and delete records without leaving the terminal.
- DNSSEC DS record management: list, add, and delete records at the registry.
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

### Arch Linux

A `-git` PKGBUILD (`porkbun-tui-git`) lives in `packaging/`. It builds the latest `main` and installs `/usr/bin/porkbun-tui`:

```sh
cd packaging
makepkg -si
```

After pulling new changes, rebuild with:

```sh
cd packaging
makepkg -si --cleanbuild
```

## Configure

Create an API key at <https://porkbun.com/account/api>. The key needs at least the `read` and `dns` permissions; DNSSEC create/delete also needs the `domains` permission. Make sure the domains you want to manage are opted in to API access (there is an **Opt In All Domains** switch on the API settings page).

Create `~/.config/porkbun-tui/config.toml` (or `$XDG_CONFIG_HOME/porkbun-tui/config.toml`):

```toml
api_key = "pk1_your_public_key"
secret_key = "sk1_your_secret_key"
```

A copy of the sample is in [`config.example.toml`](config.example.toml). Protect the real file:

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
| `n` | Open DNSSEC management |
| `r` | Refresh |
| `?` | Help |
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

### DNSSEC

Press `n` on the records screen to manage DS records at the registry.

| Key | Action |
| --- | --- |
| `a` | Add a DS record |
| `d` | Delete the selected record |
| `r` | Refresh |
| `?` | Help |
| `Esc` | Back to records |
| `q` | Quit |

The add form takes the four required fields: **Key Tag**, **Algorithm**, **Digest Type**, and **Digest**. Algorithm `8` (RSA/SHA-256) or `13` (ECDSA/SHA-256) with digest type `2` (SHA-256) is accepted by the widest range of registries. The digest must be hexadecimal with an even number of characters.

DNSSEC create/delete requires the `domains` permission on the API key. Deleting asks for confirmation because most registries delete all records matching the key data, not only the selected key tag.

### Record form

| Key | Action |
| --- | --- |
| `Tab` / `Shift-Tab`, `↑` / `↓` | Move between fields |
| `←` / `→` | Change record type (when the Type field is focused) |
| `Enter` / `Ctrl-S` | Save |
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
- DNSSEC records live at the registry, not in the zone. Creating or deleting one requires the `domains` scope, and the registry may delete all records matching the key data.
- Deleting a DNS record or DNSSEC record asks for confirmation and cannot be undone.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

GitHub Actions runs the same checks plus a release build on every push and pull request. The API client reads `base_url` from the config, so it can be pointed at a local mock server for integration testing.

## Credits

Maintained by [JershBytes](https://github.com/jershbytes). Built with assistance from **omp**, an AI coding assistant.

## License

MIT — see [LICENSE](LICENSE).
