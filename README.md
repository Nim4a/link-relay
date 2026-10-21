# link-relay

Cloudflare Worker that **aggregates multiple proxy subscription links into one** and applies **bulk edits** to every config — all from a single URL.

> یک ورکر کلاودفلر برای تجمیع چند لینک سابسکریپشن در یک لینک واحد + ویرایش دسته‌جمعی کانفیگ‌ها.

## Features

- 📥 Merge N subscription links (URLs) into one output subscription
- 🗑️ Automatic dedup of identical configs
- ✏️ **Bulk-edit every config:**
  - `address` — override server address (e.g. clean IP / CDN domain)
  - `port` — override port
  - `sni` / `host` / `path` / `alpn` — override TLS & transport params
  - `fp` — fingerprint (`chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `random`)
  - `allowInsecure` — `true` / `false`
  - `remarkPrefix` — prefix all config names
- 🔍 **Filtering:** `include` / `exclude` (by name), `protocols` whitelist (e.g. `vless,vmess,trojan,ss`)
- 🔢 `sort` (name asc/desc), `limit`, `number` (auto-number names `1. 2. 3.`)
- 📤 Output as `base64` (default) or `raw` plaintext
- 🖥️ Modern light UI at `/` that builds the final link live as you type
- 🔐 Optional `TOKEN` env var to protect the feed endpoint

Supported protocols: **vmess** (both base64-JSON and URI-style), **vless**, **trojan**, **ss** (SIP002 + legacy).

<p align="center">
  <img src="docs/ui.png" alt="link-relay UI: input subscriptions, bulk-edit fields, filters and the generated link" width="840">
</p>

> The UI ships in Persian; every parameter below is the same one you can set by URL.

## How it works

```
 client ──GET /feed?src=A,B&fp=chrome&limit=50──►  Worker
                                                    │
                       fetch A, B in parallel ──────┤
                                                    ▼
                                          parse (vmess / vless /
                                          trojan / ss)
                                                    │
                                        dedupe + filter + sort
                                                    │
                                     bulk-edit every config
                                     (address, sni, fp, ...)
                                                    │
                                                    ▼
                                    base64 or raw ──► client
```

The Worker is stateless: it fetches, transforms and returns on every request. Nothing is stored.

## Deploy

```bash
npm i -g wrangler   # or use npx
wrangler deploy
```

Set both env vars (or use `wrangler login`):

```bash
export CLOUDFLARE_API_TOKEN=xxx
export CLOUDFLARE_ACCOUNT_ID=xxx
npx wrangler deploy
```

Optional — protect the feed:

```toml
# wrangler.toml
[vars]
TOKEN = "some-secret"
```

## Usage

Open `https://<your-worker>.workers.dev/` for the UI, or construct the URL directly:

```
/feed?src=<sub-url-1>,<sub-url-2>&fp=chrome&allowInsecure=true&limit=50
```

| Param | Example | Meaning |
|---|---|---|
| `src` | `https://a.com/sub1,https://b.com/sub2` | source subscription links (comma or newline separated) |
| `address` | `104.16.0.1` | override server address for all configs |
| `port` | `443` | override port |
| `sni` / `host` / `path` / `alpn` | `example.com` | override TLS/transport params |
| `fp` | `chrome` | fingerprint |
| `allowInsecure` | `true` | skip TLS cert validation |
| `remarkPrefix` | `[Relay] ` | prefix config names |
| `include` / `exclude` | `🇩🇪` / `expire` | filter by name (comma separated words) |
| `protocols` | `vless,vmess` | protocol whitelist |
| `sort` | `name` / `name-desc` | sort by name |
| `limit` | `100` | max configs |
| `number` | `true` | number names 1. 2. 3. |
| `format` | `base64` / `raw` | output encoding (default base64) |
| `token` | `...` | required only if `TOKEN` var is set |

## Notes

- The worker never stores anything — it fetches, transforms, and returns on each request.
- Ping/speed testing of configs is client-side only (not possible from a Worker).
- Malformed source configs are passed through unedited rather than dropped.

## License

MIT
