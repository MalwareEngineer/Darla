# Darla

Automated phishing kit analysis. Submit a URL, an email (EML) or an archive,
and Darla downloads, extracts, deobfuscates, renders and scans the kit end to
end: it extracts IOCs, follows redirect chains, fetches external JS
infrastructure and correlates threat actors across campaigns.

## Quick start

You need Docker (with Compose v2), git and make.

```bash
git clone https://github.com/MalwareEngineer/Darla.git && cd Darla && make
```

Then open **http://localhost:5173**.

`make` does the whole setup:

1. Creates `.env` for local single-user use (no login), with random database
   and broker passwords.
2. Fetches the community [t4d YARA rules](https://github.com/t4d/PhishingKit-Yara-Rules)
   into `rules/t4d/`.
3. Builds and starts every service, the web UI included, and applies the
   database migrations.
4. Waits for the API, then prints where everything is.

The first run takes a while, because the browser worker image is about
2 GB. Later runs take seconds. Run `make` again after `git pull` to upgrade.

Without make (on Windows, say), run `cp .env.example .env` and then
`docker compose up -d --build`. That does the same apart from the YARA rules.

| Command | What it does |
|---------|--------------|
| `make` | Set up, build and start everything (also upgrades) |
| `make down` | Stop everything (your data is kept) |
| `make logs` | Follow the logs of every service |
| `make ps` | Show what is running |
| `make rules` | Fetch or update the community YARA rules |
| `make dev` | Run the UI with hot reload on `:5173` |
| `make test` | Lint and test backend and frontend, as CI does |

The browser worker runs 3 replicas at 0.6–0.9 GB each. On a laptop or a
small Docker VM, run one: `make BROWSER_WORKERS=1`.

## Using Darla

**Web UI** at http://localhost:5173 covers kit triage, investigation trees,
indicator search, and campaigns and actors.

**API** at http://localhost:8000/api/v1. Interactive docs for every endpoint
are at http://localhost:8000/docs.

```bash
# Investigate a URL (crawls the whole redirect chain)
curl -X POST http://localhost:8000/api/v1/investigations \
  -H "Content-Type: application/json" \
  -d '{"url": "https://suspicious-site.example/login"}'

# Upload an email or kit (EML, ZIP, RAR, HTML); /kits/upload/bulk takes up to 50
curl -X POST http://localhost:8000/api/v1/kits/upload -F "file=@phish.eml"
```

**CLI**, already installed in the API container:

```bash
docker compose exec api darla submit https://suspicious-site.example/login
docker compose exec api darla kits list --status analyzed
docker compose exec api darla iocs search "example.com"
docker compose exec api darla --help
```

To submit local files (`darla submit phish.eml`), install the CLI on the host
with `pip install -e .` (Python 3.12). It talks to
`http://localhost:8000/api/v1`; set `DARLA_API_URL` to use another API.

## Configuration

Settings live in `.env` and all use the `PK_` prefix. The full list is in
[`src/darla/config.py`](src/darla/config.py). Run `make` after changing them.

| Setting | Default | Purpose |
|---------|---------|---------|
| `PK_MAX_KIT_SIZE_MB` | `50` | Largest kit downloaded or accepted |
| `PK_CHAIN_MAX_DEPTH` | `5` | How deep redirect and link chains are crawled |
| `PK_EXTERNAL_JS_FETCH_ENABLED` | `true` | Fetch `<script src>` targets referenced by kits |
| `PK_BROWSER_EGRESS_PROXY` | unset | `socks5://egress-proxy:1080` sends browser renders through the egress guard |
| `PK_EGRESS_ALLOW_CIDRS` | `[]` | Private networks fetches may reach, such as a lab hosting test kits |
| `PK_HONEY_EMAIL` | unset | Honey address typed into lure email gates, so renders reach the credential page |
| `PK_LOG_LEVEL` | `INFO` | API log level |

- **Authentication.** By default Darla runs in community / no-auth mode for
  one local user. It publishes everything on `127.0.0.1` only, and the API
  refuses to start otherwise. To serve a team behind an identity provider
  (Microsoft Entra, Okta, Auth0, Keycloak, Authelia, Pocket-ID or any OIDC
  provider), see [docs/auth/](docs/auth/README.md).
- **YARA rules.** Put your own `.yar` files anywhere under `rules/`, which is
  mounted read-only into the workers, then run `make rules` to load them.
  YARA scanning is optional; the pipeline runs without rules.
- **Private config.** `python3 scripts/setup_private.py` writes starter
  user-agent and CertStream lists to `private/` for you to customize.
  Built-in defaults apply when they are absent.
- **Production.** Keep everything organization-specific out of this
  repository. Monitored domains and victim CSVs go to `darla-admin` at
  runtime, credentials to a secrets manager, and IaC to a private deployment
  repository. See [CONTRIBUTING.md](CONTRIBUTING.md).

## How it works

```
  browser ──► frontend (nginx) :5173 ──/api──► api (FastAPI) :8000
                                                  │
                    PostgreSQL ◄──────────────────┼──────────────► Redis
                                                  ▼
                                          RabbitMQ (Celery)
                                                  │
          ┌──────────────────┬───────────────────┼──────────────────┐
  worker-downloads    worker-analysis     worker-browser       worker-beat
```

| Service | Role |
|---------|------|
| `frontend` | Web UI: the built React app on nginx, which proxies `/api` to the API |
| `api` | FastAPI REST API |
| `worker-downloads` | Kit downloads (2 processes) |
| `worker-analysis` | Analysis pipeline (4 processes) |
| `worker-browser` | Camoufox stealth browser for JS-heavy and Cloudflare-protected pages (3 replicas) |
| `worker-beat` | Scheduled jobs and stuck-kit recovery |
| `egress-proxy` | SOCKS5 egress guard for the browser worker (opt-in, `PK_BROWSER_EGRESS_PROXY`) |
| `postgres`, `redis`, `rabbitmq` | Database, cache and result backend, message broker (RabbitMQ UI at `:15672`) |
| `migrate`, `volume-init` | One-shot jobs at startup: apply database migrations; give the kit volumes to the runtime user |

Kits live in the `downloads` and `extracted` volumes. The API, the workers
and the egress proxy run as the unprivileged user `darla` (UID 10001), and
the UI as nginx's unprivileged user. The workers unpack, deobfuscate and
detonate hostile kits, so a parser or browser exploit lands without root.

### Analysis pipeline

Each submitted kit runs through a Celery chain:

```
download → hash → extract → parse_eml → deobfuscate → decrypt_html →
fetch_external_js → yara_scan → extract_iocs → decode_qr → similarity →
correlate_actors → auto_assign_campaign → crawl_chain → finalize
```

| Step | What it does |
|------|--------------|
| **download** | Fetch the URL with redirect tracking, or store the uploaded file |
| **hash** | SHA256, MD5, SHA1 and TLSH |
| **extract** | ZIP, RAR, TAR and GZ, with path traversal protection |
| **parse_eml** | URLs, attachments and nested emails from EML files |
| **deobfuscate** | PHP `eval(base64_decode(...))`, HTML entity encoding, JS XOR+base64+eval chains |
| **decrypt_html** | AES-GCM encrypted phishing pages (device code kits) |
| **fetch_external_js** | Follow `<script src>` to external JS, with CDN filtering and SSRF prevention |
| **yara_scan** | t4d and custom rules on downloads, extracted files and fetched JS |
| **extract_iocs** | C2 URLs, emails, Telegram bots, SMTP credentials, crypto wallets, domains, IPs, phone numbers |
| **decode_qr** | QR codes in images (quishing) |
| **similarity** | TLSH fuzzy hashing to find related kit variants |
| **correlate_actors** | Threat actors from high-confidence IOCs |
| **auto_assign_campaign** | Group kits by shared actors and TLSH similarity |
| **crawl_chain** | Follow redirects, email links and QR targets as child kits, rendering JS-heavy pages in the browser |

Child kits run through the same pipeline, so one submission becomes an
investigation tree:

```
EML (root kit)
└── nested_attachment.eml
    └── obfuscated_loader.html
        └── page.html (browser render)
            └── _external_js/u1i2k.js (fetched)
```

## Development

- **UI:** `make dev` serves the frontend with hot reload on `:5173`, in
  place of the UI container, against the API in Docker. It needs Node
  20.19+ or 22.12+.
- **Backend:** the code is baked into the images, so after editing it, run
  `make` to rebuild and restart. Only changed images rebuild.
- **Tests:** `make test` runs what CI runs. The first run creates `.venv`
  with Python 3.12, which matches the images and CI (`yara-python` has no
  wheels for newer versions on every platform).
- **Running a service on the host:** stop its container
  (`docker compose stop api`), then start it from `.venv`, for example
  `uvicorn darla.main:app --reload --port 8000`. The `PK_*` URLs in `.env`
  already point at the published ports on localhost.

[CONTRIBUTING.md](CONTRIBUTING.md) covers what may be committed, the code
layout, and how to add a pipeline step, an IOC pattern or a migration.

## Troubleshooting

- **Something isn't working.** `make ps` shows each service's state, and
  `make logs` (or `docker compose logs api`) shows why. If the API refuses
  to start, the auth guardrail message names the setting to fix.
- **Health checks.** `curl http://localhost:8000/api/v1/health/detail` reports
  the database and Redis. The bare `/api/v1/health` returns **503 by design**
  in no-auth mode, so load balancers never route traffic to a container
  running without authentication.
- **Upgrading from root-run containers.** Older versions ran every container
  as root. Run `make down` before your first `make`, so no root-run container
  writes files while `volume-init` hands the volumes to `darla`.
- **Unreadable `rules/` or `private/` files.** These are bind-mounted, and
  `darla` must be able to read them. The default modes (`755` directories,
  `644` files) work. On Linux, a file restricted to your own user (`600`)
  can be handed over with `sudo chown -R 10001:10001 private/`.

## License

MIT
