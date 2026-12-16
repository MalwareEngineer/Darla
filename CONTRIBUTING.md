# Contributing to Darla

Thanks for helping. Darla is an anti-phishing research platform, so the
repository follows one rule above the others:

> **Code is public. Data and infrastructure are private.**

## What belongs in this repository

- Application code (`src/darla/`), the frontend, and Alembic migrations
- Generic / community YARA rules (`rules/*.yar`)
- Tests — with **fake** data only (`example.com`, `acme.test`, `a@x.com`)
- Default configuration (`.env.example`) with placeholder values
- Docs and install instructions

## What never belongs here

Anything specific to an organization running Darla stays in that
organization's own private deployment repository or secrets manager:

| Keep out of this repo | Why |
|---|---|
| `monitored_domains.yaml`, victim / HR CSV exports | Reveal who a deployment protects |
| Real victim email addresses — even base64-encoded inside a lure URL used as a test fixture | Personal data; also reveals the deployment's organization |
| Custom YARA rules with proprietary IOCs, `rules/user/` playground rules | May embed kit URLs or victim patterns |
| Tenant IDs, client IDs, object IDs, UPNs from a real IdP | Identity metadata |
| `.env` files, credentials, API keys, certificates | Secrets — use a secrets manager |
| Terraform / IaC, account IDs, hostnames, VPC layout | Infrastructure |

`.gitignore` covers the common file names, and CI runs
[gitleaks](https://github.com/gitleaks/gitleaks) on every push and pull
request — but neither catches personal data pasted into code, fixtures, or
commit messages. When you reproduce a real-world lure in a test, replace
the victim identity and the organization's domain with placeholders
**before** the first commit: once pushed to a public repository, it lives
in history.

## Development

See [README.md](README.md#development) for running Darla while you work on
it. Before opening a pull request:

```bash
make test
```

It runs what CI runs: `ruff check .`, `pytest`, and the frontend's ESLint
and production build. New API routes must declare an auth dependency —
`tests/test_auth/test_route_coverage.py` fails on any ungated route. Auth
and identity design lives in [docs/auth/](docs/auth/README.md).

### Code map

```
src/darla/
├── api/              # FastAPI routes and dependencies
├── analysis/         # Core analysis logic
│   ├── deobfuscator.py   # PHP/HTML/JS deobfuscation
│   ├── extractor.py      # Archive extraction (ZIP/RAR/TAR)
│   ├── ioc_engine.py     # IOC extraction patterns and engine
│   ├── js_fetcher.py     # External JS fetching (<script src="...">)
│   └── patterns.py       # Regex patterns, benign domain lists, C2 keywords
├── models/           # SQLAlchemy ORM models
├── schemas/          # Pydantic request/response schemas
├── services/         # Business logic layer
├── tasks/            # Celery task definitions
│   ├── analysis.py       # The analysis pipeline
│   ├── chain.py          # Redirect chain crawling, EML parsing, QR decode
│   ├── download.py       # Kit download + browser fallback
│   └── recovery.py       # Stuck-kit recovery
├── utils/            # HTTP client, helpers
├── main.py           # FastAPI app factory
├── celery_app.py     # Celery app initialization
├── config.py         # pydantic-settings (PK_ env prefix)
├── database.py       # Async SQLAlchemy engine + session
└── cli.py            # Typer CLI
frontend/             # React + Vite + Tailwind UI (served by nginx in Docker)
```

### Adding a pipeline step

1. Add a Celery task in `src/darla/tasks/analysis.py`
2. Add it to the chain in `_post_download_steps()`
3. If it needs a new `AnalysisType`, add the enum value and create a migration
4. Use `upsert_analysis_result()` for DB writes (handles dedup on reanalysis)
5. Return `{**prev_result, "your_key": value}` to pass data through the chain

### Adding IOC patterns

1. Add the regex to `src/darla/analysis/patterns.py`
2. Add extraction logic in `src/darla/analysis/ioc_engine.py` (`_extract_urls()` or a new method)
3. Use an existing `IndicatorType`, or add one with a migration

### Migrations

The `migrate` service applies pending migrations every time the stack
starts (`make`), so there is no manual upgrade step. To create one after a
model change:

```bash
# Writes into the image's alembic/versions/, which the unprivileged runtime
# user cannot, hence root.  Copy the new file out with `docker compose cp`.
docker compose exec --user root api alembic revision --autogenerate -m "description"

# Current revision
docker compose exec api alembic current
```

CI applies every migration to an empty database and fails if the models
and migrations disagree (`alembic check`).
