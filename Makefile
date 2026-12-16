# Darla: `make` sets up and starts everything; Docker is the only runtime it
# needs.  Rerun it after `git pull` to upgrade.  `make help` lists the rest.
#
#   make BROWSER_WORKERS=1    run one browser worker instead of 3 (small VMs)

COMPOSE ?= docker compose
PYTHON  ?= python3.12

.DEFAULT_GOAL := up
.PHONY: up docker down logs ps rules dev test help

up: docker .env rules/t4d ## Set up, build and start everything (also upgrades)
	$(COMPOSE) up -d --build $(if $(BROWSER_WORKERS),--scale worker-browser=$(BROWSER_WORKERS))
	@printf 'Waiting for the API'; i=0; \
	until curl -s -o /dev/null http://127.0.0.1:8000/api/v1/health; do \
		i=$$((i+1)); \
		[ $$i -lt 90 ] || { echo; echo "The API didn't start. See: $(COMPOSE) logs api" >&2; exit 1; }; \
		printf .; sleep 2; \
	done; echo
	@echo
	@echo "  Darla is running."
	@echo "    UI   http://localhost:5173"
	@echo "    API  http://localhost:8000/docs"
	@echo

down: ## Stop everything (your data is kept)
	$(COMPOSE) down

logs: ## Follow the logs of every service
	$(COMPOSE) logs -f --tail=50

ps: ## Show what is running
	$(COMPOSE) ps

rules: ## Fetch or update the community YARA rules
	bash scripts/update_yara_rules.sh
	@# Workers compile the rules once per process: restart to load the update.
	-@$(COMPOSE) restart worker-analysis >/dev/null 2>&1

dev: frontend/node_modules ## Run the UI with hot reload on :5173 (after `make`)
	-@$(COMPOSE) stop frontend
	cd frontend && npm run dev

test: .venv/bin/pytest frontend/node_modules ## Lint and test backend and frontend, as CI does
	.venv/bin/ruff check .
	.venv/bin/pytest -q
	cd frontend && npx eslint . && npm run build

help: ## List these commands
	@grep -E '^[a-z]+:.*## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*## "} {printf "  make %-6s %s\n", $$1, $$2}'

# ── Pieces ──────────────────────────────────────────────────────────────

docker:
	@$(COMPOSE) version >/dev/null 2>&1 || { \
		echo "Darla needs Docker with Compose v2: https://docs.docker.com/get-docker/" >&2; \
		exit 1; }

# Local no-auth mode, with fresh random passwords for Postgres and RabbitMQ.
# Never overwritten.  The database volume keeps the password it was created
# with, so if you delete .env with data still in place, restore the old one
# (or wipe the data: `docker compose down -v`).
.env:
	@pw() { od -An -tx1 -N16 /dev/urandom | tr -d ' \n'; }; \
	sed -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$$(pw)/" \
	    -e "s/^RABBITMQ_PASS=.*/RABBITMQ_PASS=$$(pw)/" .env.example > $@
	@echo "Created .env (local no-auth mode, random database and broker passwords)"

# Fetched once; `make rules` updates them.  Optional: the pipeline runs
# without them, so a failed download doesn't stop the setup.
rules/t4d:
	@bash scripts/update_yara_rules.sh || \
		echo "Couldn't fetch the community YARA rules; Darla runs without them. Retry: make rules" >&2

frontend/node_modules: frontend/package-lock.json
	cd frontend && npm ci --no-audit --no-fund
	@touch $@

.venv/bin/pytest:
	$(PYTHON) -m venv .venv
	.venv/bin/pip install -e ".[dev,tlsh,yara]"
