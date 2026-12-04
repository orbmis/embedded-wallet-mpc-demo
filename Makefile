.PHONY: setup up down nuke bootstrap dev test e2e logs

# Prefer Colima's socket if Docker Desktop's default socket is unresponsive.
_COLIMA_SOCK := $(HOME)/.colima/shielded-dusd/docker.sock
_DOCKER_SOCK  := /var/run/docker.sock
ifeq ($(wildcard $(_COLIMA_SOCK)),)
  # Colima socket not present — use system default
else
  export DOCKER_HOST := unix://$(HOME)/.colima/shielded-dusd/docker.sock
endif

COMPOSE := docker compose \
  -f infra/compose.mpc.yml \
  --env-file .env.mpc

# Locate the highest nvm-managed Node ≥22 and prepend its bin/ to PATH.
_NODE22_BIN := $(shell ls -d $(HOME)/.nvm/versions/node/v2[2-9]*/bin 2>/dev/null | sort -V | tail -1)
ifneq ($(_NODE22_BIN),)
  export PATH := $(_NODE22_BIN):$(PATH)
endif

# ── setup ─────────────────────────────────────────────────────────────────────
setup: .env.mpc
	@echo "setup: done"

.env.mpc:
	bash scripts/gen-secrets.sh .env.mpc

# ── up ────────────────────────────────────────────────────────────────────────
up: .env.mpc
	$(COMPOSE) up -d --build postgres auth_service mpc-server
	@echo "Waiting for health checks..."
	@timeout 120 bash -c 'until curl -sf http://localhost:7052/health >/dev/null; do sleep 2; done' && echo "auth_service: ok"
	@timeout 120 bash -c 'until curl -sf http://localhost:7055/health >/dev/null; do sleep 2; done' && echo "mpc-server: ok"

# ── down ──────────────────────────────────────────────────────────────────────
down:
	$(COMPOSE) down

# ── nuke ──────────────────────────────────────────────────────────────────────
nuke:
	@echo "WARNING: this will destroy all postgres data. Press Ctrl-C to cancel, Enter to continue."
	@read _
	$(COMPOSE) down -v

# ── bootstrap ─────────────────────────────────────────────────────────────────
bootstrap:
	@node --version | grep -qE 'v2[2-9]\.' || (echo "bootstrap requires Node ≥22; install via: nvm install 22" >&2; exit 1)
	pnpm --dir web install 2>/dev/null || true
	npx tsx scripts/bootstrap-mpc.ts

# ── dev ───────────────────────────────────────────────────────────────────────
dev:
	@lsof -ti:7060 | xargs kill 2>/dev/null || true
	pnpm --dir web dev

# ── test ──────────────────────────────────────────────────────────────────────
test:
	pnpm --dir web test

# ── e2e ───────────────────────────────────────────────────────────────────────
e2e:
	pnpm --dir web exec playwright test

# ── logs ──────────────────────────────────────────────────────────────────────
logs:
	$(COMPOSE) logs -f
