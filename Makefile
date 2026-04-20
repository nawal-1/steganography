# Stegomalware Detection Toolkit — developer workflow
# Author: Nawal Ebnetaib Mohammed (COMP1682)

COMPOSE ?= docker compose
SERVICE ?= app
PY      ?= .venv/bin/python
PIP     ?= .venv/bin/pip

.PHONY: help build up down logs test benchmark shell clean venv local

help:
	@echo "Targets:"
	@echo "  build      Build the Docker image"
	@echo "  up         Start the container on :8000 (detached)"
	@echo "  down       Stop the container"
	@echo "  logs       Tail container logs"
	@echo "  shell      Exec /bin/sh inside the running container"
	@echo "  test       Run the pytest suite inside the container"
	@echo "  benchmark  Run the full benchmark against datasets/"
	@echo "  clean      Remove the container + dangling images + pytest caches"
	@echo "  venv       Create a local Python 3.11 venv and install pinned deps"
	@echo "  local      Run uvicorn locally on :8765 using the venv"

build:
	$(COMPOSE) build

up:
	$(COMPOSE) up -d
	@echo "App up at http://localhost:8000"

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f --tail=200 $(SERVICE)

shell:
	$(COMPOSE) exec $(SERVICE) sh

test:
	$(COMPOSE) run --rm $(SERVICE) python -m pytest backend/tests -v

benchmark:
	$(COMPOSE) run --rm $(SERVICE) python scripts/run_benchmark.py

clean:
	$(COMPOSE) down -v --remove-orphans || true
	docker image prune -f
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	rm -rf .pytest_cache

# --- local dev without Docker -----------------------------------------------

venv:
	python3.11 -m venv .venv
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt

local:
	$(PY) -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8765
