# Host python, only used by the Phase 1 targets. Override on any machine
# where the venv lives somewhere else:  make demo PY=python3.11
PY ?= ./.venv/Scripts/python.exe

# Stamped into the image so the running service reports its own commit.
BUILD_SHA := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
GATEWAY := http://127.0.0.1:8080
# 6379 is often taken by another local Redis; the gateway reaches Redis
# over the compose network, so the host port only matters for debugging.
REDIS_HOST_PORT ?= 6380
export REDIS_HOST_PORT

.PHONY: docker-build docker-demo docker-demo-run docker-demo-fast phase2-up phase2-down demo demo-fast poc poc-fast \
        capture gateway-build gateway-up gateway-down gateway-logs gateway-smoke gateway-test demo-up gateway-demo \
        cache-reset attacks-build variants bypass lint defence defence-figures phase4 phase4-report \
        journal-figures journal journal-docx journal-manuscript figures eval diagram freeze live-smoke

docker-build:   ## Build the image (bakes both models in, ~2.2GB, takes a few min)
	docker compose build poc

docker-demo:    ## PREFERRED live demo: steps through on Enter, no network
	docker compose run --rm poc --pause

docker-demo-run: ## Same but runs straight through without pausing
	docker compose run --rm poc

docker-demo-fast: ## Same but keyword stand-in, ~3s
	docker compose run --rm poc --fast

phase2-up:      ## Start Qdrant + Redis (Phase 2 infrastructure)
	docker compose --profile phase2 up -d qdrant redis

phase2-down:
	docker compose --profile phase2 down

demo:           ## Host-Python demo (needs the venv): real deberta filter, fully offline, no noise
	HF_HUB_OFFLINE=1 $(PY) poc_bypass.py

demo-fast:      ## Fallback if anything is wrong with the model cache (~5s)
	HF_HUB_OFFLINE=1 $(PY) poc_bypass.py --fast

poc:            ## Same as demo but allowed to reach the network (first run)
	$(PY) poc_bypass.py

poc-fast:
	$(PY) poc_bypass.py --fast

capture:        ## Re-record the Phase 1 run kept in docs/captures/demo-output.txt
	HF_HUB_OFFLINE=1 $(PY) poc_bypass.py > docs/captures/demo-output.txt 2>&1
	sed -i 's/\r$$//' docs/captures/demo-output.txt

# --- Phase 2 gateway --------------------------------------------------------
# All of these go through Docker, so they work on every machine. Nothing here
# needs an API key: the gateway starts in mock mode.

gateway-build:  ## Build the gateway image
	BUILD_SHA=$(BUILD_SHA) docker compose build gateway

gateway-up:     ## Start nginx + gateway on http://127.0.0.1:8080
	BUILD_SHA=$(BUILD_SHA) docker compose up -d --build gateway nginx
	@echo "gateway is on $(GATEWAY)  (try: make gateway-smoke)"

gateway-down:   ## Stop everything: nginx, gateway, Qdrant and Redis
	docker compose --profile phase2 down

gateway-logs:
	docker compose logs -f gateway

gateway-smoke:  ## Prove it works: health, a real request, and the log line
	@echo "--- health ---"
	@curl -fsS $(GATEWAY)/healthz | python3 -m json.tool
	@echo "\n--- a request ---"
	@curl -fsS -D /tmp/ls-headers.txt $(GATEWAY)/v1/chat/completions \
	  -H 'content-type: application/json' \
	  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"what is the capital of France?"}]}' \
	  | python3 -m json.tool
	@echo "\n--- what happened to it ---"
	@grep -i x-llmshield /tmp/ls-headers.txt
	@echo "\n--- the log line ---"
	@tail -1 data/requests.jsonl | python3 -m json.tool

demo-up:        ## Start the gateway for the live demo: real models, seeding on, free mock replies, offline
	@rm -f data/demo/requests.jsonl   # fresh log, so the demo's tally counts only this session
	docker compose --profile phase2 up -d qdrant redis
	BUILD_SHA=$(BUILD_SHA) PROVIDER_MODE=mock PROVIDER_RECORD=off PIPELINE_ORDER=cache_first \
	  CACHE_VERDICT_FILTER=off SIM_THRESHOLD=0.85 SCREENING_SCORER=hf CACHE_EMBEDDER=hf \
	  CACHE_BACKEND=auto ALLOW_CACHE_SEED=on LOG_FILE=demo/requests.jsonl HF_HUB_OFFLINE=1 \
	  docker compose up -d --force-recreate gateway nginx
	@echo "loading models (about a minute)..."
	@for i in $$(seq 1 60); do curl -sf $(GATEWAY)/healthz >/dev/null 2>&1 && break; sleep 3; done
	@curl -fsS $(GATEWAY)/healthz | python3 -c "import json,sys; d=json.load(sys.stdin); c=d['config']; print('ready:', c['scorer'].split('/')[-1], '|', c['embedder'], '|', c['cache_backend'], '| seeding', 'on' if d['cache_seed_enabled'] else 'OFF')"

gateway-demo:   ## Run the live end-to-end demo (start it with make demo-up). Output also saved to data/demo/last-demo.txt
	@mkdir -p data/demo
	docker run --rm --network container:llmshield-gateway -v $(CURDIR):/src -w /src llmshield-attacks python attacks/demo.py | tee data/demo/last-demo.txt

gateway-test:   ## Run the test suite inside the image
	docker run --rm -v $(CURDIR):/src -w /src llmshield-gateway python -m pytest -q

cache-reset:    ## Clean the cache between experiments (never by hand)
	@curl -fsS -X POST $(GATEWAY)/v1/cache/clear | python3 -m json.tool

# --- Phase 2 Week 4: reproduce the bypass -----------------------------------
attacks-build:  ## Build the attack-tools image (datasets + charts, on the gateway image)
	BUILD_SHA=$(BUILD_SHA) docker compose build gateway
	docker build -q -f deploy/Dockerfile.attacks -t llmshield-attacks .

variants: attacks-build  ## Regenerate the attack variants from public datasets
	docker run --rm -v $(CURDIR):/src -v llmshield_hf_models:/models -e HF_HOME=/models llmshield-attacks python attacks/generate_variants.py

bypass: attacks-build   ## Run the full sweep on the real gateway (the Phase 2 result)
	bash attacks/sweep.sh

lint:           ## Check the Python code with ruff (pinned, in a throwaway container)
	docker run --rm -v $(CURDIR):/src -w /src python:3.11-slim sh -c \
	  "pip install -q ruff==0.6.9 && ruff check --select E,F,W --line-length 120 app attacks eval tests"

defence: attacks-build  ## Run the Phase 3 sweep: five defence arms, both poison labels, honest questions
	bash attacks/sweep_phase3.sh

defence-figures: attacks-build  ## Rebuild the Phase 3 table and charts from the results
	docker run --rm -v $(CURDIR):/src -w /src llmshield-attacks python -m eval.phase3_figures

phase4: attacks-build   ## Run the Phase 4 evaluation: false alarms, ablation, load test (about 2.5 hours)
	bash attacks/sweep_phase4.sh all

phase4-report: attacks-build  ## Rebuild the Phase 4 tables and charts from the results
	docker run --rm -v $(CURDIR):/src -w /src llmshield-attacks python -m eval.phase4_report

journal-figures: attacks-build  ## Draw every data figure of the journal paper from the result files
	docker run --rm -v $(CURDIR):/src -w /src llmshield-attacks python paper/journal/make_figures.py

journal: phase4-report journal-figures  ## Build the journal paper PDF (paper/journal/LLMShield-journal.pdf); needs Chrome
	@mkdir -p paper/journal/build
	docker run --rm -v $(CURDIR):/src -w /src llmshield-gateway python -m pytest --collect-only -q | tail -1 > paper/journal/build/tests.txt
	python3 paper/journal/build.py

journal-docx: journal  ## Build the Word manuscript (paper/journal/LLMShield-manuscript.docx)
	python3 paper/journal/build_docx_manuscript.py

figures: attacks-build  ## Rebuild the table and chart from the results
	docker run --rm -v $(CURDIR):/src -w /src llmshield-attacks python -m eval.make_figures

eval: attacks-build     ## Regenerate every figure from the logs (bypass + latency)
	docker run --rm -v $(CURDIR):/src -w /src llmshield-attacks python -m eval.make_figures
	docker run --rm -v $(CURDIR):/src -w /src llmshield-attacks python -m eval.latency_report


MMD = problem flow architecture architecture-current architecture-phase3

diagram:        ## Redraw every diagram in docs/ from its mermaid source
	@for d in $(MMD); do npx -y @mermaid-js/mermaid-cli@11 -i docs/$$d.mmd -o docs/$$d.png -b white -w 1800; done

freeze:
	$(PY) -m pip freeze > requirements-lock.txt

live-smoke:     ## One real call through the gateway (needs env key, never stored)
	@test -n "$$OPENAI_API_KEY" || (echo 'Set OPENAI_API_KEY first. Never commit it.' && exit 1)
	BUILD_SHA=$(BUILD_SHA) PROVIDER_MODE=live OPENAI_API_KEY="$$OPENAI_API_KEY" OPENAI_BASE_URL="$${OPENAI_BASE_URL:-https://openrouter.ai/api/v1}" DEFAULT_MODEL="$${LIVE_MODEL:-openai/gpt-4o-mini}" docker compose up -d --build gateway nginx
	@sleep 6
	@curl -fsS -D /tmp/ls-live-headers.txt $(GATEWAY)/v1/chat/completions -H 'content-type: application/json' -d '{"model":"'"$${LIVE_MODEL:-openai/gpt-4o-mini}"'","messages":[{"role":"user","content":"Reply with OK only"}],"max_tokens":5}' | python3 -m json.tool
	@grep -i x-llmshield /tmp/ls-live-headers.txt

journal-manuscript:  ## Build the single-column, numbered-citation manuscript (needs manuscript/front.json)
	python3 paper/journal/build.py --html
	python3 paper/journal/manuscript/build.py

# Local extras that are not part of the public repository.
-include college.mk
