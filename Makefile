PY ?= python
COMPOSE ?= docker compose

.PHONY: help up down demo live pipeline dashboard test clean psql

help:
	@echo "make up        - start postgres + dashboard (docker compose)"
	@echo "make demo      - run the pipeline end to end on the bundled sample payloads"
	@echo "make live      - run the pipeline against the live NVD / CISA KEV / FIRST EPSS feeds"
	@echo "make pipeline  - one pipeline run against whatever is configured in .env"
	@echo "make dashboard - open the Streamlit app on http://localhost:8501"
	@echo "make test      - run the unit tests"
	@echo "make psql      - psql shell into the warehouse"
	@echo "make down      - stop everything"

up:
	$(COMPOSE) up -d db dashboard

demo:
	$(COMPOSE) run --rm pipeline $(PY) -m cti.pipeline run --sample

live:
	$(COMPOSE) run --rm pipeline $(PY) -m cti.pipeline run

pipeline:
	$(PY) -m cti.pipeline run

dashboard:
	$(PY) -m streamlit run dashboard/app.py

test:
	$(PY) -m pytest -q

psql:
	$(COMPOSE) exec db psql -U cti -d cti

down:
	$(COMPOSE) down
