.PHONY: sync ch-up ch-down demo load test integration lint fmt pdf clean

sync:
	uv sync

ch-up:
	docker compose up -d clickhouse

ch-down:
	docker compose down

demo:
	uv run backsight demo

load:
	uv run backsight init
	uv run backsight load --truncate

test:
	uv run pytest

integration:
	BACKSIGHT_INTEGRATION=1 uv run pytest tests/test_integration.py

lint:
	uv run ruff check .

fmt:
	uv run ruff format .

pdf:
	uv run --with playwright --with pypdf python docs/render_pdf.py

clean:
	rm -rf .pytest_cache .ruff_cache results
