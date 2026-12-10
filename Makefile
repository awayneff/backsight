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

clean:
	rm -rf .pytest_cache .ruff_cache results
