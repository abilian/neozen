.PHONY: all test test-postgresql-docker test-mariadb-docker build format check lint clean

all: test lint

check: lint

lint:
	uv run ruff check
	uv run ruff format --check
	uv run ty check src
	uv run pyrefly check src
	uv run mypy src

format:
	uv run ruff format
	uv run ruff check --fix
	uv run ruff format

test:
	uv run pytest

DOCKER_TESTS = docker compose -f tests/docker/compose.yaml $(DOCKER_TESTS_EXTRA)

## Run the integration tests against PostgreSQL or MariaDB, all in Docker
test-postgresql-docker test-mariadb-docker: test-%-docker:
	$(DOCKER_TESTS) run --rm --build tests-$*; status=$$?; \
	$(DOCKER_TESTS) down; exit $$status

test-cov:
	uv run pytest --cov=neozen --cov-report=html --cov-report=term tests

clean:
	rm -rf .pytest_cache .ruff_cache dist build __pycache__ .mypy_cache \
		.coverage htmlcov .coverage.* *.egg-info
	adt clean

build: clean
	uv build

publish: build
	uv publish
