# Docker-based tests

Runs the integration tests (`tests/b_integration`) against PostgreSQL or MariaDB, with both the database and the tests in containers. Nothing to install but Docker.

```bash
make test-postgresql-docker
make test-mariadb-docker
```

The code is copied into the image (not bind-mounted), so it also works with a remote Docker context.

To run a subset of the tests (use `tests-mariadb` for MariaDB):

```bash
docker compose -f tests/docker/compose.yaml run --rm --build tests-postgresql pytest tests/b_integration/storage
docker compose -f tests/docker/compose.yaml down
```

Without Docker, point `NEOZEN_TEST_DATABASE_URL` at an empty database you can drop tables in, with an async driver:

```bash
NEOZEN_TEST_DATABASE_URL=postgresql+asyncpg://user:password@127.0.0.1/neozen_test uv run pytest tests/b_integration
NEOZEN_TEST_DATABASE_URL="mysql+aiomysql://user:password@127.0.0.1/neozen_test?charset=utf8mb4" uv run pytest tests/b_integration
```

Every test that takes the `database_url`, `async_engine` or `session_factory` fixture (in `tests/b_integration/conftest.py`) runs on that server, which is emptied before each of them. The other tests, and the unit and end-to-end ones, use SQLite whatever the target.
