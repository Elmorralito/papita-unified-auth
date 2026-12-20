# Papita Unified Auth backend

FastAPI service on `papita-platform` 0.1.1, laid out in four layers
(`domain`, `application`, `infrastructure`, `presentation`); `tests/test_architecture.py`
keeps the imports pointing inward.

```bash
poetry install --with dev
poetry run pytest
poetry run ruff check . && poetry run ruff format --check . && poetry run mypy
```

The container runs `papita-unified-auth api` or `papita-unified-auth migrate`.
After changing dependencies, run `poetry lock` and `../scripts/export-requirements.sh`; the
image installs only from the exported, hash-pinned requirements.
