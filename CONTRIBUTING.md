# Contributing to Papita Unified Auth

Thank you for your interest in contributing to Papita Unified Auth.

## Development setup

1. Fork the repository and create a feature branch from `main`.
2. Copy `.env.example` to `.env` for local development — never commit `.env` or real secrets.
3. Run the local quality checks before opening a pull request:
   - Backend: `cd backend && poetry install --with dev && poetry run pytest`
   - Frontend: `cd frontend && npm ci && npm run lint && npm run typecheck`

## Pull requests

- Follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages and PR titles (`feat:`, `fix:`, `docs:`, `chore:`, `ops:`, `refactor:`, `test:`).
- Keep pull requests focused and include tests for behavior changes.
- Ensure CI checks pass before requesting review.

## Security

Do **not** open public issues or pull requests for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) to report vulnerabilities privately.
