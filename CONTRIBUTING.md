# Contributing to ThreatNexus

## Branch Naming
- `feature/<short-topic>` — new features or endpoints
- `fix/<short-topic>` — bug or security fixes
- `release/<version-or-topic>` — packaging and release hardening
- `audit/<scope>` — test, security, and CI audits

## Commit Convention
Use [Conventional Commits](https://www.conventionalcommits.org/):
- `feat: ...`, `fix: ...`, `build: ...`, `ci: ...`, `test: ...`, `docs: ...`, `chore: ...`, `refactor: ...`

## Pull Request Checklist
- [ ] All backend unit, PostgreSQL integration, and security tests pass (`pytest`).
- [ ] Backend lint & SAST (`ruff check`, `bandit -r app`) pass with zero new findings.
- [ ] Frontend lint, Vitest suite, and Vite production build pass (`npm run lint`, `npm test`, `npm run build`).
- [ ] No secrets, `.env` files, or DB dumps committed.
- [ ] Any new API endpoint includes an entry in `backend/tests/security/test_authz_matrix.py`.
- [ ] Documentation (`docs/`, `.env.example`) updated for any new configuration variable or route.

## Recommended GitHub Branch Protection (`main`)
Apply these settings in GitHub Repository Settings (not automated by code):
1. Require a pull request before merging (at least 1 approving review).
2. Require status checks to pass before merging (`frontend`, `backend`, `docker`, `security`).
3. Require branches to be up to date before merging.
4. Disallow force pushes and branch deletions on `main`.
