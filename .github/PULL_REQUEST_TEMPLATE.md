## Summary

<!-- Describe what changed and why. Link any related issue or uplift ledger ID. -->

## Type of Change

- [ ] Bug fix
- [ ] Security hardening / dependency update
- [ ] Feature
- [ ] Documentation / governance

## Checklist

- [ ] Deterministic scoring remains authoritative for persisted investigation verdicts/scores
- [ ] Added or updated regression tests (failing before fix, passing after)
- [ ] Ran `pytest -v`, `ruff check`, `mypy`, and `pip-audit -r requirements.txt --strict` (when touching `apps/api`)
- [ ] Ran `npm run lint`, `npm run type-check`, and `npm test` (when touching `apps/web`)
- [ ] Confirmed no secrets, `.env` files, SQLite databases, or real `.eml` artifacts are included
- [ ] Updated relevant docs or [docs/security/threat-model.md](docs/security/threat-model.md) if behavior/defaults changed
