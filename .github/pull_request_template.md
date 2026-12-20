## Summary

- What does this PR change and why?

## Quality & Safety Checklist

- [ ] Zero runtime dependencies preserved (stdlib-only)
- [ ] Zero filesystem writes / zero command execution / secret & home-path redaction preserved
- [ ] `ruff check src tests` and `ruff format --check src tests` pass
- [ ] `mypy --strict src tests` passes
- [ ] `pytest --cov=src/specdiff_audit --cov-fail-under=90` passes offline
