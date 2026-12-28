# Contributing

## Development setup

```bash
python -m venv .venv
# Activate the environment, then:
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Contribution requirements

- Add a regression fixture for every detector behavior.
- Findings must cite event IDs and a stable rule ID.
- Keep severity separate from confidence.
- Avoid network access and side effects in unit tests.
- Document assumptions, false-positive cases, and limitations.
- Never add real secrets, personal data, or unapproved target traces.

## Pull requests

Use focused branches and explain: threat invariant, evidence model, expected behavior, tests, and known limitations. Do not commit generated reports or local environment files.
