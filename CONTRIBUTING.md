# Contributing

Thanks for helping. The project is small on purpose; please keep it that way.

```bash
git clone <your fork> && cd watchpost
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q && ruff check src tests
```

## Ground rules

- **Alert quality beats alert quantity.** A new detection must say how it avoids false positives. Rules live in `src/watchpost/agent/rules.py` as pure functions with unit tests.
- **No secrets leave the host.** Never read or upload file contents of secrets; run command lines through `redact()`.
- **Agent dependencies stay minimal** (stdlib + psutil). Server dependencies: FastAPI, uvicorn, httpx.
- Dashboard is plain HTML/CSS/JS with no build step. Build DOM with `textContent`, never `innerHTML` with data.
- Active-response code (`agent/response.py`) must validate every input and never invoke a shell.
- Add or update tests for behavior changes. CI runs Python 3.9 to 3.12.

## Layout

```
src/watchpost/agent/    collectors, rules, response actions, main loop
src/watchpost/server/   FastAPI app, correlation engine, notifier, dashboard (static/)
tests/
```
