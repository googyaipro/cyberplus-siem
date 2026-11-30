# Standard: Python Engineering (FastAPI, Pytest, Ruff, Mypy)

## 1. Tooling & Environment
- **Runtime**: Python 3.12+ (or current active environment).
- **Linter & Formatter**: `ruff` (replaces flake8, black, isort). Configuration in `pyproject.toml`.
- **Type Checker**: `mypy --strict`. All public functions, classes, and return types must be fully annotated.
- **Test Framework**: `pytest`, `pytest-asyncio`, `pytest-cov`.

## 2. Coding Patterns
- **Architecture**: Modular service-repository pattern. Keep route handlers slim; encapsulate business logic in services.
- **Validation**: Use Pydantic v2 `BaseModel` for request/response DTOs with strict validation.
- **Asynchronous Execution**:
  - Use `async`/`await` for I/O-bound operations (database, network calls, file streaming).
  - Never run blocking I/O calls directly inside async event loops; use `asyncio.to_thread()` when unavoidable.
- **Exception Handling**:
  - Define custom domain exception hierarchies inheriting from standard base exceptions.
  - Never use bare `except:` or `except Exception: pass`.
  - In FastAPI, register centralized exception handlers returning structured RFC 7807 problem details.

## 3. Dependency & Environment Management
- Pin dependency versions or specify clear version ranges in `pyproject.toml` or `requirements.txt`.
- Never commit secrets or hardcoded connection strings; read configuration through `pydantic-settings` from environment variables.

## 4. Verification Checklist
Before committing Python code:
```bash
ruff check . --fix
ruff format .
mypy src/
pytest -v
```
