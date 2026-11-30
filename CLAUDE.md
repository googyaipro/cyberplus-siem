# Universal AI Development Framework
## Claude Code Directive & Guidelines

This repository follows the **Universal AI Development Standard**.
All AI coding agents (including Claude Code, Gemini CLI, and Antigravity) are bound by the core rules defined in [`GEMINI.md`](./GEMINI.md) and [`standards/GLOBAL.md`](./standards/GLOBAL.md).

---

### 1. Mandatory Development Language
- **English ONLY** for all technical development:
  - Source code, function, variable, class, and module names.
  - Code comments and docstrings.
  - Technical documentation, READMEs, and guides.
  - Git commit messages (Conventional Commits) and branch names.
  - Developer-facing log messages and error messages.
- Never write technical comments or identifiers in Russian, German, French, Finnish, Georgian, or Greek.

---

### 2. Multilingual UI Policy (Config-Driven)
- `config/i18n-policy.json` is the **single source of truth** for active locales (`supportedLocales`, `defaultLocale`, `rtlLocales`).
- Default baseline includes 7 locales: `en` (**Mandatory Default & Fallback**), `de`, `fr`, `fi`, `ru`, `ka` (`GE`), `el` (`EL`). Projects may customize `supportedLocales` (e.g., `["en", "ar"]` via `ai-scaffold --locales`).
- Never hardcode user-facing strings in source components.
- For RTL locales in `rtlLocales` (e.g., Arabic `ar`), set `<html dir="rtl" lang="...">` and use CSS logical properties (`ms-*`, `pe-*`, `margin-inline-*`).
- Run `python3 scripts/validate_i18n.py` or `python3 scripts/sync_i18n.py` whenever UI strings change.

---

### 3. Agent Workflow (7 Mandatory Phases)
1. **ANALYZE**: Inspect existing structure and active profile in `config/project-profile.json`.
2. **PLAN**: Identify affected files, dependencies, and risks before writing code.
3. **IMPLEMENT**: Write focused, modular, strongly-typed code following `standards/`.
4. **LOCALIZE**: Add or update keys across all language dictionaries configured in `config/i18n-policy.json`.
5. **VALIDATE**: Run `python3 scripts/validate_project.py` and test suites.
6. **REVIEW**: Inspect git diff for regressions, leaks, or formatting flaws.
7. **REPORT**: Provide a concise summary in the conversational language.

---

### 4. Zero-Tolerance Security Rules
- **NEVER** commit secrets, private keys, API keys, or `.env` credential files.
- **NEVER** disable TLS verification (`verify=False`, `--insecure`).
- **NEVER** bypass Git pre-commit hooks using `--no-verify`.
- **NEVER** call Google Workspace REST APIs directly from AI agents; always use official Google Workspace MCP servers or `gwscli` (see `standards/GOOGLE_WORKSPACE.md`).
- **ALWAYS** enforce Privacy by Design according to `config/privacy-policy.json` and `standards/PRIVACY.md` (consent ledger, GPC, PII redaction, DSAR export/delete).
- **ALWAYS** follow `standards/PAYMENTS.md` for billing: zero raw card handling (PCI-DSS SAQ A), integer minor units, verified webhooks with idempotency, Telegram Stars for digital bot goods, and anonymized financial ledger retention.
- Always verify Row-Level Security (RLS) on all Supabase/PostgreSQL tables.

---

### 5. Verification Commands
```bash
# Master validation across active profiles
python3 scripts/validate_project.py

# Translation parity check
python3 scripts/validate_i18n.py

# Security & secret scan
python3 scripts/security_check.py

# Privacy & data compliance check
python3 scripts/validate_privacy.py

# Run pre-commit hooks
pre-commit run --all-files
```
