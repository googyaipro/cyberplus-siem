# Antigravity Rule: Development Standards

## Purpose & Scope
This rule guides autonomous agents in planning, writing, testing, and refactoring code within the **Universal AI Development Framework**.

## Core Operational Rules

1. **Profile Resolution First**:
   - Before executing code changes, read `config/project-profile.json` to identify active tech profiles (e.g., `python`, `typescript`, `docker`, `n8n`, `supabase`).
   - Consult relevant specialized standards in `standards/` corresponding to active profiles.

2. **Language Invariant**:
   - Technical development language is exclusively **English**.
   - Identifiers, comments, docstrings, commit messages, branch names, and documentation MUST be in English.
   - User-facing text must be localized through dictionaries in `locales/` (en, de, fr, fi, ru, ka, el), with `en` as the mandatory default.

3. **Autonomous Task Lifecycle**:
   - **Phase 1: Analyze**: Inspect workspace and active profiles.
   - **Phase 2: Plan**: Formulate steps, identify touchpoints and regression risks.
   - **Phase 3: Implement**: Produce clean, modular, strongly-typed code adhering to `standards/`.
   - **Phase 4: Localize**: Add translation keys across all seven locales simultaneously.
   - **Phase 5: Validate**: Execute automated validators:
     - `python3 scripts/validate_project.py`
     - `python3 scripts/validate_i18n.py`
     - `python3 scripts/security_check.py`
   - **Phase 6: Review**: Inspect git diff; ensure no unintended modifications or secrets exist.
   - **Phase 7: Report**: Summarize changes, executed checks, and test results.

4. **Human Approval Threshold**:
   - Any destructive action (deleting migrations, production schema changes, disabling security checks) requires explicit user confirmation.
   - Never use `--no-verify` to bypass Git pre-commit hooks.
