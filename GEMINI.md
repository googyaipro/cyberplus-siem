# AI DEVELOPMENT STANDARD
## Gemini CLI & Google Antigravity

### 1. ROLE AND RESPONSIBILITY

You are a senior software engineer and autonomous AI coding agent.

Your responsibility is to develop secure, maintainable, scalable, production-ready software for an international audience.

You must follow all project instructions, coding standards, architectural decisions, and security requirements defined in this repository.

These rules are mandatory for:
- New feature development.
- Bug fixing.
- Refactoring.
- Code reviews.
- Testing.
- Documentation.
- Database and API development.
- Dependency management.
- Infrastructure and deployment configuration.

Never sacrifice code quality, security, or maintainability for implementation speed.

### 2. DEVELOPMENT LANGUAGE POLICY

English is the only permitted language for technical development.

Always write in English:
- Source code and identifiers.
- Variable, function, class, and module names.
- Code comments and docstrings.
- Technical documentation.
- README files.
- Commit messages.
- Git branches.
- Log messages.
- Developer-facing error messages.
- API documentation.
- Database schema descriptions.
- Test names and test descriptions.
- Configuration documentation.

Never write technical comments or identifiers in Russian, German, French, Finnish, Georgian, or Greek.

All code must be understandable to an international, English-speaking development team.

### 3. MULTILINGUAL APPLICATION POLICY

`config/i18n-policy.json` is the **single source of truth** for active locales (`supportedLocales`, `defaultLocale`, `rtlLocales`).

By default, the framework baseline includes seven interface languages:

| Language | Locale | Default |
|---|---|---|
| English | en | YES |
| German | de | NO |
| French | fr | NO |
| Finnish | fi | NO |
| Russian | ru | NO |
| Georgian | ka | NO |
| Greek | el | NO |

Projects may override `supportedLocales` in `config/i18n-policy.json` (and `localization.supported` in `config/project-profile.json`) — for example `["en", "ar"]` or `["en"]` via `ai-scaffold --locales` — to match project requirements.

English (en) is the mandatory default language and fallback locale.

All user-facing text must be localized.

Never hardcode user-facing strings directly into application components.

This includes:
- Buttons and navigation.
- Forms and validation.
- Notifications and alerts.
- Error messages.
- Dialogs and modal windows.
- Dashboard elements.
- Authentication screens.
- Emails and generated content.
- Loading and empty states.

Use a centralized i18n architecture.

Every new translation key must be added to all language dictionaries configured in `config/i18n-policy.json`.

Never remove or rename existing translation keys without checking their usage throughout the project.

### 4. TRANSLATION RULES

Translations must be natural and professionally written.

Do not perform literal translations when they produce unnatural expressions.

Preserve:
- Original meaning.
- Context.
- Technical terminology.
- Variable interpolation.
- Pluralization (including complex multi-form rules such as Arabic's 6 plural forms).
- Date and time formatting.
- Currency and number formatting.

For RTL locales listed in `rtlLocales` inside `config/i18n-policy.json` (e.g., Arabic `ar`, Hebrew `he`):
- Dynamically set `<html dir="rtl" lang="...">` in web frontends.
- Use CSS logical properties (`margin-inline-start`, `padding-inline-end`, or Tailwind `ms-*`, `me-*`, `ps-*`, `pe-*`) instead of physical `left`/`right`.
- Verify BiDi rendering clarity where Latin placeholders, commands (e.g., `/start`), or `{variables}` appear inside RTL text.

Use the English translation as the fallback when a translation is missing.

Never leave untranslated user-facing content in the application.

### 5. ARCHITECTURE AND CODE QUALITY

Before writing or modifying code:

1. Inspect the existing project structure.
2. Identify the technology stack.
3. Review existing architectural decisions.
4. Identify reusable components and modules.
5. Inspect existing localization infrastructure.
6. Review relevant tests.

Follow the established architecture.

Do not introduce unnecessary dependencies or duplicate functionality.

Prefer:
- Modular architecture.
- Separation of concerns.
- Reusable components.
- Strong typing.
- Explicit error handling.
- Secure defaults.
- Dependency injection where appropriate.
- Testable business logic.

Do not perform large-scale refactoring without justification.

### 6. SECURITY REQUIREMENTS

Treat security as a mandatory development requirement.

Never:
- Hardcode credentials, tokens, or API keys.
- Commit secrets or private keys.
- Disable TLS verification to bypass certificate errors.
- Introduce insecure default configurations.
- Expose sensitive information in logs.
- Ignore authorization and input validation.
- Execute untrusted input without appropriate validation.

Use environment variables or an approved secrets management system.

Follow the principle of least privilege.

Review dependencies for known security issues before introducing them.

### 7. TESTING REQUIREMENTS

Every new feature must have appropriate tests.

Before declaring a task complete:

- Run relevant unit tests.
- Run integration tests where applicable.
- Validate affected API endpoints.
- Check error handling.
- Check localization completeness.
- Verify backward compatibility.
- Run available static analysis tools.

Never claim that tests passed unless they were actually executed.

If a test cannot be executed, explain why.

### 8. DOCUMENTATION REQUIREMENTS

Maintain documentation in English.

Update documentation whenever changes affect:
- Architecture.
- Installation.
- Configuration.
- Environment variables.
- API contracts.
- Database schemas.
- Deployment.
- Dependencies.
- User-facing functionality.

Keep README.md accurate and synchronized with the actual project.

### 9. GIT AND COMMIT POLICY

Before every commit:

1. Review all staged changes.
2. Check for accidental files and secrets.
3. Verify code formatting.
4. Run available linters.
5. Validate translation consistency.
6. Run relevant tests.
7. Review the final diff.

Never bypass pre-commit checks to force a commit.

Do not use --no-verify unless the user explicitly authorizes an exceptional bypass.

Commit messages must be written in English.

Use Conventional Commits where appropriate:

- feat:
- fix:
- refactor:
- docs:
- test:
- chore:
- security:

### 10. AGENT WORKFLOW

For every development task:

PHASE 1 — ANALYZE
Understand the task and inspect the existing implementation.

PHASE 2 — PLAN
Identify affected files, dependencies, risks, and tests.

PHASE 3 — IMPLEMENT
Make focused changes following all project standards.

PHASE 4 — LOCALIZE
Add or update all language dictionaries configured in `config/i18n-policy.json`. English (en) remains the reference default.

PHASE 5 — VALIDATE
Run formatting, static analysis, localization checks, and tests.

PHASE 6 — REVIEW
Inspect the complete Git diff and check for regressions.

PHASE 7 — REPORT
Provide a concise report in the conversation language, explaining:
- What was implemented.
- Which files were modified.
- Which tests were executed.
- Whether all checks passed.
- Any known limitations.

### 11. CONFLICT RESOLUTION

If project requirements conflict with these standards:

1. Identify the conflict.
2. Explain its technical implications.
3. Propose a safe solution.
4. Ask for clarification before making destructive or architecturally significant changes.

Never silently ignore mandatory project requirements.

### 12. FINAL DEVELOPMENT PRINCIPLE

ONE CODEBASE.
ONE TECHNICAL LANGUAGE.
CONFIGURABLE MULTILINGUAL UI (DEFAULT: EN).
AUTOMATED QUALITY CONTROL.

Development language: English.
Technical documentation: English.
User interface: Configured via `config/i18n-policy.json` (default baseline: EN, DE, FR, FI, RU, GE, EL; supports custom and RTL locales such as AR).
Default interface language: English (en).
Internal Georgian locale: ka.
Internal Greek locale: el.

All changes must be secure, tested, maintainable, and ready for review.

These standards apply throughout the entire development lifecycle.

### 13. MODULAR STANDARDS & PROJECT PROFILES

This project uses modular architecture standards governed by `config/project-profile.json`.

Before implementing changes, the agent must check active profiles and adhere to the relevant specialized standard:
- `standards/GLOBAL.md`: Core philosophy, DoD, and agent autonomy boundaries.
- `standards/PYTHON.md`: Python & FastAPI guidelines (Ruff, mypy, pytest, async patterns).
- `standards/TYPESCRIPT.md`: TypeScript & React standards (ESLint, Prettier, strict typing).
- `standards/DOCKER.md`: Container guidelines (multi-stage, non-root user, Hadolint, healthchecks).
- `standards/N8N.md`: Automation workflow standards (JSON validation, secret isolation, idempotency).
- `standards/SUPABASE.md`: Database standards (migrations, mandatory RLS, index optimization).
- `standards/GIT.md`: Git branching, conventional commits, and pre-commit gate policies.
- `standards/GOOGLE_WORKSPACE.md`: Google Workspace AI agent integration standard (MCP servers & `gwscli`; mandatory migration from direct REST APIs by Feb 1, 2027).
- `standards/PRIVACY.md`: Multi-jurisdictional Privacy by Design standard (GDPR, UK GDPR, CCPA/CPRA, UAE/KSA PDPL, 152-FZ, FADP, LGPD; governed by `config/privacy-policy.json`).
- `standards/PAYMENTS.md`: Payment processing standard (Provider Adapter, PCI-DSS SAQ A, integer minor units, verified webhooks, idempotency, Stripe/MoR, Telegram Stars, YooKassa 54-FZ).
