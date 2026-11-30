# Standard: Version Control & Git Discipline

## 1. Branching Strategy
- **Protected Trunk**: The default branch (`main`) is protected. Direct commits are restricted.
- **Branch Naming**:
  - `feat/<scope>-<description>` (e.g. `feat/auth-session-refresh`)
  - `fix/<scope>-<description>` (e.g. `fix/i18n-georgian-locale-key`)
  - `refactor/<scope>-<description>`
  - `sec/<scope>-<description>`
  - `docs/<scope>-<description>`

## 2. Commit Message Standard
Commit messages MUST follow the Conventional Commits specification in English:
```text
<type>(<scope>): <short imperative description>

[optional body explaining context, why this change was made]

[optional footer(s) e.g. Closes #123]
```

### Allowed Types
- `feat`: A new user-facing or API feature.
- `fix`: A bug fix.
- `refactor`: Code change that neither fixes a bug nor adds a feature.
- `security`: Security patches, permission hardening, vulnerability remediation.
- `docs`: Documentation updates only.
- `test`: Adding or modifying tests.
- `chore`: Build tooling, dependency bumps, configuration updates.
- `i18n`: Translation dictionaries or localization framework adjustments.

## 3. Strict Pre-Commit Gate Policy
- All commits are verified locally by `.pre-commit-config.yaml`.
- The flag `--no-verify` is strictly banned in all agent operations.
- If a pre-commit check fails, inspect the diagnostic output, fix the underlying defect, and re-run.

## 4. Pull Request Checklist
Before opening or merging a PR:
1. All local pre-commit hooks passed.
2. Translation files across all 7 locales are consistent (English `en` as default).
3. Tests executed and passed.
4. Clean diff without leftover debug logs, credentials, or temporary files.
