# Standard: Multi-Jurisdictional Privacy by Design & Data Compliance

## 1. Config-Driven Multi-Jurisdictional Matrix
`config/privacy-policy.json` is the **single source of truth** for active data protection regulations, data residency, consent behavior, DSAR SLAs, and retention schedules.

When multiple jurisdictions are active simultaneously, the codebase MUST enforce the **strictest intersection** of all applicable rules (e.g., `EU_GDPR` + `US_CCPA` requires explicit `opt-in` consent **and** honoring `Sec-GPC: 1` / "Do Not Sell or Share" controls).

| Code | Regulation / Region | Consent Model | Data Residency | DSAR SLA | Specific Engineering Mandates |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `EU_GDPR` | EU GDPR & ePrivacy Directive | `opt-in` | `EU` (or approved transfer mechanisms: SCC/DPF) | 30 days | Block non-essential cookies/trackers before explicit consent; full export & erasure |
| `UK_GDPR` | UK GDPR & PECR | `opt-in` | `UK` (or UK-adequate / IDTA) | 30 days | Same technical controls as EU GDPR + UK ICO privacy notice links |
| `US_CCPA` | California CCPA / CPRA | `opt-out` (unless paired with opt-in law) | `US` / `GLOBAL` | 45 days | Honor browser `Sec-GPC: 1` & `navigator.globalPrivacyControl`; provide "Do Not Sell or Share My Personal Information" & "Limit Use of Sensitive Personal Info" |
| `UAE_PDPL` | UAE Federal Decree-Law No. 45 | `opt-in` | `MENA` (or adequate cross-border safeguards) | 30 days | Bilingual consent & privacy notice when serving `en,ar`; explicit withdrawal mechanism |
| `KSA_PDPL` | Saudi Arabia PDPL | `opt-in` | `MENA` (strict cross-border transfer rules) | 30 days | Mandatory PII redaction before external AI APIs (`piiRedactionBeforeAI: true`); Arabic/English notices |
| `RU_152FZ` | Russian Federal Law No. 152-FZ | `opt-in` | `RU` or `MULTI_WITH_RU` (primary capture in RU) | 10 days | Primary collection & storage of Russian citizens' PII on RU infrastructure; mandatory PII redaction before non-RU LLM APIs |
| `CH_FADP` | Swiss Federal Act on Data Protection | `opt-in` / `opt-out` (opt-in for sensitive/profiling) | `CH` / `EU` | 30 days | Explicit disclosure of cross-border countries & automated decision-making |
| `BR_LGPD` | Brazil LGPD | `opt-in` | `BR` / `GLOBAL` | 15 days | Explicit legal basis tracking & expedited 15-day DSAR turnaround |

---

## 2. Data Classification & Minimization
Every persisted or transmitted field MUST be classified into one of four tiers:
1. `PUBLIC`: Non-sensitive public documentation or catalog metadata.
2. `INTERNAL`: System metrics, aggregate counts, anonymized telemetry.
3. `PII`: Names, emails, phone numbers, IP addresses, Telegram user IDs, chat transcripts.
4. `SENSITIVE_PII`: Government IDs, financial/payment details, health, biometric, or precise geolocation data.

- **Collect Minimum Required**: Never store raw PII fields that are not strictly required for the active business workflow.
- **No Unencrypted Sensitive Logs**: Never write `PII` or `SENSITIVE_PII` to stdout, debug logs, or crash reporters without masking or hashing.

---

## 3. Consent Ledger, ePrivacy & CCPA/CPRA Signals

### Immutable Consent Ledger (`consent_ledger`)
All regulated consent grants and withdrawals MUST be recorded in an append-only ledger table (never overwritten in place):
- `id` (UUID / primary key)
- `subject_id` (user or hashed external identifier)
- `jurisdiction` (e.g., `EU_GDPR`, `UAE_PDPL`, `US_CCPA`)
- `purpose` (e.g., `essential`, `analytics`, `ai_processing`, `marketing`)
- `policy_version` (semantic version or date of accepted Privacy Notice)
- `status` (`granted` | `withdrawn` | `opted_out`)
- `source_ip_hash` (salted SHA-256 hash — never store raw IP in long-term consent audit)
- `created_at` (UTC timestamp)

### Web Frontend & API Requirements
- **ePrivacy / Opt-In Jurisdictions**: Strictly block loading non-essential cookies, pixels, or third-party analytics scripts until explicit user consent is recorded. Never use pre-checked consent checkboxes.
- **CCPA / CPRA (`honorsGlobalPrivacyControl: true`)**:
  - Backend middlewares and frontend clients MUST inspect HTTP header `Sec-GPC: 1` and DOM property `navigator.globalPrivacyControl === true`, automatically treating them as a valid opt-out of sale/sharing.
  - Expose an accessible footer/settings link: `"Do Not Sell or Share My Personal Information"`.

---

## 4. Data Subject Rights (DSAR)
When `dsarEndpointsRequired` is `true`, every application MUST provide authenticated self-service or admin-assisted workflows within `dsarResponseMaxDays`:
- **Right of Access / Portability (Export)**: Provide `/api/privacy/export` (web/API) or `/my_data` (chat bots) returning all stored user data in machine-readable JSON.
- **Right to Erasure (Delete / Crypto-Shredding)**: Provide `/api/privacy/delete` (web/API) or `/delete_my_data` (chat bots) to permanently erase or irreversibly anonymize user records, revoke active sessions/tokens, and purge vector/chat memory while preserving only legally mandated anonymized audit skeletons.

---

## 5. PII Redaction Gate (Logs & External LLM APIs)
- **Logging**: Application logs (`logger.*`, `logging.*`, `console.log`) MUST NOT emit raw `email`, `phone_number`, `passport_number`, `ssn`, or `credit_card` fields. Use masked values (`j***@example.com`) or opaque internal IDs.
- **External AI / LLM APIs**: When `piiRedactionBeforeAI` is `true`, strip or pseudonymize direct PII (emails, phone numbers, ID numbers) from prompts and retrieved context before sending payloads to external LLM providers, unless explicitly consented for the specific task.

---

## 6. Data Residency & Automated Retention (TTL)
- **Residency Alignment**: Provision databases, object storage, backups, and VPS instances inside the region specified by `dataResidency` (mandatory `RU` primary database when `RU_152FZ` is active).
- **Automated Retention Jobs**: Enforce `retentionDays` (`chatHistory`, `auditLogs`, `softDeleteGracePeriod`) via scheduled cleanup tasks/SQL cron jobs so expired personal data is purged automatically.

---

## 7. Engineering vs. Legal Boundary
- **Engineering Responsibility (Enforced Here)**: Privacy by Design architecture, `config/privacy-policy.json` consistency, `scripts/validate_privacy.py`, RLS isolation, consent ledgers, GPC handling, PII log redaction, DSAR export/delete pipelines, and TTL enforcement.
- **Legal Responsibility (Outside Code Scope)**: Final Privacy Notice wording, Cookie Policy legal text, Data Processing Agreements (DPAs) with cloud/LLM vendors, Data Protection Officer (DPO) appointments, and regulatory registrations MUST be reviewed and approved by qualified legal counsel for each target market.
