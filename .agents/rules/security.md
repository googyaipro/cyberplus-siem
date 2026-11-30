# Antigravity Rule: Security & Compliance Standards

## Purpose & Scope
Mandatory security guardrails for all AI agent actions across backend, frontend, infrastructure, and automation workflows. Built on Zero-Trust, Defense-in-Depth, and regulatory privacy compliance (e.g., 152-ФЗ / GDPR).

## Core Security Invariants

1. **Zero Secret Leaks**:
   - Never commit or log API keys, tokens, passwords, private keys, or `.env` credential files.
   - Use environment variables or designated secret management vaults.
   - Frontend applications must NEVER include `service_role` keys or elevated database credentials.

2. **Zero-Trust Network & TLS**:
   - Never disable TLS/SSL verification (e.g. `verify=False`, `--insecure`, `NODE_TLS_REJECT_UNAUTHORIZED=0`).
   - All inter-service communications must be authenticated and encrypted.

3. **Data Protection, Privacy by Design & PII Sanitization**:
   - Follow `config/privacy-policy.json` and `standards/PRIVACY.md` for all regulated jurisdictions (EU GDPR/ePrivacy, UK GDPR, US CCPA/CPRA, UAE/KSA PDPL, RU 152-FZ, CH FADP, BR LGPD).
   - Strip and mask Personally Identifiable Information (PII) before logging or sending data to external AI models (`piiRedactionBeforeAI`).
   - Maintain an immutable `consent_ledger`, honor `Sec-GPC: 1` when `honorsGlobalPrivacyControl` is enabled, provide DSAR export/delete workflows, and validate with `python3 scripts/validate_privacy.py`.

4. **Database & Row Level Security (RLS)**:
   - Every Supabase / PostgreSQL table handling user or tenant data MUST have Row Level Security enabled.
   - Enforce least privilege: separate `anon`, `authenticated`, and administrative roles.
   - Migration scripts must be versioned and immutable once merged.

5. **Container & Infrastructure Hardening**:
   - Containers must run as an unprivileged non-root user (`USER appuser`).
   - Multi-stage builds are required to eliminate build tools from runtime containers.
   - Healthchecks and resource limits must be configured.

6. **Resilience & Idempotency**:
   - Asynchronous and automation workflows (e.g., n8n, worker queues) must use Two-Phase Intent (`IN_FLIGHT` -> `COMMITTED`) and Pre-Flight Reconciliation to prevent duplicate executions after crashes.

7. **Google Workspace Agent Gateways (MCP & gwscli)**:
   - AI agents interacting with Google Workspace (Gmail, Drive, Docs, Sheets, Slides, Calendar, Chat, Tasks) MUST route through official Google Workspace MCP servers or `gwscli` instead of direct REST APIs (enforced Feb 1, 2027), with HITL confirmation for mutating actions and strict DLP compliance (see `standards/GOOGLE_WORKSPACE.md`).

8. **Payment Processing & PCI-DSS SAQ A**:
   - Follow `standards/PAYMENTS.md`: zero raw card handling (Hosted Checkout / Elements / Telegram Invoices only), monetary values strictly in integer minor units, Webhook-First fulfillment with verified signatures and `idempotency_key` deduplication, and GDPR-safe PII anonymization (never row deletion) of financial ledgers.
