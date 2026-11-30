# Standard: Automation & Workflow Orchestration (n8n)

## 1. Workflow Architecture & Design
- **Credential Isolation**:
  - Never commit raw API keys, bearer tokens, or database passwords within exported n8n workflow JSON files.
  - Reference n8n credential vault IDs or environment variables (`$env.VARIABLE_NAME`).
- **Standardized English Naming**:
  - All workflow node names, notes, and sticky labels MUST be in clear English.
  - Use action-oriented names (e.g. `Filter Valid Leads`, `Fetch User Record`, `Post Slack Alert`).
- **Two-Phase Intent & Idempotency**:
  - Implement idempotency keys for external API mutations to prevent duplicate side-effects on replay.
  - State progression must follow Two-Phase Intent (`IN_FLIGHT` recorded before external call -> `COMMITTED` after positive response).
- **Google Workspace AI Integrations**:
  - Any AI/LLM agent node accessing Google Workspace (Gmail, Drive, Docs, Sheets, Calendar, Chat, Tasks) MUST route through official Google Workspace MCP servers or `gwscli` rather than direct REST API endpoints (see `standards/GOOGLE_WORKSPACE.md`).

## 2. Error Handling & Monitoring
- **Error Trigger Nodes**:
  - Every production workflow must configure an `Error Trigger` node or connect to a centralized error handling sub-workflow.
  - Centralize error logging with context: execution ID, failed node name, input payload, timestamp.
- **Retry Policies**:
  - Configure exponential backoff with a maximum retry cap for transient network calls.
  - Fail fast on 4xx authentication or validation errors; do not retry non-recoverable requests.

## 3. Workflow Export & Repository Structure
- Workflows must be exported as formatted JSON files in `workflows/` or `automation/n8n/`.
- Validate each exported JSON using `scripts/validate_n8n.py`.

## 4. Verification Checklist
```bash
python3 scripts/validate_n8n.py workflows/
```
