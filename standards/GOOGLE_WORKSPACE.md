# Standard: Google Workspace Agent Integration (MCP & gwscli)

## 1. Mandatory Gateway Policy (Effective February 1, 2027)
- **Strict Protocol Enforcement**: AI agents and autonomous tools accessing Google Workspace services (**Gmail, Google Drive, Docs, Sheets, Slides, Calendar, Chat, Tasks**) MUST route all requests through **Google-managed Workspace MCP servers** or the **Google Workspace CLI (`gwscli`)**.
- **Prohibition of Direct REST Calls for Agents**: Direct calls to Google Workspace REST APIs from AI agent code or agent tool wrappers (e.g., `google-api-python-client` / `googleapiclient` or raw HTTP requests to `*.googleapis.com` Workspace endpoints) are **prohibited** for agentic workflows. Starting **February 1, 2027**, direct agentic REST calls face strict throttling to baseline Standard Tier quotas or blocking.
- **Scope Clarification**: Traditional, deterministic, human-driven non-agentic applications may continue using standard Workspace REST APIs where appropriate.

## 2. Choosing the Right Gateway

### Google Workspace MCP Servers
- **Use Case**: Preferred for remote/cloud AI agents, web assistants, and orchestration frameworks (ADK, Gemini CLI, Google Antigravity, LangChain, CrewAI, n8n AI Agent nodes).
- **Capabilities**: Standardized tool discovery, native schema introspection, enterprise admin controls, and interactive user approvals.

### Google Workspace CLI (`gwscli`)
- **Use Case**: Preferred for terminal-based agents, local development environments, VPS automation scripts, and Docker containers/sandboxes.
- **Capabilities**: Dynamic runtime command discovery, structured JSON outputs, packaged agent skills, and scoped credentials.
- **Installation & Setup**:
  ```bash
  # Quick install (Linux / macOS)
  curl -fsSL https://dl.google.com/workspace-cli/install.sh | bash

  # Or install via npm (useful for Node/Docker environments)
  npm install -g @googleworkspace/cli

  # Verify installation
  gwscli version

  # Install packaged agent skills
  gwscli skills install --dir ~/.agents/skills
  ```

## 3. Security, Governance & Human-in-the-Loop (HITL)
- **Human-in-the-Loop Confirmation**: Enforce explicit HITL approval before executing mutating or high-impact actions (e.g., sending external emails, modifying file sharing permissions, or deleting documents).
- **DLP & AI Tools Addendum Compliance**: Strictly adhere to organizational Data Loss Prevention (DLP) policies and the Google Workspace AI Tools Addendum (no unauthorized data scraping and no using Workspace data to train underlying foundation models).
- **Least Privilege**: Use minimal required OAuth scopes and dedicated credentials designated for agentic workflows.

## 4. Usage Tiers & Quota Governance (Effective April 1, 2027)
- **Standard Tier (Free Default)**: Covers baseline daily allowances for most projects (e.g., up to 5,000 MCP requests/day per project per product without linking a billing account).
- **Scaled Tier (Paid High-Volume)**: Required for high-volume agentic workloads; requires linking a Google Cloud Billing account (Scaled Tier billing begins **April 1, 2027**).
- **Monitoring**: Audit Workspace API/MCP traffic regularly in the Google Cloud Console against Standard Tier thresholds.

## 5. Official Reference
- Google Workspace CLI & MCP Documentation: [https://developers.google.com/workspace/guides/workspace-cli](https://developers.google.com/workspace/guides/workspace-cli)
