# Standard: Database & BaaS Engineering (Supabase, PostgreSQL)

## 1. Migration Management
- **Numbered Sequential Migrations**:
  - All schema mutations must be committed as numbered, timestamped SQL files (e.g. `supabase/migrations/20261111140000_create_profiles.sql`).
  - Never alter existing production schemas directly via GUI or console without a corresponding migration script.
  - Migrations must be idempotent and reversible where feasible (`DROP ... IF EXISTS`).

## 2. Row Level Security (RLS) & Permissions
- **Mandatory RLS**:
  - Every table containing user, tenant, or application data MUST have Row Level Security enabled:
    ```sql
    ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
    ```
  - Forbid wide-open access policies (`USING (true)`).
  - Explicitly define policies for `SELECT`, `INSERT`, `UPDATE`, and `DELETE` scoped to `auth.uid() = user_id`.
- **Role Isolation**:
  - `anon`: Public read-only or strictly limited access.
  - `authenticated`: Scoped strictly by RLS to own tenant/user records.
  - `service_role`: Bypasses RLS. Strictly reserved for backend workers and administrative batch jobs. NEVER expose in frontend code or client bundles.

## 3. Performance & Indexing
- Create indexes on foreign keys and frequently queried filter columns (`tenant_id`, `created_at`, `status`).
- Use Partial Indexes (`WHERE deleted_at IS NULL`) for soft-deleted entities to maintain high query efficiency.

## 4. Verification Checklist
```bash
supabase db lint
supabase test db
python3 scripts/security_check.py --sql
```
