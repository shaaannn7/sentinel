# Architecture Design Memo: Multi-Tenancy, Identity & Audit Logging

**Status:** Approved for Phase 3 execution (`uplift/p3-00-multitenancy-design`)  
**Date:** 2026-12-02  

---

## 1. Goals & Isolation Invariants

SENTINEL currently operates as a single-tenant API and local CLI store where any authenticated `viewer` can inspect every investigation in the database. Phase 3 transforms SENTINEL into a multi-tenant platform with strict organization isolation while preserving backward-compatible single-user local CLI workflows.

Non-negotiable invariants:
1. **No cross-tenant reads or writes:** A principal scoped to Organization A must receive `404` (resource isolation) or `403` (policy denial) when querying, modifying, exporting, deleting, or running Brain/AI actions on any Organization B resource.
2. **Defense-in-depth:** Tenant boundaries must not depend solely on route authors remembering `.filter(Model.tenant_id == ...)`.
3. **Zero message-content leakage in audit logs:** Audit entries record metadata (`actor`, `action`, `resource`, `request_id`, `ip_address`, `timestamp`) and never store raw email bodies, headers, or credentials.
4. **Reversible single-tenant migration:** Existing rows migrate cleanly into a seeded `default` organization (`00000000-0000-0000-0000-000000000001`).

---

## 2. Core Data Model

| Entity | Key Columns & Purpose |
| --- | --- |
| `Organization` (`organizations`) | `id` (UUID), `slug` (unique), `name`, `store_raw_email` (bool, default `True`), `retention_days` (int, nullable for indefinite or explicit TTL), `is_active`, `created_at`, `updated_at`. Seeds `default` org (`slug="default"`) for CLI and migrated records. |
| `User` (`users`) | `id` (UUID), `email` (unique, lowercased), `display_name`, `password_hash` (`scrypt$salt$digest`, nullable for OIDC-only accounts), `oidc_subject`, `oidc_issuer`, `totp_secret` (nullable), `totp_enabled` (bool), `failed_login_attempts`, `locked_until`, `is_active`, `created_at`. |
| `Membership` (`memberships`) | `id` (UUID), `organization_id` (FK), `user_id` (FK), `role` (`viewer` \| `analyst` \| `admin` \| `owner`), unique `(organization_id, user_id)`, `created_at`. |
| `RefreshTokenRecord` (`refresh_tokens`) | `id`, `user_id`, `organization_id`, `token_hash` (salted SHA-256), `expires_at`, `revoked_at`, `replaced_by_id`, `created_at` — supports rotation and reuse revocation. |
| `ApiKeyRecord` (`api_keys`) | Existing table extended with `tenant_id` (NOT NULL indexed FK -> `organizations.id`) and optional `created_by_user_id`. |
| `AuditLog` (`audit_logs`) | Append-only audit table: `id`, `tenant_id` (indexed FK -> `organizations.id`), `actor_type` (`user` \| `api_key` \| `system`), `actor_id`, `actor_role`, `action`, `resource_type`, `resource_id`, `ip_address`, `request_id`, `details` (safe JSON), `created_at`. |

All tenant-owned operational tables carry a non-nullable, indexed `tenant_id` FK referencing `organizations.id`:
- `investigations`, `email_artifacts`, `email_headers`, `artifact_attachments`, `indicators`, `authentication_results`, `received_hops`, `evidence`, `findings`, `timeline_events`, `analysis_stages`, `ai_audits`, `api_keys`.

Artifact storage paths are partitioned by tenant prefix (`{upload_dir}/tenants/{tenant_id}/{sha256[:16]}_{safe_filename}`) inside `LocalArtifactStorage`.

---

## 3. Role & Permission Matrix (`app/core/permissions.py`)

Permissions are evaluated explicitly through a single central policy module rather than scattered string checks:

| Permission | `viewer` | `analyst` | `admin` | `owner` |
| --- | :---: | :---: | :---: | :---: |
| `investigations:read` | Yes | Yes | Yes | Yes |
| `investigations:create` | No | Yes | Yes | Yes |
| `investigations:analyze` | No | Yes | Yes | Yes |
| `investigations:delete` | No | No | Yes | Yes |
| `ai:run` / `enrich:run` | No | Yes | Yes | Yes |
| `brain:read` | Yes | Yes | Yes | Yes |
| `brain:retrain` | No | No | Yes | Yes |
| `keys:manage` | No | No | Yes | Yes |
| `users:manage` | No | No | Yes | Yes |
| `audit:read` | No | No | Yes | Yes |
| `tenant:settings` | No | No | Yes | Yes |
| `tenant:offboard` | No | No | No | Yes |

*(Legacy `ADMIN_API_KEY` env keys grant `admin` within the `default` organization; multi-tenant administrative isolation uses tenant-scoped `Membership` / `ApiKeyRecord`.)*

---

## 4. Isolation Strategy: Application Scoping vs PostgreSQL RLS

| Approach | Strengths | Limitations | Role in SENTINEL |
| --- | --- | --- | --- |
| **Application-Layer `tenant_id` Scoping** (`TenantRepository`) | Portable across PostgreSQL (prod) and SQLite (tests & CLI); testable in unit/API suites; explicit query construction and clean `404` mapping. | Vulnerable if a future route queries `db.query(Investigation)` directly without going through the repository helper. | **Primary control:** All routes consume scoped helpers in `app/db/tenant.py`, binding every read/write/delete strictly to `user.tenant_id`. |
| **PostgreSQL Row-Level Security (RLS)** (`ENABLE ROW LEVEL SECURITY` + `CREATE POLICY`) | Enforced inside the database engine using session GUC `app.current_tenant_id`; blocks raw SQL queries or forgotten repository calls even after ORM bugs. | PostgreSQL-specific (no native equivalent in SQLite); connection pooler resets must guarantee transaction-local scoping (`SET LOCAL`). | **Defense-in-depth safety net:** Enabled on all tenant-owned tables in PostgreSQL migrations, paired with transaction-scoped `SET LOCAL app.current_tenant_id`. |

**Recommendation (Adopted):** Deploy **both** layers. Application-layer scoping via `TenantRepository` enforces isolation identically across SQLite CI/CLI and PostgreSQL, while PostgreSQL RLS (`SET LOCAL app.current_tenant_id`) prevents accidental cross-tenant leakage in production even if application filtering is bypassed.

---

## 5. Identity Architecture (OIDC + Local Accounts)

- **API Keys (Machine / CLI / Service Clients):** Existing `X-API-Key` / `Authorization: Bearer` tokens map to `ApiKeyRecord.tenant_id` (or `default` org for env keys).
- **Human Sessions (JWT Access + Rotatable Refresh):**
  - Short-lived HMAC-SHA256 access tokens (`JWT_ACCESS_MINUTES = 15`) encode `sub` (`user_id`), `tenant_id`, `role`, `exp`, `jti`.
  - Opaque CSPRNG refresh tokens are stored as salted SHA-256 hashes in `refresh_tokens`; rotation revokes the parent token and detects replay.
- **Local Auth Hardening:** Stdlib `hashlib.scrypt` password hashing, configurable brute-force lockout (`MAX_LOGIN_ATTEMPTS`, `LOCKOUT_MINUTES`), and optional RFC 6238 TOTP MFA (`totp_enabled`).
- **OIDC Login:** Documented `/api/v1/auth/oidc/login` + `/api/v1/auth/oidc/callback` flow supporting configured `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, and `OIDC_REDIRECT_URI` (verifies `state`/nonce and maps `iss` + `sub` or verified email to `User` + `Membership`, auto-provisioning only when permitted by config/org domain).

---

## 6. Migration & Lifecycle Plan

1. **Schema Migration (`20261202_0002_multitenancy_identity_audit`):**
   - Create `organizations`, `users`, `memberships`, `refresh_tokens`, `audit_logs`.
   - Seed `default` organization (`id="00000000-0000-0000-0000-000000000001"`).
   - Add `tenant_id` (initially nullable -> backfilled to `default` org -> altered `NOT NULL` via `batch_alter_table`, indexed, FK to `organizations.id`) on all tenant-owned tables.
   - On PostgreSQL dialect, enable RLS policies on tenant-owned tables (`FORCE`/`ENABLE ROW LEVEL SECURITY` compatible with migration user).
2. **Lifecycle Controls:**
   - Per-tenant `Organization.store_raw_email` governs disk persistence on new uploads (failing closed if global `STORE_RAW_EMAIL=false`).
   - `DELETE /api/v1/investigations/{id}` deletes DB records (cascade) + raw `.eml` bytes on disk and records an `AuditLog` event.
   - `POST /api/v1/tenant/purge-expired` removes records exceeding `Organization.retention_days`.
   - `DELETE /api/v1/tenant` (`owner` only) purges all tenant investigations, artifacts on disk, API keys, and memberships cleanly (`default` org protected against accidental self-destruction unless explicit override).
3. **CLI Compatibility:** Standalone CLI continues using SQLite against the seeded `default` organization cleanly.
