# SOI55 Enterprise OS — Backend Phase 2 (Edge Functions & API Layer)

Production Supabase Edge Functions (Deno + TypeScript) connecting the Bolt frontend, Supabase (Phase 1 schema), n8n automation, and the AI Command Brain.

Unzip, set your `.env`, and deploy — no files need to be moved.

## Folder Structure

```
soi55-backend-phase2/
├── package.json                 tooling scripts (npm run deploy, etc.)
├── .env.example                 copy to .env and fill in
├── scripts/
│   └── deploy.sh                one-shot: RPCs + secrets + all functions
├── openapi/
│   └── soi55-api.yaml           OpenAPI 3.1 spec
└── supabase/
    ├── config.toml              per-function verify_jwt = false
    ├── sql/
    │   └── 10_business_rpcs.sql business RPCs + webhook_idempotency table
    └── functions/
        ├── deno.json            Deno config + imports
        ├── import_map.json      explicit import map
        ├── _shared/             shared middleware (NOT deployed as a function)
        │   ├── types.ts         UserRole, ROLE_LEVEL, ApiResponse, PaginationParams
        │   ├── supabase.ts      adminClient (service_role) / userClient (JWT+RLS)
        │   ├── response.ts      CORS + ok/fail/unauthorized/forbidden helpers
        │   ├── auth.ts          JWT validation → AuthContext, RBAC, canAccessOutlet
        │   ├── validate.ts      pagination, sanitizeIdentifier, sanitizeText, isUuid
        │   ├── rate-limit.ts    sliding-window limiter
        │   ├── audit.ts         fire-and-forget audit_log writer
        │   ├── webhook-auth.ts  X-SOI55-Secret timing-safe validation
        │   └── idempotency.ts   X-Idempotency-Key 24h replay
        ├── auth/          index.ts   (login, logout, refresh, reset, magic-link, session, role/outlet validation)
        ├── users/         index.ts   (profile, permissions, roles, outlet grants, area managers)
        ├── dashboard/     index.ts   (executive, operations, finance, marketing, warehouse)
        ├── api/           index.ts   (generic CRUD over 27 whitelisted resources)
        ├── upload/        index.ts   (file upload, signed URLs, delete — 8 buckets)
        ├── notifications/ index.ts   (list, read, preferences, broadcast → #18)
        ├── ai/            index.ts   (Command Brain query, context, recommendations, predictions, approvals)
        ├── approvals/     index.ts   (PO / leave / maintenance / stock-transfer / marketing)
        └── webhook/       index.ts   (n8n-facing ingest, workflow-status, retry-log)
```

> **Folder → function name.** Supabase deploys each folder under `functions/` as a
> function of the same name. So `auth/` is invoked at `/functions/v1/auth`,
> `api/` at `/functions/v1/api`, `upload/` at `/functions/v1/upload`, and so on.
> `_shared/` is ignored by the deployer (underscore prefix) and imported by the
> others via `../_shared/*.ts`.

## Function → route map

| Folder | Deployed as | Base URL |
|---|---|---|
| `auth` | auth | `/functions/v1/auth/*` |
| `users` | users | `/functions/v1/users/*` |
| `dashboard` | dashboard | `/functions/v1/dashboard/*` |
| `api` | api | `/functions/v1/api/:resource` |
| `upload` | upload | `/functions/v1/upload/*` |
| `notifications` | notifications | `/functions/v1/notifications/*` |
| `ai` | ai | `/functions/v1/ai/*` |
| `approvals` | approvals | `/functions/v1/approvals/*` |
| `webhook` | webhook | `/functions/v1/webhook/*` |

## Prerequisites

- Phase 1 SQL (files 00–10) already applied to your Supabase project.
- Supabase CLI installed and logged in: `supabase login`
- Project linked: `supabase link --project-ref <your-ref>`

## Deploy

```bash
# 1. Configure
cp .env.example .env          # fill in real values

# 2. One-shot (RPCs + secrets + all 9 functions)
npm run deploy
#   — or run the script directly —
bash scripts/deploy.sh
```

### Or deploy manually

```bash
# Apply the business RPCs
supabase db execute --file supabase/sql/10_business_rpcs.sql

# Push secrets
supabase secrets set --env-file .env

# Deploy each function (folder name = function name)
for fn in auth api upload webhook notifications dashboard users ai approvals; do
  supabase functions deploy "$fn" --no-verify-jwt
done
```

> `--no-verify-jwt` is intentional: JWT validation happens inside `_shared/auth.ts`,
> which reads the caller's role from the database (not the JWT claim) so revocations
> apply instantly. Webhook endpoints authenticate with `X-SOI55-Secret` instead.
> `config.toml` sets `verify_jwt = false` per function so the dashboard matches the CLI.

## Environment Variables (.env)

| Variable | Purpose |
|---|---|
| `SUPABASE_URL` | project URL |
| `SUPABASE_ANON_KEY` | anon key (RLS enforced) |
| `SUPABASE_SERVICE_ROLE_KEY` | service role (admin, bypasses RLS — server only) |
| `ALLOWED_ORIGIN` | CORS origin for the frontend |
| `N8N_NOTIFICATION_WEBHOOK_URL` | #18 notification bus |
| `N8N_AI_QUERY_WEBHOOK_URL` | #20 AI Command Brain |
| `N8N_AI_APPROVE_WEBHOOK_URL` | AI trigger-approval |
| `SOI55_WEBHOOK_SECRET` | shared secret (hash stored in webhook_secrets) |
| `PO_CEO_THRESHOLD` | PO value needing CEO approval (default 10000) |
| `PASSWORD_RESET_REDIRECT` | reset landing URL |

## Security model

- **JWT** validated in `auth.ts`; role read from the DB, never trusted from the token.
- **RBAC** via `ROLE_LEVEL` + `hasRole`/`hasMinLevel`.
- **RLS** on reads (userClient); writes use adminClient after an explicit role/outlet guard.
- **Rate limiting**, **audit logging**, **input sanitization**, **idempotency**, and **timing-safe webhook auth** in `_shared/`.

## Business RPCs (`supabase/sql/10_business_rpcs.sql`)

`rpc_inventory_reorder_list`, `rpc_inventory_expiring`, `rpc_sales_summary`, `rpc_sales_trend`, `rpc_forecast_accuracy`, `rpc_labour_summary`, `rpc_finance_pnl`, `rpc_kpi_leaderboard`, `rpc_executive_snapshot` — plus the `webhook_idempotency` table required by `_shared/idempotency.ts`.
