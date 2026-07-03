#!/usr/bin/env bash
# SOI55 Enterprise OS — Backend Phase 2 one-shot deploy
set -euo pipefail

FUNCTIONS=(auth api upload webhook notifications dashboard users ai approvals)

echo "==> 1. Applying business RPCs (10_business_rpcs.sql)"
supabase db execute --file supabase/sql/10_business_rpcs.sql

echo "==> 2. Setting Edge Function secrets from .env"
if [ -f .env ]; then
  supabase secrets set --env-file .env
else
  echo "   ! .env not found — copy .env.example to .env and fill in values first."
  exit 1
fi

echo "==> 3. Deploying ${#FUNCTIONS[@]} Edge Functions"
for fn in "${FUNCTIONS[@]}"; do
  echo "   - deploying $fn"
  supabase functions deploy "$fn" --no-verify-jwt
done

echo "==> Done. All functions deployed."
