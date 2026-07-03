/**
 * X-SOI55-Secret validation for machine-to-machine calls (n8n → edge, edge → n8n).
 * Compares SHA-256(provided) against webhook_secrets.secret_hash.
 */
import { adminClient } from "./supabase.ts";
import { sha256 } from "./rate-limit.ts";

export async function validateWebhookSecret(req: Request, secretName = "soi55_main_webhook"): Promise<boolean> {
  const provided = req.headers.get("x-soi55-secret");
  if (!provided) return false;

  const admin = adminClient();
  const { data } = await admin
    .from("webhook_secrets")
    .select("secret_hash, is_active, expires_at")
    .eq("name", secretName)
    .maybeSingle();

  if (!data || !data.is_active) return false;
  if (data.expires_at && new Date(data.expires_at) < new Date()) return false;

  const providedHash = await sha256(provided);
  return timingSafeEqual(providedHash, data.secret_hash);
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
