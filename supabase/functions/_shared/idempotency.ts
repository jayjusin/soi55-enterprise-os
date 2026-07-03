/**
 * Idempotency via X-Idempotency-Key header.
 * Stores response for 24h; replays identical response on duplicate keys.
 * Requires table: webhook_idempotency (created in 10_business_rpcs.sql)
 */
import { adminClient } from "./supabase.ts";

export async function checkIdempotency(req: Request): Promise<{ replay: Response | null; key: string | null }> {
  const key = req.headers.get("x-idempotency-key");
  if (!key || key.length > 128) return { replay: null, key: null };

  const admin = adminClient();
  const { data } = await admin
    .from("webhook_idempotency")
    .select("response_status, response_body")
    .eq("idempotency_key", key)
    .gt("expires_at", new Date().toISOString())
    .maybeSingle();

  if (data) {
    return {
      replay: new Response(data.response_body, {
        status: data.response_status,
        headers: { "Content-Type": "application/json", "X-Idempotent-Replay": "true" },
      }),
      key,
    };
  }
  return { replay: null, key };
}

export async function storeIdempotency(key: string, status: number, body: string): Promise<void> {
  const admin = adminClient();
  await admin.from("webhook_idempotency").upsert({
    idempotency_key: key,
    response_status: status,
    response_body: body,
    expires_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
  });
}
