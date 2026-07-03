/**
 * Sliding-window rate limiter backed by webhook_rate_limits table.
 * Default: 100 requests / 60s per (identity, path).
 */
import { adminClient } from "./supabase.ts";

export async function checkRateLimit(
  identity: string,
  path: string,
  limit = 100,
  windowSeconds = 60,
): Promise<boolean> {
  const admin = adminClient();
  const hash = await sha256(identity);
  const windowStart = new Date(Date.now() - windowSeconds * 1000).toISOString();

  const { data: existing } = await admin
    .from("webhook_rate_limits")
    .select("request_count, window_start, blocked_until")
    .eq("ip_hash", hash)
    .eq("path", path)
    .maybeSingle();

  if (existing?.blocked_until && new Date(existing.blocked_until) > new Date()) return false;

  if (!existing || existing.window_start < windowStart) {
    await admin.from("webhook_rate_limits").upsert({
      ip_hash: hash, path, request_count: 1, window_start: new Date().toISOString(), blocked_until: null,
    });
    return true;
  }

  if (existing.request_count >= limit) {
    await admin.from("webhook_rate_limits").update({
      blocked_until: new Date(Date.now() + windowSeconds * 1000).toISOString(),
    }).eq("ip_hash", hash).eq("path", path);
    return false;
  }

  await admin.from("webhook_rate_limits")
    .update({ request_count: existing.request_count + 1 })
    .eq("ip_hash", hash).eq("path", path);
  return true;
}

export async function sha256(s: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
