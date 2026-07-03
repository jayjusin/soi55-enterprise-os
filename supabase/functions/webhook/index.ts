/**
 * SOI55 Webhooks API — /webhook/*
 * n8n-FACING inbound endpoints. Authenticated by X-SOI55-Secret (NOT JWT).
 * Provides idempotency, retry logging, and a durable event record so n8n
 * workflows have a single, audited ingress into Supabase.
 *
 *   POST /ingest          generic durable event sink (idempotent)
 *   POST /workflow-status  n8n reports execution success/failure → error_logs
 *   POST /retry-log        record a retry attempt
 *
 * Machine-to-machine only. No user JWT. Rate-limited per source IP.
 */
import { corsPreflight, ok, fail, unauthorized, serverError } from "../_shared/response.ts";
import { adminClient } from "../_shared/supabase.ts";
import { validateWebhookSecret } from "../_shared/webhook-auth.ts";
import { checkRateLimit } from "../_shared/rate-limit.ts";
import { checkIdempotency, storeIdempotency } from "../_shared/idempotency.ts";
import { sanitizeText } from "../_shared/validate.ts";

Deno.serve(async (req) => {
  const pre = corsPreflight(req);
  if (pre) return pre;

  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";
  if (!(await checkRateLimit(ip, "/webhooks", 300, 60))) return fail("RATE_LIMITED", "Rate limit exceeded", 429);

  // Machine auth — X-SOI55-Secret only
  if (!(await validateWebhookSecret(req))) return unauthorized("Invalid or missing X-SOI55-Secret");

  const url = new URL(req.url);
  const path = (url.pathname.split("/webhook")[1] ?? "/").replace(/\/$/, "");
  const admin = adminClient();

  try {
    // Idempotency: replay stored response if key seen within 24h
    const { replay, key } = await checkIdempotency(req);
    if (replay) return replay;

    const body = await req.json();

    // ── POST /ingest ─────────────────────────────────────────
    if (req.method === "POST" && path === "/ingest") {
      if (!body.table || !body.record) return fail("VALIDATION", "table and record required");
      const allowed = ["sales_transactions", "customer_feedback", "attendance_records", "maintenance_tickets", "bank_transactions", "review_cases"];
      if (!allowed.includes(body.table)) return fail("VALIDATION", `Table '${body.table}' not permitted for ingest`);
      const { data, error } = await admin.from(body.table)
        .upsert(body.record, body.on_conflict ? { onConflict: body.on_conflict } : undefined)
        .select().maybeSingle();
      if (error) {
        await admin.from("error_logs").insert({
          workflow_name: sanitizeText(body.source_workflow ?? "unknown", 100),
          error_type: "db_write", severity: "high",
          error_message: error.message, node_name: "webhook/ingest",
        });
        return fail("INGEST_ERROR", error.message, 400);
      }
      const resBody = JSON.stringify({ success: true, data });
      if (key) await storeIdempotency(key, 200, resBody);
      return new Response(resBody, { status: 200, headers: { "Content-Type": "application/json" } });
    }

    // ── POST /workflow-status ────────────────────────────────
    if (req.method === "POST" && path === "/workflow-status") {
      if (!body.workflow_name || !body.status) return fail("VALIDATION", "workflow_name and status required");
      if (body.status === "error") {
        await admin.from("error_logs").insert({
          workflow_name: sanitizeText(body.workflow_name, 100),
          workflow_id: body.workflow_id ?? null,
          execution_id: body.execution_id ?? null,
          error_type: sanitizeText(body.error_type ?? "workflow", 50),
          severity: body.severity ?? "high",
          error_message: sanitizeText(body.error_message ?? "Unknown error", 2000),
          error_stack: sanitizeText(body.error_stack ?? "", 5000),
          node_name: sanitizeText(body.node_name ?? "", 200),
          outlet_id: body.outlet_id ?? null,
          retry_count: Number(body.retry_count) || 0,
        });
      }
      const resBody = JSON.stringify({ success: true, logged: true });
      if (key) await storeIdempotency(key, 200, resBody);
      return new Response(resBody, { status: 200, headers: { "Content-Type": "application/json" } });
    }

    // ── POST /retry-log ──────────────────────────────────────
    if (req.method === "POST" && path === "/retry-log") {
      await admin.from("error_logs").update({ retry_count: Number(body.retry_count) || 0 })
        .eq("execution_id", body.execution_id ?? "");
      return ok({ recorded: true });
    }

    return fail("NOT_FOUND", "Unknown webhook route", 404);
  } catch (e) {
    console.error("[webhook]", e);
    return serverError();
  }
});
