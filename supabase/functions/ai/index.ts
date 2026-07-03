/**
 * SOI55 AI API — /ai/*
 *   POST /query           NL query → n8n #20 AI Command Brain
 *   POST /context         build multi-module context via ai_fetch_context_data RPC
 *   GET  /recommendations latest AI recommendations from exec dashboard + health
 *   GET  /predictions     forecast + closure-warning predictions
 *   GET  /history         caller's command history (paginated)
 *   POST /trigger-approve executive approves a queued workflow trigger
 *
 * /query proxies to the #20 webhook (role + outlet scope injected server-side
 * so the client cannot escalate scope). All AI workflow triggers remain
 * gated behind CEO/MD approval via ai_workflow_trigger_requests.
 */
import { corsPreflight, ok, fail, unauthorized, forbidden, serverError } from "../_shared/response.ts";
import { userClient, adminClient } from "../_shared/supabase.ts";
import { authenticate, hasRole } from "../_shared/auth.ts";
import { parsePagination, sanitizeText, isUuid } from "../_shared/validate.ts";
import { checkRateLimit } from "../_shared/rate-limit.ts";
import { EXEC_ROLES } from "../_shared/types.ts";
import { audit } from "../_shared/audit.ts";

const N8N_AI_QUERY_WEBHOOK = Deno.env.get("N8N_AI_QUERY_WEBHOOK_URL")!;
const N8N_AI_APPROVE_WEBHOOK = Deno.env.get("N8N_AI_APPROVE_WEBHOOK_URL")!;
const SOI55_SECRET = Deno.env.get("SOI55_WEBHOOK_SECRET")!;

Deno.serve(async (req) => {
  const pre = corsPreflight(req);
  if (pre) return pre;
  const ctx = await authenticate(req);
  if (!ctx) return unauthorized();

  const url = new URL(req.url);
  const path = (url.pathname.split("/ai")[1] ?? "/").replace(/\/$/, "");
  const db = userClient(ctx.jwt);
  const admin = adminClient();

  try {
    // ── POST /query (→ #20) ──────────────────────────────────
    if (req.method === "POST" && path === "/query") {
      if (!(await checkRateLimit(ctx.userId, "/ai/query", 20, 60))) return fail("RATE_LIMITED", "AI query limit reached", 429);
      const body = await req.json();
      if (!body.query) return fail("VALIDATION", "Missing query");
      // Scope is derived from the authenticated context — client cannot override
      const payload = {
        query: sanitizeText(body.query, 1000),
        role: ctx.role,
        user_id: ctx.userId,
        outlet_id: ctx.role === "area_manager" || ctx.role === "supervisor" || ctx.role === "staff" ? ctx.outletId : (body.outlet_id ?? null),
      };
      const resp = await fetch(N8N_AI_QUERY_WEBHOOK, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-SOI55-Secret": SOI55_SECRET },
        body: JSON.stringify(payload),
      });
      if (!resp.ok) return fail("N8N_ERROR", `AI Command Brain returned ${resp.status}`, 502);
      const result = await resp.json();
      audit({ action: "insert", tableName: "command_history", userId: ctx.userId, event: "ai_query", summary: payload.query.slice(0, 80), req });
      return ok(result);
    }

    // ── POST /context (RPC) ──────────────────────────────────
    if (req.method === "POST" && path === "/context") {
      const body = await req.json();
      const modules = Array.isArray(body.modules) ? body.modules : ["sales"];
      // Non-executives are pinned to their own outlet
      const outletScope = hasRole(ctx, [...EXEC_ROLES, "head_of_department"]) ? (body.outlet_scope ?? null) : ctx.outletId;
      const { data, error } = await admin.rpc("ai_fetch_context_data", {
        p_modules: modules,
        p_outlet_scope: outletScope,
        p_time_scope: ["today", "week", "month"].includes(body.time_scope) ? body.time_scope : "today",
      });
      if (error) return fail("RPC_ERROR", error.message, 400);
      return ok(data);
    }

    // ── GET /recommendations ─────────────────────────────────
    if (req.method === "GET" && path === "/recommendations") {
      const { data: exec } = await admin.from("executive_dashboard")
        .select("ai_recommendations, ai_top_risks, ai_top_opportunities, captured_at")
        .order("captured_at", { ascending: false }).limit(1).maybeSingle();
      const { data: health } = await db.from("outlet_financial_health")
        .select("outlet_id, classification, ai_recommendations, ai_diagnosis, for_date")
        .in("classification", ["orange", "red"]).order("for_date", { ascending: false }).limit(10);
      return ok({ executive: exec, outlet_recommendations: health ?? [] });
    }

    // ── GET /predictions ─────────────────────────────────────
    if (req.method === "GET" && path === "/predictions") {
      const outletId = url.searchParams.get("outlet_id");
      let fq = db.from("sales_forecasts")
        .select("outlet_id, horizon, forecast_date, forecast_revenue, forecast_low, forecast_high, confidence_score, ai_narrative")
        .gte("forecast_date", new Date().toISOString().slice(0, 10));
      if (outletId) fq = fq.eq("outlet_id", outletId);
      const { data: forecasts } = await fq.order("forecast_date").limit(50);
      const { data: warnings } = await db.from("outlet_closure_warnings")
        .select("outlet_id, warning_date, consecutive_loss_days, projected_monthly_loss, recommendation")
        .eq("status", "active").order("warning_date", { ascending: false });
      return ok({ forecasts: forecasts ?? [], closure_warnings: warnings ?? [] });
    }

    // ── GET /history ─────────────────────────────────────────
    if (req.method === "GET" && path === "/history") {
      const p = parsePagination(url);
      const { data, error, count } = await db.from("command_history")
        .select("id, query, intent, answer, confidence_score, total_latency_ms, created_at", { count: "exact" })
        .order("created_at", { ascending: false }).range((p.page - 1) * p.pageSize, p.page * p.pageSize - 1);
      if (error) return serverError(error.message);
      return ok(data, { page: p.page, pageSize: p.pageSize, total: count ?? 0, totalPages: Math.ceil((count ?? 0) / p.pageSize) });
    }

    // ── POST /trigger-approve (executives) ───────────────────
    if (req.method === "POST" && path === "/trigger-approve") {
      if (!hasRole(ctx, EXEC_ROLES)) return forbidden("Only CEO/MD may approve workflow triggers");
      const body = await req.json();
      if (!isUuid(body.trigger_request_id)) return fail("VALIDATION", "Invalid trigger_request_id");
      const decision = body.decision === "approved" ? "approved" : "rejected";

      const { data: reqRow, error: rErr } = await admin.from("ai_workflow_trigger_requests")
        .select("*").eq("id", body.trigger_request_id).eq("status", "pending").maybeSingle();
      if (rErr) return serverError(rErr.message);
      if (!reqRow) return fail("NOT_FOUND", "Trigger request not found or already decided", 404);
      if (new Date(reqRow.expires_at) < new Date()) return fail("EXPIRED", "Trigger request has expired", 410);

      await admin.from("ai_workflow_trigger_requests").update({
        status: decision, approved_by: ctx.userId, approved_at: new Date().toISOString(),
        rejected_reason: decision === "rejected" ? sanitizeText(body.notes, 500) : null,
      }).eq("id", body.trigger_request_id);

      let execId: string | null = null;
      if (decision === "approved") {
        const resp = await fetch(N8N_AI_APPROVE_WEBHOOK, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-SOI55-Secret": SOI55_SECRET },
          body: JSON.stringify({ trigger_request_id: body.trigger_request_id, approved_by: ctx.userId, workflow_webhook: reqRow.workflow_webhook, payload: reqRow.trigger_payload }),
        });
        if (resp.ok) { execId = (await resp.json())?.execution_id ?? null; }
        await admin.from("ai_workflow_trigger_requests").update({ executed_at: new Date().toISOString(), execution_id: execId }).eq("id", body.trigger_request_id);
      }
      audit({ action: decision === "approved" ? "approve" : "reject", tableName: "ai_workflow_trigger_requests", recordId: body.trigger_request_id, userId: ctx.userId, event: "ai_trigger_decision", summary: `${decision} ${reqRow.workflow_name}`, req });
      return ok({ decision, workflow: reqRow.workflow_name, execution_id: execId });
    }

    return fail("NOT_FOUND", "Unknown AI route", 404);
  } catch (e) {
    console.error("[ai]", e);
    return serverError();
  }
});
