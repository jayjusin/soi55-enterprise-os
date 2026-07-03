/**
 * SOI55 Notifications API — /notifications/*
 *   GET   /                       list caller's notifications (paginated, ?status=unread)
 *   GET   /unread-count           unread badge count
 *   PATCH /:id/read               mark one read
 *   POST  /read-all               mark all read
 *   POST  /send                   enqueue a notification → routes to #18 event bus (HOD+)
 *   GET   /preferences            caller's channel preferences
 *   PATCH /preferences            update channel preferences
 *
 * /send does NOT deliver directly — it POSTs the event to the n8n #18
 * Notification Center webhook, which performs AI prioritisation and
 * multi-channel (push/whatsapp/email/telegram/sms) fan-out.
 */
import { corsPreflight, ok, fail, unauthorized, forbidden, notFound, serverError } from "../_shared/response.ts";
import { userClient, adminClient } from "../_shared/supabase.ts";
import { authenticate, hasRole } from "../_shared/auth.ts";
import { parsePagination, sanitizeText, isUuid } from "../_shared/validate.ts";
import { HOD_PLUS } from "../_shared/types.ts";
import { audit } from "../_shared/audit.ts";

const N8N_NOTIFY_WEBHOOK = Deno.env.get("N8N_NOTIFICATION_WEBHOOK_URL")!;
const SOI55_SECRET = Deno.env.get("SOI55_WEBHOOK_SECRET")!;

Deno.serve(async (req) => {
  const pre = corsPreflight(req);
  if (pre) return pre;
  const ctx = await authenticate(req);
  if (!ctx) return unauthorized();

  const url = new URL(req.url);
  const segs = (url.pathname.split("/notifications")[1] ?? "/").split("/").filter(Boolean);
  const db = userClient(ctx.jwt);
  const admin = adminClient();

  try {
    // ── GET / (list) ─────────────────────────────────────────
    if (req.method === "GET" && segs.length === 0) {
      const p = parsePagination(url);
      let q = db.from("notifications")
        .select("id, module, title, body, priority, status, action_url, action_required, occurred_at", { count: "exact" });
      if (p.filters.status) q = q.eq("status", p.filters.status);
      if (p.filters.module) q = q.eq("module", p.filters.module);
      q = q.order("occurred_at", { ascending: false }).range((p.page - 1) * p.pageSize, p.page * p.pageSize - 1);
      const { data, error, count } = await q;
      if (error) return serverError(error.message);
      return ok(data, { page: p.page, pageSize: p.pageSize, total: count ?? 0, totalPages: Math.ceil((count ?? 0) / p.pageSize) });
    }

    // ── GET /unread-count ────────────────────────────────────
    if (req.method === "GET" && segs[0] === "unread-count") {
      const { count } = await db.from("notifications").select("id", { count: "exact", head: true }).eq("status", "unread");
      return ok({ unread: count ?? 0 });
    }

    // ── PATCH /:id/read ──────────────────────────────────────
    if (req.method === "PATCH" && isUuid(segs[0]) && segs[1] === "read") {
      const { data, error } = await db.from("notifications")
        .update({ status: "read", read_at: new Date().toISOString() }).eq("id", segs[0]).select().maybeSingle();
      if (error) return serverError(error.message);
      if (!data) return notFound();
      return ok(data);
    }

    // ── POST /read-all ───────────────────────────────────────
    if (req.method === "POST" && segs[0] === "read-all") {
      const { error } = await db.from("notifications")
        .update({ status: "read", read_at: new Date().toISOString() }).eq("status", "unread");
      if (error) return serverError(error.message);
      return ok({ marked_read: true });
    }

    // ── GET/PATCH /preferences ───────────────────────────────
    if (segs[0] === "preferences") {
      if (req.method === "GET") {
        const { data, error } = await db.from("notification_preferences").select("*").eq("user_id", ctx.userId);
        if (error) return serverError(error.message);
        return ok(data);
      }
      if (req.method === "PATCH") {
        const body = await req.json();
        if (!body.module) return fail("VALIDATION", "Missing module");
        const { data, error } = await admin.from("notification_preferences").upsert({
          user_id: ctx.userId, module: String(body.module),
          push: body.push ?? true, whatsapp: body.whatsapp ?? false, email: body.email ?? true,
          telegram: body.telegram ?? false, sms: body.sms ?? false,
          min_priority: body.min_priority ?? "low",
        }).select().single();
        if (error) return serverError(error.message);
        return ok(data);
      }
    }

    // ── POST /send (→ n8n #18) ───────────────────────────────
    if (req.method === "POST" && segs[0] === "send") {
      if (!hasRole(ctx, HOD_PLUS)) return forbidden("Only HOD+ may broadcast notifications");
      const body = await req.json();
      if (!body.title || !body.body || !body.module) return fail("VALIDATION", "title, body, module required");
      const event = {
        source_workflow: "edge:notifications",
        event_type: body.event_type ?? "manual_broadcast",
        module: String(body.module),
        outlet_id: body.outlet_id ?? null,
        title: sanitizeText(body.title, 200),
        body: sanitizeText(body.body, 2000),
        priority: body.priority ?? "medium",
        recipient_roles: body.recipient_roles ?? null,
        recipient_user_id: body.recipient_user_id ?? null,
        metadata: body.metadata ?? {},
        action_required: !!body.action_required,
      };
      const resp = await fetch(N8N_NOTIFY_WEBHOOK, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-SOI55-Secret": SOI55_SECRET },
        body: JSON.stringify(event),
      });
      if (!resp.ok) return fail("N8N_ERROR", `Notification bus returned ${resp.status}`, 502);
      audit({ action: "insert", tableName: "notifications", userId: ctx.userId, event: "notification_broadcast", summary: event.title, req });
      return ok({ queued: true, routed_to: "#18 Notification Center" }, undefined, 202);
    }

    return fail("NOT_FOUND", "Unknown notifications route", 404);
  } catch (e) {
    console.error("[notifications]", e);
    return serverError();
  }
});
