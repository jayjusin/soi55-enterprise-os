/**
 * SOI55 Generic CRUD API — /api/:resource[/:id]
 * Whitelist-driven CRUD for Workflow tables with pagination, filtering,
 * sorting, and search. All queries run through the USER client so RLS
 * is enforced per role/outlet. Writes require appropriate role level.
 *
 *   GET    /api/:resource         list (paginated/filtered/sorted/searched)
 *   GET    /api/:resource/:id     single row
 *   POST   /api/:resource         create
 *   PATCH  /api/:resource/:id     update
 *   DELETE /api/:resource/:id     soft-delete (if supported) or hard-delete
 */
import { corsPreflight, ok, fail, unauthorized, forbidden, notFound, serverError } from "../_shared/response.ts";
import { userClient, adminClient } from "../_shared/supabase.ts";
import { authenticate, hasRole } from "../_shared/auth.ts";
import { parsePagination, sanitizeIdentifier } from "../_shared/validate.ts";
import { audit } from "../_shared/audit.ts";
import { AM_PLUS, HOD_PLUS } from "../_shared/types.ts";
import type { AuthContext, UserRole } from "../_shared/types.ts";

/**
 * Resource registry — the ONLY tables reachable via CRUD.
 *  searchCol : column used for ?search=
 *  writeRoles: minimum roles allowed to POST/PATCH/DELETE
 *  softDelete: has deleted_at column
 *  stampUser : has created_by/updated_by columns
 */
interface ResourceDef {
  table: string;
  searchCol?: string;
  writeRoles: UserRole[];
  softDelete?: boolean;
  stampUser?: boolean;
}
const RESOURCES: Record<string, ResourceDef> = {
  outlets:              { table: "outlets", searchCol: "name", writeRoles: [...HOD_PLUS], softDelete: true, stampUser: true },
  staff:                { table: "staff", searchCol: "full_name", writeRoles: [...AM_PLUS], softDelete: true, stampUser: true },
  shifts:               { table: "shifts", writeRoles: [...AM_PLUS], stampUser: true },
  "attendance-records": { table: "attendance_records", writeRoles: [...AM_PLUS] },
  "leave-requests":     { table: "staff_leave_requests", writeRoles: ["staff","supervisor","area_manager","head_of_department","ceo","managing_director","super_admin"], stampUser: true },
  "sales-transactions": { table: "sales_transactions", writeRoles: [...HOD_PLUS] },
  "cogs-entries":       { table: "cogs_entries", writeRoles: [...AM_PLUS], stampUser: true },
  "financial-health":   { table: "outlet_financial_health", writeRoles: [...HOD_PLUS] },
  forecasts:            { table: "sales_forecasts", writeRoles: [...HOD_PLUS] },
  "finance-tasks":      { table: "finance_tasks", writeRoles: [...AM_PLUS], stampUser: true },
  feedback:             { table: "customer_feedback", searchCol: "original_text", writeRoles: [...AM_PLUS] },
  "review-cases":       { table: "review_cases", writeRoles: [...AM_PLUS] },
  equipment:            { table: "equipment", searchCol: "model", writeRoles: [...AM_PLUS], stampUser: true },
  "maintenance-tickets":{ table: "maintenance_tickets", searchCol: "fault_description", writeRoles: [...AM_PLUS] },
  ingredients:          { table: "ingredients", searchCol: "name", writeRoles: [...HOD_PLUS] },
  suppliers:            { table: "suppliers", searchCol: "name", writeRoles: [...HOD_PLUS], stampUser: true },
  "inventory-stock":    { table: "inventory_stock", writeRoles: [...AM_PLUS] },
  "inventory-batches":  { table: "inventory_batches", writeRoles: [...AM_PLUS], stampUser: true },
  "stock-transfers":    { table: "stock_transfers", writeRoles: [...AM_PLUS] },
  "purchase-orders":    { table: "purchase_orders", writeRoles: [...AM_PLUS], stampUser: true },
  "loyalty-members":    { table: "loyalty_members", searchCol: "full_name", writeRoles: [...HOD_PLUS] },
  coupons:              { table: "coupons", writeRoles: [...HOD_PLUS] },
  "am-schedules":       { table: "am_schedules", writeRoles: [...AM_PLUS], stampUser: true },
  "visit-logs":         { table: "visit_logs", writeRoles: [...AM_PLUS] },
  "daily-kpi":          { table: "daily_kpi", writeRoles: [...AM_PLUS] },
  notifications:        { table: "notifications", writeRoles: [...HOD_PLUS] },
};

function canWrite(ctx: AuthContext, def: ResourceDef): boolean {
  return hasRole(ctx, def.writeRoles);
}

Deno.serve(async (req) => {
  const pre = corsPreflight(req);
  if (pre) return pre;
  const ctx = await authenticate(req);
  if (!ctx) return unauthorized();

  const url = new URL(req.url);
  const segs = (url.pathname.split("/api")[1] ?? "").split("/").filter(Boolean);
  const resourceKey = segs[0];
  const id = segs[1];

  const def = RESOURCES[resourceKey];
  if (!def) return notFound(`Unknown resource '${resourceKey}'. See /openapi for the resource list.`);

  const db = userClient(ctx.jwt); // RLS enforced
  const admin = adminClient();

  try {
    // ── LIST ─────────────────────────────────────────────────
    if (req.method === "GET" && !id) {
      const p = parsePagination(url);
      let q = db.from(def.table).select("*", { count: "exact" });
      if (def.softDelete) q = q.is("deleted_at", null);
      for (const [col, val] of Object.entries(p.filters)) {
        const c = sanitizeIdentifier(col);
        if (c) q = q.eq(c, val);
      }
      if (p.search && def.searchCol) q = q.ilike(def.searchCol, `%${p.search}%`);
      const sortCol = p.sortBy && sanitizeIdentifier(p.sortBy) ? p.sortBy : "created_at";
      q = q.order(sortCol, { ascending: p.sortDir === "asc", nullsFirst: false })
           .range((p.page - 1) * p.pageSize, p.page * p.pageSize - 1);
      const { data, error, count } = await q;
      if (error) return fail("QUERY_ERROR", error.message, 400);
      return ok(data, { page: p.page, pageSize: p.pageSize, total: count ?? 0, totalPages: Math.ceil((count ?? 0) / p.pageSize) });
    }

    // ── READ ONE ─────────────────────────────────────────────
    if (req.method === "GET" && id) {
      let q = db.from(def.table).select("*").eq("id", id);
      if (def.softDelete) q = q.is("deleted_at", null);
      const { data, error } = await q.maybeSingle();
      if (error) return fail("QUERY_ERROR", error.message, 400);
      if (!data) return notFound();
      return ok(data);
    }

    // ── CREATE ───────────────────────────────────────────────
    if (req.method === "POST" && !id) {
      if (!canWrite(ctx, def)) return forbidden(`Your role cannot create ${resourceKey}`);
      const body = await req.json();
      if (def.stampUser) body.created_by = ctx.userId;
      const { data, error } = await admin.from(def.table).insert(body).select().single();
      if (error) return fail("INSERT_ERROR", error.message, 400);
      audit({ action: "insert", tableName: def.table, recordId: String(data.id ?? ""), outletId: data.outlet_id ?? null, userId: ctx.userId, event: `create_${resourceKey}`, req });
      return ok(data, undefined, 201);
    }

    // ── UPDATE ───────────────────────────────────────────────
    if (req.method === "PATCH" && id) {
      if (!canWrite(ctx, def)) return forbidden(`Your role cannot update ${resourceKey}`);
      const body = await req.json();
      delete body.id; delete body.created_at; delete body.created_by;
      if (def.stampUser) body.updated_by = ctx.userId;
      const { data, error } = await admin.from(def.table).update(body).eq("id", id).select().maybeSingle();
      if (error) return fail("UPDATE_ERROR", error.message, 400);
      if (!data) return notFound();
      audit({ action: "update", tableName: def.table, recordId: id, outletId: data.outlet_id ?? null, userId: ctx.userId, event: `update_${resourceKey}`, newValues: body, req });
      return ok(data);
    }

    // ── DELETE ───────────────────────────────────────────────
    if (req.method === "DELETE" && id) {
      if (!canWrite(ctx, def)) return forbidden(`Your role cannot delete ${resourceKey}`);
      if (def.softDelete) {
        const { error } = await admin.from(def.table)
          .update({ deleted_at: new Date().toISOString(), deleted_by: ctx.userId }).eq("id", id);
        if (error) return fail("DELETE_ERROR", error.message, 400);
      } else {
        const { error } = await admin.from(def.table).delete().eq("id", id);
        if (error) return fail("DELETE_ERROR", error.message, 400);
      }
      audit({ action: "delete", tableName: def.table, recordId: id, userId: ctx.userId, event: `delete_${resourceKey}`, req });
      return ok({ deleted: true, id, soft: !!def.softDelete });
    }

    return fail("METHOD_NOT_ALLOWED", `${req.method} not supported on ${resourceKey}`, 405);
  } catch (e) {
    console.error("[api]", e);
    return serverError();
  }
});
