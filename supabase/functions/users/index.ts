/**
 * SOI55 Users API — /users/*
 *   GET   /me                       own profile
 *   PATCH /me                       update own profile (safe fields only)
 *   GET   /me/permissions           own outlet permissions
 *   GET   /users                    list users (HOD+; AM sees own outlets)
 *   GET   /users/:id                single user
 *   PATCH /users/:id/role           change role (executives only)
 *   POST  /users/:id/outlets        grant outlet permission (executives only)
 *   DELETE /users/:id/outlets/:oid  revoke outlet permission
 *   GET   /area-managers            list AMs with their outlets
 */
import { corsPreflight, ok, fail, unauthorized, forbidden, notFound, serverError } from "../_shared/response.ts";
import { adminClient, userClient } from "../_shared/supabase.ts";
import { authenticate, hasRole } from "../_shared/auth.ts";
import { parsePagination, sanitizeText, isUuid } from "../_shared/validate.ts";
import { audit } from "../_shared/audit.ts";
import { EXEC_ROLES, HOD_PLUS } from "../_shared/types.ts";
import type { UserRole } from "../_shared/types.ts";

const SAFE_SELF_FIELDS = ["preferred_name", "phone", "whatsapp_number", "telegram_chat_id", "fcm_token", "avatar_url", "emergency_contact"];
const VALID_ROLES: UserRole[] = ["super_admin","managing_director","ceo","head_of_department","area_manager","supervisor","staff","vendor","investor"];

Deno.serve(async (req) => {
  const pre = corsPreflight(req);
  if (pre) return pre;

  const ctx = await authenticate(req);
  if (!ctx) return unauthorized();

  const url = new URL(req.url);
  const segments = (url.pathname.split("/users")[1] ?? "/").split("/").filter(Boolean);

  try {
    // ── /me ──────────────────────────────────────────────────
    if (segments[0] === "me") {
      const db = userClient(ctx.jwt); // RLS applies

      if (req.method === "GET" && segments.length === 1) {
        const { data, error } = await db.from("users")
          .select("id, employee_id, full_name, preferred_name, email, phone, role, department, outlet_id, area_manager_id, whatsapp_number, telegram_chat_id, avatar_url, last_login_at, mfa_enabled, created_at")
          .eq("id", ctx.userId).single();
        if (error) return serverError(error.message);
        return ok(data);
      }

      if (req.method === "PATCH" && segments.length === 1) {
        const body = await req.json();
        const updates: Record<string, string> = {};
        for (const f of SAFE_SELF_FIELDS) {
          if (body[f] !== undefined) updates[f] = sanitizeText(body[f], 500);
        }
        if (Object.keys(updates).length === 0) return fail("VALIDATION", "No updatable fields provided");
        const admin = adminClient();
        const { data, error } = await admin.from("users").update({ ...updates, updated_by: ctx.userId })
          .eq("id", ctx.userId).select().single();
        if (error) return serverError(error.message);
        audit({ action: "update", tableName: "users", recordId: ctx.userId, userId: ctx.userId, event: "profile_update", newValues: updates, req });
        return ok(data);
      }

      if (req.method === "GET" && segments[1] === "permissions") {
        const db2 = userClient(ctx.jwt);
        const { data, error } = await db2.from("user_outlet_permissions")
          .select("outlet_id, can_read, can_write, can_approve, expires_at, outlets(name)")
          .eq("user_id", ctx.userId);
        if (error) return serverError(error.message);
        return ok({ default_outlet: ctx.outletId, role: ctx.role, explicit_grants: data });
      }
    }

    // ── /users ───────────────────────────────────────────────
    if (segments[0] === "users") {
      // List
      if (req.method === "GET" && segments.length === 1) {
        if (!hasRole(ctx, [...HOD_PLUS, "area_manager", "supervisor"])) return forbidden();
        const p = parsePagination(url);
        const db = userClient(ctx.jwt); // RLS scopes what they can see
        let q = db.from("users")
          .select("id, employee_id, full_name, email, role, department, outlet_id, is_active, last_login_at", { count: "exact" })
          .is("deleted_at", null);
        if (p.search) q = q.ilike("full_name", `%${p.search}%`);
        if (p.filters.role) q = q.eq("role", p.filters.role);
        if (p.filters.outlet_id) q = q.eq("outlet_id", p.filters.outlet_id);
        q = q.order(p.sortBy || "full_name", { ascending: p.sortDir === "asc" })
             .range((p.page - 1) * p.pageSize, p.page * p.pageSize - 1);
        const { data, error, count } = await q;
        if (error) return serverError(error.message);
        return ok(data, { page: p.page, pageSize: p.pageSize, total: count ?? 0, totalPages: Math.ceil((count ?? 0) / p.pageSize) });
      }

      // Single user
      if (req.method === "GET" && segments.length === 2 && isUuid(segments[1])) {
        const db = userClient(ctx.jwt);
        const { data, error } = await db.from("users")
          .select("id, employee_id, full_name, email, phone, role, department, outlet_id, is_active, created_at, last_login_at")
          .eq("id", segments[1]).is("deleted_at", null).maybeSingle();
        if (error) return serverError(error.message);
        if (!data) return notFound("User not found or not visible to your role");
        return ok(data);
      }

      // Role change — executives only
      if (req.method === "PATCH" && segments[2] === "role" && isUuid(segments[1])) {
        if (!hasRole(ctx, EXEC_ROLES)) return forbidden("Only executives can change roles");
        const body = await req.json();
        if (!VALID_ROLES.includes(body.role)) return fail("VALIDATION", `Invalid role. Must be one of: ${VALID_ROLES.join(", ")}`);
        const admin = adminClient();
        const { data, error } = await admin.from("users")
          .update({ role: body.role, updated_by: ctx.userId })
          .eq("id", segments[1]).select("id, full_name, role").single();
        if (error) return serverError(error.message);
        audit({ action: "update", tableName: "users", recordId: segments[1], userId: ctx.userId, event: "role_change", summary: `Role → ${body.role}`, req });
        return ok(data);
      }

      // Grant outlet permission
      if (req.method === "POST" && segments[2] === "outlets" && isUuid(segments[1])) {
        if (!hasRole(ctx, EXEC_ROLES)) return forbidden();
        const body = await req.json();
        if (!body.outlet_id) return fail("VALIDATION", "Missing outlet_id");
        const admin = adminClient();
        const { data, error } = await admin.from("user_outlet_permissions").upsert({
          user_id: segments[1], outlet_id: String(body.outlet_id),
          can_read: body.can_read !== false, can_write: !!body.can_write, can_approve: !!body.can_approve,
          granted_by: ctx.userId, expires_at: body.expires_at ?? null,
        }).select().single();
        if (error) return serverError(error.message);
        audit({ action: "insert", tableName: "user_outlet_permissions", recordId: data.id, userId: ctx.userId, event: "permission_grant", req });
        return ok(data, undefined, 201);
      }

      // Revoke outlet permission
      if (req.method === "DELETE" && segments[2] === "outlets" && segments[3]) {
        if (!hasRole(ctx, EXEC_ROLES)) return forbidden();
        const admin = adminClient();
        const { error } = await admin.from("user_outlet_permissions")
          .delete().eq("user_id", segments[1]).eq("outlet_id", segments[3]);
        if (error) return serverError(error.message);
        audit({ action: "delete", tableName: "user_outlet_permissions", userId: ctx.userId, event: "permission_revoke", summary: `${segments[1]} @ ${segments[3]}`, req });
        return ok({ revoked: true });
      }
    }

    // ── /area-managers ───────────────────────────────────────
    if (segments[0] === "area-managers" && req.method === "GET") {
      const db = userClient(ctx.jwt);
      const { data, error } = await db.from("area_managers")
        .select("id, full_name, employee_id, region, is_active, outlets(id, name, short_code)")
        .eq("is_active", true).order("full_name");
      if (error) return serverError(error.message);
      return ok(data);
    }

    return fail("NOT_FOUND", "Unknown route", 404);
  } catch (e) {
    console.error("[users]", e);
    return serverError();
  }
});
