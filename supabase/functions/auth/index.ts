/**
 * SOI55 Auth API — /auth/*
 * Routes:
 *   POST /login             email+password sign-in
 *   POST /logout            revoke session
 *   POST /refresh           exchange refresh token
 *   POST /password-reset    trigger reset email
 *   POST /magic-link        trigger magic-link email
 *   GET  /session           validate current session + profile
 *   GET  /validate-role     ?required=area_manager — role gate check
 *   GET  /validate-outlet   ?outlet_id=X — outlet permission check
 *
 * Login/refresh/reset wrap Supabase Auth so the frontend has one API surface,
 * and so every auth event lands in login_history + audit_log.
 */
import { corsPreflight, ok, fail, unauthorized, forbidden, rateLimited, serverError } from "../_shared/response.ts";
import { adminClient } from "../_shared/supabase.ts";
import { authenticate, hasMinLevel, canAccessOutlet } from "../_shared/auth.ts";
import { checkRateLimit } from "../_shared/rate-limit.ts";
import { requireFields, sanitizeText } from "../_shared/validate.ts";
import { audit } from "../_shared/audit.ts";
import type { UserRole } from "../_shared/types.ts";

Deno.serve(async (req) => {
  const pre = corsPreflight(req);
  if (pre) return pre;

  const url = new URL(req.url);
  const path = url.pathname.split("/auth")[1] ?? "/";
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";

  try {
    // ── POST /login ──────────────────────────────────────────
    if (req.method === "POST" && path === "/login") {
      if (!(await checkRateLimit(ip, "/auth/login", 10, 60))) return rateLimited();
      const body = await req.json();
      const missing = requireFields(body, ["email", "password"]);
      if (missing) return fail("VALIDATION", missing);

      const admin = adminClient();
      const { data, error } = await admin.auth.signInWithPassword({
        email: sanitizeText(body.email, 254),
        password: String(body.password),
      });

      const success = !error && !!data.session;
      // login_history entry — success or failure
      const { data: prof } = success
        ? await admin.from("users").select("id").eq("id", data.user!.id).single()
        : { data: null };
      if (prof) {
        await admin.from("login_history").insert({
          user_id: prof.id, ip_address: ip,
          user_agent: req.headers.get("user-agent"),
          login_success: success, failure_reason: error?.message ?? null,
        });
        await admin.from("users").update({ last_login_at: new Date().toISOString() }).eq("id", prof.id);
        audit({ action: "login", tableName: "users", recordId: prof.id, userId: prof.id, event: "user_login", req });
      }
      if (error) return fail("AUTH_FAILED", "Invalid email or password", 401);

      return ok({
        access_token: data.session!.access_token,
        refresh_token: data.session!.refresh_token,
        expires_at: data.session!.expires_at,
        user: { id: data.user!.id, email: data.user!.email },
      });
    }

    // ── POST /refresh ────────────────────────────────────────
    if (req.method === "POST" && path === "/refresh") {
      const body = await req.json();
      if (!body.refresh_token) return fail("VALIDATION", "Missing refresh_token");
      const admin = adminClient();
      const { data, error } = await admin.auth.refreshSession({ refresh_token: String(body.refresh_token) });
      if (error || !data.session) return unauthorized("Refresh token invalid or expired");
      return ok({
        access_token: data.session.access_token,
        refresh_token: data.session.refresh_token,
        expires_at: data.session.expires_at,
      });
    }

    // ── POST /password-reset ─────────────────────────────────
    if (req.method === "POST" && path === "/password-reset") {
      if (!(await checkRateLimit(ip, "/auth/reset", 3, 300))) return rateLimited();
      const body = await req.json();
      if (!body.email) return fail("VALIDATION", "Missing email");
      const admin = adminClient();
      await admin.auth.resetPasswordForEmail(sanitizeText(body.email, 254), {
        redirectTo: Deno.env.get("PASSWORD_RESET_REDIRECT") ?? undefined,
      });
      // Always 200 — do not reveal whether the email exists
      return ok({ sent: true });
    }

    // ── POST /magic-link ─────────────────────────────────────
    if (req.method === "POST" && path === "/magic-link") {
      if (!(await checkRateLimit(ip, "/auth/magic", 3, 300))) return rateLimited();
      const body = await req.json();
      if (!body.email) return fail("VALIDATION", "Missing email");
      const admin = adminClient();
      await admin.auth.signInWithOtp({ email: sanitizeText(body.email, 254) });
      return ok({ sent: true });
    }

    // ── Authenticated routes below ───────────────────────────
    const ctx = await authenticate(req);
    if (!ctx) return unauthorized();

    // ── POST /logout ─────────────────────────────────────────
    if (req.method === "POST" && path === "/logout") {
      const admin = adminClient();
      await admin.auth.admin.signOut(ctx.jwt);
      await admin.from("login_history")
        .update({ logout_at: new Date().toISOString() })
        .eq("user_id", ctx.userId).is("logout_at", null)
        .order("login_at", { ascending: false }).limit(1);
      audit({ action: "logout", tableName: "users", recordId: ctx.userId, userId: ctx.userId, event: "user_logout", req });
      return ok({ logged_out: true });
    }

    // ── GET /session ─────────────────────────────────────────
    if (req.method === "GET" && path === "/session") {
      return ok({
        user_id: ctx.userId, email: ctx.email, role: ctx.role,
        outlet_id: ctx.outletId, area_manager_id: ctx.areaManagerId, valid: true,
      });
    }

    // ── GET /validate-role?required=X ────────────────────────
    if (req.method === "GET" && path === "/validate-role") {
      const required = url.searchParams.get("required") as UserRole | null;
      if (!required) return fail("VALIDATION", "Missing ?required=<role>");
      const allowed = hasMinLevel(ctx, required);
      return allowed ? ok({ allowed: true, role: ctx.role }) : forbidden(`Requires ${required} or above`);
    }

    // ── GET /validate-outlet?outlet_id=X ─────────────────────
    if (req.method === "GET" && path === "/validate-outlet") {
      const outletId = url.searchParams.get("outlet_id");
      if (!outletId) return fail("VALIDATION", "Missing ?outlet_id");
      const allowed = await canAccessOutlet(ctx, outletId);
      return allowed ? ok({ allowed: true, outlet_id: outletId }) : forbidden("No access to this outlet");
    }

    return fail("NOT_FOUND", `Unknown route: ${req.method} ${path}`, 404);
  } catch (e) {
    console.error("[auth]", e);
    return serverError();
  }
});
