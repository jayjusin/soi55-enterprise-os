/**
 * SOI55 Dashboard API — /dashboard/*
 *   GET /executive    exec dashboard snapshot + AI health (AM+)
 *   GET /operations   attendance, visits, maintenance, complaints (AM+)
 *   GET /finance      revenue, COGS, labour, reconciliation (HOD+)
 *   GET /marketing    campaigns, loyalty, coupons (HOD+)
 *   GET /warehouse    inventory, transfers, POs, expiry (AM+)
 * All accept ?outlet_id=X (optional) — scoped by RLS + explicit check.
 */
import { corsPreflight, ok, fail, unauthorized, forbidden, serverError } from "../_shared/response.ts";
import { adminClient } from "../_shared/supabase.ts";
import { authenticate, hasRole, canAccessOutlet } from "../_shared/auth.ts";
import { AM_PLUS, HOD_PLUS } from "../_shared/types.ts";
import { audit } from "../_shared/audit.ts";

Deno.serve(async (req) => {
  const pre = corsPreflight(req);
  if (pre) return pre;
  const ctx = await authenticate(req);
  if (!ctx) return unauthorized();

  const url = new URL(req.url);
  const path = (url.pathname.split("/dashboard")[1] ?? "/").replace(/\/$/, "");
  const outletId = url.searchParams.get("outlet_id");
  if (outletId && !(await canAccessOutlet(ctx, outletId))) return forbidden("No access to this outlet");

  const admin = adminClient();
  const todayIso = new Date().toISOString().slice(0, 10);

  try {
    // ── Executive ────────────────────────────────────────────
    if (req.method === "GET" && path === "/executive") {
      if (!hasRole(ctx, AM_PLUS)) return forbidden();
      const { data: snapshot } = await admin.from("executive_dashboard")
        .select("*").order("captured_at", { ascending: false }).limit(1).maybeSingle();
      const { data: alerts } = await admin.from("critical_alerts")
        .select("id, title, priority, outlet_id, created_at").eq("status", "open")
        .order("created_at", { ascending: false }).limit(10);
      const { count: pendingApprovals } = await admin.from("purchase_orders")
        .select("id", { count: "exact", head: true }).eq("status", "pending");
      audit({ action: "view_sensitive", tableName: "executive_dashboard", userId: ctx.userId, event: "view_exec_dashboard", req });
      return ok({ snapshot, critical_alerts: alerts ?? [], pending_approvals: pendingApprovals ?? 0 });
    }

    // ── Operations ───────────────────────────────────────────
    if (req.method === "GET" && path === "/operations") {
      if (!hasRole(ctx, AM_PLUS)) return forbidden();
      const scope = (q: any) => (outletId ? q.eq("outlet_id", outletId) : q);
      const [{ count: present }, { count: absent }, { count: openTickets }, { count: openComplaints }, { data: visits }] = await Promise.all([
        scope(admin.from("attendance_records").select("id", { count: "exact", head: true }).eq("work_date", todayIso).in("status", ["clocked_in", "clocked_out"])),
        scope(admin.from("attendance_records").select("id", { count: "exact", head: true }).eq("work_date", todayIso).eq("status", "absent")),
        scope(admin.from("maintenance_tickets").select("id", { count: "exact", head: true }).in("status", ["open", "assigned", "in_progress"])),
        scope(admin.from("customer_feedback").select("id", { count: "exact", head: true }).eq("is_complaint", true).not("status", "in", "(closed,published)")),
        admin.from("am_schedules").select("id, outlet_id, visit_date, status").eq("visit_date", todayIso).limit(50),
      ]);
      return ok({
        attendance: { present: present ?? 0, absent: absent ?? 0 },
        maintenance: { open: openTickets ?? 0 },
        complaints: { open: openComplaints ?? 0 },
        visits_today: visits ?? [],
      });
    }

    // ── Finance ──────────────────────────────────────────────
    if (req.method === "GET" && path === "/finance") {
      if (!hasRole(ctx, HOD_PLUS)) return forbidden("Finance dashboard is HOD+ only");
      const monthStart = todayIso.slice(0, 8) + "01";
      const scope = (q: any) => (outletId ? q.eq("outlet_id", outletId) : q);
      const { data: health } = await scope(admin.from("outlet_financial_health")
        .select("outlet_id, revenue, net_profit, cogs_pct, labour_pct, classification, for_date")
        .eq("period_type", "monthly").gte("for_date", monthStart)).order("for_date", { ascending: false });
      const { data: recon } = await scope(admin.from("reconciliation_history")
        .select("outlet_id, for_date, variance, accuracy_pct, status").gte("for_date", monthStart))
        .order("for_date", { ascending: false }).limit(50);
      const totRevenue = (health ?? []).reduce((s: number, r: any) => s + Number(r.revenue || 0), 0);
      const totProfit = (health ?? []).reduce((s: number, r: any) => s + Number(r.net_profit || 0), 0);
      audit({ action: "view_sensitive", tableName: "outlet_financial_health", userId: ctx.userId, event: "view_finance_dashboard", req });
      return ok({
        summary: { mtd_revenue: totRevenue, mtd_net_profit: totProfit, outlet_count: (health ?? []).length },
        outlet_health: health ?? [],
        reconciliation: recon ?? [],
      });
    }

    // ── Marketing ────────────────────────────────────────────
    if (req.method === "GET" && path === "/marketing") {
      if (!hasRole(ctx, HOD_PLUS)) return forbidden();
      const [{ count: members }, { count: activeCoupons }, { data: campaigns }] = await Promise.all([
        admin.from("loyalty_members").select("id", { count: "exact", head: true }).eq("is_active", true),
        admin.from("coupons").select("id", { count: "exact", head: true }).eq("is_active", true).eq("redeemed", false),
        admin.from("campaign_analysis_reports").select("*").order("period_end", { ascending: false }).limit(6),
      ]);
      return ok({ loyalty_members: members ?? 0, active_coupons: activeCoupons ?? 0, recent_campaigns: campaigns ?? [] });
    }

    // ── Warehouse ────────────────────────────────────────────
    if (req.method === "GET" && path === "/warehouse") {
      if (!hasRole(ctx, AM_PLUS)) return forbidden();
      const scope = (q: any) => (outletId ? q.eq("outlet_id", outletId) : q);
      const expiryCut = new Date(Date.now() + 7 * 864e5).toISOString().slice(0, 10);
      const [{ data: lowStock }, { count: pendingTransfers }, { count: pendingPOs }, { data: expiring }] = await Promise.all([
        scope(admin.from("inventory_stock").select("outlet_id, ingredient_id, quantity_on_hand, reorder_point").lt("quantity_on_hand", "reorder_point")).limit(100),
        admin.from("stock_transfers").select("id", { count: "exact", head: true }).eq("status", "requested"),
        admin.from("purchase_orders").select("id", { count: "exact", head: true }).eq("status", "pending"),
        scope(admin.from("inventory_batches").select("outlet_id, ingredient_id, quantity_remaining, expiry_date").eq("is_active", true).gt("quantity_remaining", 0).lte("expiry_date", expiryCut)).order("expiry_date").limit(50),
      ]);
      return ok({
        low_stock: lowStock ?? [],
        pending_transfers: pendingTransfers ?? 0,
        pending_purchase_orders: pendingPOs ?? 0,
        expiring_soon: expiring ?? [],
      });
    }

    return fail("NOT_FOUND", "Unknown dashboard route", 404);
  } catch (e) {
    console.error("[dashboard]", e);
    return serverError();
  }
});
