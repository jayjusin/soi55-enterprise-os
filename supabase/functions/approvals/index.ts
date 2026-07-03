/**
 * SOI55 Approvals API — /approvals/*
 *   GET  /pending                    all pending items the caller may approve
 *   POST /purchase-order/:id         approve/reject a PO (advances 5-level chain)
 *   POST /leave/:id                  approve/reject staff leave (2-level chain)
 *   POST /maintenance/:id            approve/assign a maintenance ticket
 *   POST /stock-transfer/:id         approve → executes FEFO via RPC
 *   POST /marketing/:id              approve/reject a marketing campaign message
 *
 * Body: { decision: "approved"|"rejected", notes?: string, ...extra }
 * Approval role gates mirror the SQL RLS + business rules.
 */
import { corsPreflight, ok, fail, unauthorized, forbidden, notFound, serverError } from "../_shared/response.ts";
import { userClient, adminClient } from "../_shared/supabase.ts";
import { authenticate, hasRole, canAccessOutlet } from "../_shared/auth.ts";
import { sanitizeText, isUuid } from "../_shared/validate.ts";
import { AM_PLUS, HOD_PLUS, EXEC_ROLES, ROLE_LEVEL } from "../_shared/types.ts";
import { audit } from "../_shared/audit.ts";

const N8N_NOTIFY = Deno.env.get("N8N_NOTIFICATION_WEBHOOK_URL")!;
const SECRET = Deno.env.get("SOI55_WEBHOOK_SECRET")!;

async function notify(event: Record<string, unknown>) {
  try {
    await fetch(N8N_NOTIFY, { method: "POST", headers: { "Content-Type": "application/json", "X-SOI55-Secret": SECRET }, body: JSON.stringify(event) });
  } catch (e) { console.error("[approvals] notify failed", e); }
}

Deno.serve(async (req) => {
  const pre = corsPreflight(req);
  if (pre) return pre;
  const ctx = await authenticate(req);
  if (!ctx) return unauthorized();

  const url = new URL(req.url);
  const segs = (url.pathname.split("/approvals")[1] ?? "/").split("/").filter(Boolean);
  const db = userClient(ctx.jwt);
  const admin = adminClient();

  try {
    // ── GET /pending ─────────────────────────────────────────
    if (req.method === "GET" && segs[0] === "pending") {
      const [pos, leave, maint, transfers] = await Promise.all([
        db.from("purchase_orders").select("id, po_number, outlet_id, total_amount, current_level, status, created_at").eq("status", "pending").limit(50),
        db.from("staff_leave_requests").select("id, staff_id, outlet_id, leave_type, start_date, end_date, status").eq("status", "pending").limit(50),
        db.from("maintenance_tickets").select("id, ticket_number, outlet_id, priority, status, fault_description").eq("status", "open").limit(50),
        db.from("stock_transfers").select("id, transfer_number, destination_outlet_id, ingredient_id, quantity_requested, status").eq("status", "requested").limit(50),
      ]);
      return ok({
        purchase_orders: pos.data ?? [],
        leave_requests: leave.data ?? [],
        maintenance_tickets: maint.data ?? [],
        stock_transfers: transfers.data ?? [],
      });
    }

    const resource = segs[0];
    const id = segs[1];
    if (!id || !isUuid(id)) return fail("VALIDATION", "Missing or invalid resource id");
    const body = await req.json().catch(() => ({}));
    const decision = body.decision === "approved" ? "approved" : body.decision === "rejected" ? "rejected" : null;
    if (!decision) return fail("VALIDATION", "decision must be 'approved' or 'rejected'");
    const notes = sanitizeText(body.notes, 500);
    const nowIso = new Date().toISOString();

    // ── POST /purchase-order/:id ─────────────────────────────
    if (req.method === "POST" && resource === "purchase-order") {
      if (!hasRole(ctx, AM_PLUS)) return forbidden();
      const { data: po } = await admin.from("purchase_orders").select("*").eq("id", id).maybeSingle();
      if (!po) return notFound("PO not found");
      if (po.status !== "pending") return fail("STATE", `PO already ${po.status}`);
      if (!(await canAccessOutlet(ctx, po.outlet_id)) && !hasRole(ctx, HOD_PLUS)) return forbidden();

      if (decision === "rejected") {
        await admin.from("purchase_orders").update({ status: "rejected", updated_by: ctx.userId }).eq("id", id);
        audit({ action: "reject", tableName: "purchase_orders", recordId: id, outletId: po.outlet_id, userId: ctx.userId, event: "po_rejected", summary: po.po_number, req });
        await notify({ source_workflow: "edge:approvals", module: "procurement", title: `PO ${po.po_number} rejected`, body: notes || "Purchase order rejected", priority: "medium", outlet_id: po.outlet_id });
        return ok({ status: "rejected", po_number: po.po_number });
      }

      // Approve: advance chain. Level→role mapping.
      const level = po.current_level as number;
      const levelRole = [null, "supervisor", "area_manager", "head_of_department", "ceo", "ceo"][level];
      if (levelRole && ROLE_LEVEL[ctx.role] < ROLE_LEVEL[levelRole as any]) {
        return forbidden(`Level ${level} requires ${levelRole} or above`);
      }
      const CEO_THRESHOLD = Number(Deno.env.get("PO_CEO_THRESHOLD") ?? "10000");
      const maxLevel = Number(po.total_amount) >= CEO_THRESHOLD ? 5 : 4;
      const stamp: Record<string, unknown> = { [`l${level}_approver_id`]: ctx.userId, [`l${level}_approved_at`]: nowIso, updated_by: ctx.userId };
      const isFinal = level >= maxLevel;
      stamp.current_level = isFinal ? level : level + 1;
      stamp.status = isFinal ? "approved" : "pending";
      await admin.from("purchase_orders").update(stamp).eq("id", id);
      audit({ action: "approve", tableName: "purchase_orders", recordId: id, outletId: po.outlet_id, userId: ctx.userId, event: isFinal ? "po_fully_approved" : "po_level_approved", summary: `${po.po_number} L${level}`, req });
      if (isFinal) await notify({ source_workflow: "edge:approvals", module: "procurement", title: `PO ${po.po_number} approved`, body: `Fully approved (RM ${po.total_amount}). Dispatching to Supy.`, priority: "high", outlet_id: po.outlet_id, event_type: "po_approved" });
      return ok({ status: stamp.status, current_level: stamp.current_level, fully_approved: isFinal, po_number: po.po_number });
    }

    // ── POST /leave/:id ──────────────────────────────────────
    if (req.method === "POST" && resource === "leave") {
      const { data: lv } = await admin.from("staff_leave_requests").select("*").eq("id", id).maybeSingle();
      if (!lv) return notFound("Leave request not found");
      if (lv.status !== "pending") return fail("STATE", `Already ${lv.status}`);
      const isL1 = !lv.l1_approved_at;
      if (isL1) {
        if (ROLE_LEVEL[ctx.role] < ROLE_LEVEL.supervisor) return forbidden("L1 needs supervisor+");
        if (!(await canAccessOutlet(ctx, lv.outlet_id))) return forbidden();
      } else if (ROLE_LEVEL[ctx.role] < ROLE_LEVEL.area_manager) return forbidden("L2 needs area_manager+");

      if (decision === "rejected") {
        await admin.from("staff_leave_requests").update({ status: "rejected", [`${isL1 ? "l1" : "l2"}_approver_id`]: ctx.userId, [`${isL1 ? "l1" : "l2"}_approved_at`]: nowIso, [`${isL1 ? "l1" : "l2"}_notes`]: notes }).eq("id", id);
        audit({ action: "reject", tableName: "staff_leave_requests", recordId: id, outletId: lv.outlet_id, userId: ctx.userId, event: "leave_rejected", req });
        return ok({ status: "rejected" });
      }
      const stamp: Record<string, unknown> = { [`${isL1 ? "l1" : "l2"}_approver_id`]: ctx.userId, [`${isL1 ? "l1" : "l2"}_approved_at`]: nowIso, [`${isL1 ? "l1" : "l2"}_notes`]: notes };
      if (!isL1) stamp.status = "approved";
      await admin.from("staff_leave_requests").update(stamp).eq("id", id);
      audit({ action: "approve", tableName: "staff_leave_requests", recordId: id, outletId: lv.outlet_id, userId: ctx.userId, event: isL1 ? "leave_l1_approved" : "leave_approved", req });
      return ok({ status: isL1 ? "pending" : "approved", stage: isL1 ? "l1_done" : "final" });
    }

    // ── POST /maintenance/:id ────────────────────────────────
    if (req.method === "POST" && resource === "maintenance") {
      if (!hasRole(ctx, AM_PLUS)) return forbidden();
      const { data: mt } = await admin.from("maintenance_tickets").select("*").eq("id", id).maybeSingle();
      if (!mt) return notFound("Ticket not found");
      if (!(await canAccessOutlet(ctx, mt.outlet_id))) return forbidden();
      if (decision === "rejected") {
        await admin.from("maintenance_tickets").update({ status: "cancelled" }).eq("id", id);
        return ok({ status: "cancelled", ticket_number: mt.ticket_number });
      }
      await admin.from("maintenance_tickets").update({
        status: "assigned", vendor_id: body.vendor_id ?? null,
        assigned_to_name: sanitizeText(body.vendor_name, 200), assigned_at: nowIso,
        scheduled_date: body.scheduled_date ?? null,
      }).eq("id", id);
      audit({ action: "approve", tableName: "maintenance_tickets", recordId: id, outletId: mt.outlet_id, userId: ctx.userId, event: "maintenance_assigned", summary: mt.ticket_number, req });
      return ok({ status: "assigned", ticket_number: mt.ticket_number });
    }

    // ── POST /stock-transfer/:id (→ FEFO RPC) ────────────────
    if (req.method === "POST" && resource === "stock-transfer") {
      if (!hasRole(ctx, AM_PLUS)) return forbidden();
      const { data: st } = await admin.from("stock_transfers").select("*").eq("id", id).maybeSingle();
      if (!st) return notFound("Transfer not found");
      if (st.status !== "requested") return fail("STATE", `Already ${st.status}`);
      if (decision === "rejected") {
        await admin.from("stock_transfers").update({ status: "rejected", approved_by: ctx.userId }).eq("id", id);
        return ok({ status: "rejected", transfer_number: st.transfer_number });
      }
      // Mark approved, then execute atomic FEFO transfer via RPC
      await admin.from("stock_transfers").update({ status: "approved", quantity_approved: body.quantity_approved ?? st.quantity_requested, approved_by: ctx.userId, approved_at: nowIso }).eq("id", id);
      const { data: rpcRes, error: rpcErr } = await admin.rpc("execute_stock_transfer", { p_transfer_id: id, p_approved_by: ctx.userId });
      if (rpcErr) return fail("RPC_ERROR", rpcErr.message, 400);
      audit({ action: "approve", tableName: "stock_transfers", recordId: id, outletId: st.destination_outlet_id, userId: ctx.userId, event: "stock_transfer_executed", newValues: rpcRes, req });
      return ok({ status: "in_transit", transfer_result: rpcRes });
    }

    // ── POST /marketing/:id ──────────────────────────────────
    if (req.method === "POST" && resource === "marketing") {
      if (!hasRole(ctx, HOD_PLUS)) return forbidden("Marketing approval is HOD+ only");
      const { data: mm } = await admin.from("marketing_messages").select("*").eq("id", id).maybeSingle();
      if (!mm) return notFound("Message not found");
      const status = decision === "approved" ? "queued" : "cancelled";
      await admin.from("marketing_messages").update({ status }).eq("id", id);
      audit({ action: decision === "approved" ? "approve" : "reject", tableName: "marketing_messages", recordId: id, userId: ctx.userId, event: "marketing_decision", req });
      return ok({ status });
    }

    return fail("NOT_FOUND", "Unknown approvals route", 404);
  } catch (e) {
    console.error("[approvals]", e);
    return serverError();
  }
});
