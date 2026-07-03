/**
 * Append-only audit logging. Fire-and-forget — never blocks the response.
 */
import { adminClient } from "./supabase.ts";

export interface AuditEntry {
  action: "insert" | "update" | "delete" | "login" | "logout" | "approve" | "reject" | "export" | "view_sensitive";
  tableName: string;
  recordId?: string;
  outletId?: string | null;
  userId?: string | null;
  event: string;
  summary?: string;
  oldValues?: unknown;
  newValues?: unknown;
  req?: Request;
  durationMs?: number;
}

export function audit(entry: AuditEntry): void {
  const admin = adminClient();
  admin.from("audit_log").insert({
    action: entry.action,
    table_name: entry.tableName,
    record_id: entry.recordId ?? null,
    outlet_id: entry.outletId ?? null,
    user_id: entry.userId ?? null,
    event: entry.event,
    summary: entry.summary ?? null,
    old_values: entry.oldValues ?? null,
    new_values: entry.newValues ?? null,
    ip_address: entry.req?.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? null,
    user_agent: entry.req?.headers.get("user-agent") ?? null,
    duration_ms: entry.durationMs ?? null,
  }).then(({ error }) => {
    if (error) console.error("[audit] insert failed:", error.message);
  });
}
