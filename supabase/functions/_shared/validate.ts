/**
 * Request validation and input sanitization.
 * Zero-dependency validators — no external schema library needed at edge.
 */
import type { PaginationParams } from "./types.ts";

export function parsePagination(url: URL): PaginationParams {
  const page = Math.max(1, parseInt(url.searchParams.get("page") ?? "1", 10) || 1);
  const pageSize = Math.min(100, Math.max(1, parseInt(url.searchParams.get("pageSize") ?? "25", 10) || 25));
  const sortBy = sanitizeIdentifier(url.searchParams.get("sortBy") ?? "");
  const sortDir = url.searchParams.get("sortDir") === "asc" ? "asc" : "desc";
  const search = (url.searchParams.get("search") ?? "").slice(0, 200);

  const filters: Record<string, string> = {};
  for (const [k, v] of url.searchParams.entries()) {
    if (k.startsWith("f_")) {
      const col = sanitizeIdentifier(k.slice(2));
      if (col) filters[col] = v.slice(0, 500);
    }
  }
  return { page, pageSize, sortBy: sortBy || undefined, sortDir, search: search || undefined, filters };
}

/** Only allow [a-z0-9_] identifiers — prevents SQL/column injection */
export function sanitizeIdentifier(s: string): string {
  return /^[a-z0-9_]{1,63}$/.test(s) ? s : "";
}

export function requireFields(body: Record<string, unknown>, fields: string[]): string | null {
  for (const f of fields) {
    if (body[f] === undefined || body[f] === null || body[f] === "") {
      return `Missing required field: ${f}`;
    }
  }
  return null;
}

export function isUuid(s: unknown): s is string {
  return typeof s === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
}

export function isIsoDate(s: unknown): s is string {
  return typeof s === "string" && !Number.isNaN(Date.parse(s));
}

export function clampNumber(v: unknown, min: number, max: number, fallback: number): number {
  const n = typeof v === "number" ? v : parseFloat(String(v));
  if (Number.isNaN(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

/** Strip HTML/control chars from free-text input */
export function sanitizeText(s: unknown, maxLen = 5000): string {
  if (typeof s !== "string") return "";
  return s
    .replace(/<[^>]*>/g, "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "")
    .slice(0, maxLen)
    .trim();
}
