/**
 * Standardised JSON responses with CORS.
 */
import type { ApiResponse, PaginationMeta } from "./types.ts";

export const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": Deno.env.get("ALLOWED_ORIGIN") ?? "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-soi55-secret, x-idempotency-key",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
};

export function corsPreflight(req: Request): Response | null {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS_HEADERS });
  return null;
}

export function ok<T>(data: T, meta?: PaginationMeta, status = 200): Response {
  const body: ApiResponse<T> = { success: true, data, ...(meta ? { meta } : {}) };
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
  });
}

export function fail(code: string, message: string, status = 400, details?: unknown): Response {
  const body: ApiResponse<never> = { success: false, error: { code, message, ...(details ? { details } : {}) } };
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
  });
}

export const unauthorized = (msg = "Authentication required") => fail("UNAUTHORIZED", msg, 401);
export const forbidden = (msg = "Insufficient permissions") => fail("FORBIDDEN", msg, 403);
export const notFound = (msg = "Resource not found") => fail("NOT_FOUND", msg, 404);
export const rateLimited = () => fail("RATE_LIMITED", "Too many requests. Retry later.", 429);
export const serverError = (msg = "Internal server error") => fail("SERVER_ERROR", msg, 500);
