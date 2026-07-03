/**
 * SOI55 Files API — /upload/*
 *   POST   /upload         multipart upload → bucket by ?type=
 *   POST   /signed-url     generate a time-limited signed URL for private files
 *   DELETE /object         delete an object (owner/role gated)
 *
 * Bucket routing by ?type:
 *   avatar → avatars | face → attendance-faces | maintenance → maintenance-photos
 *   invoice → invoices | supplier → supplier-documents | leave → leave-documents
 *   visit → visit-photos | marketing → marketing-assets
 * Path convention: {bucket}/{scope}/{uuid}-{filename}
 */
import { corsPreflight, ok, fail, unauthorized, forbidden, serverError } from "../_shared/response.ts";
import { adminClient } from "../_shared/supabase.ts";
import { authenticate, hasRole, canAccessOutlet } from "../_shared/auth.ts";
import { AM_PLUS, HOD_PLUS } from "../_shared/types.ts";
import { audit } from "../_shared/audit.ts";

const BUCKET_MAP: Record<string, { bucket: string; roles?: string[]; sizeMB: number }> = {
  avatar:      { bucket: "avatars", sizeMB: 2 },
  face:        { bucket: "attendance-faces", sizeMB: 5 },
  maintenance: { bucket: "maintenance-photos", sizeMB: 10 },
  invoice:     { bucket: "invoices", roles: AM_PLUS, sizeMB: 10 },
  supplier:    { bucket: "supplier-documents", roles: HOD_PLUS, sizeMB: 20 },
  leave:       { bucket: "leave-documents", sizeMB: 10 },
  visit:       { bucket: "visit-photos", roles: AM_PLUS, sizeMB: 10 },
  marketing:   { bucket: "marketing-assets", roles: HOD_PLUS, sizeMB: 20 },
};
const ALLOWED_MIME = ["image/jpeg", "image/png", "image/webp", "application/pdf", "video/mp4"];

Deno.serve(async (req) => {
  const pre = corsPreflight(req);
  if (pre) return pre;
  const ctx = await authenticate(req);
  if (!ctx) return unauthorized();

  const url = new URL(req.url);
  const path = (url.pathname.split("/upload")[1] ?? "/").replace(/\/$/, "");
  const admin = adminClient();

  try {
    // ── POST /upload ─────────────────────────────────────────
    if (req.method === "POST" && path === "/upload") {
      const type = url.searchParams.get("type") ?? "";
      const cfg = BUCKET_MAP[type];
      if (!cfg) return fail("VALIDATION", `Invalid ?type. One of: ${Object.keys(BUCKET_MAP).join(", ")}`);
      if (cfg.roles && !hasRole(ctx, cfg.roles as any)) return forbidden(`Uploading ${type} requires elevated role`);

      const scope = url.searchParams.get("scope") ?? ctx.outletId ?? ctx.userId;
      if (["maintenance", "visit"].includes(type) && scope && !(await canAccessOutlet(ctx, scope))) {
        return forbidden("No access to this outlet's files");
      }

      const form = await req.formData();
      const file = form.get("file");
      if (!(file instanceof File)) return fail("VALIDATION", "Missing 'file' in multipart body");
      if (!ALLOWED_MIME.includes(file.type)) return fail("VALIDATION", `Unsupported MIME: ${file.type}`);
      if (file.size > cfg.sizeMB * 1024 * 1024) return fail("VALIDATION", `File exceeds ${cfg.sizeMB}MB limit`);

      const safeName = file.name.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 100);
      const objectPath = `${scope}/${crypto.randomUUID()}-${safeName}`;
      const { data, error } = await admin.storage.from(cfg.bucket)
        .upload(objectPath, file, { contentType: file.type, upsert: false });
      if (error) return fail("UPLOAD_ERROR", error.message, 400);

      const isPublic = ["avatars", "marketing-assets"].includes(cfg.bucket);
      let publicUrl: string | null = null;
      if (isPublic) publicUrl = admin.storage.from(cfg.bucket).getPublicUrl(data.path).data.publicUrl;

      audit({ action: "insert", tableName: `storage.${cfg.bucket}`, recordId: data.path, userId: ctx.userId, event: `upload_${type}`, req });
      return ok({ bucket: cfg.bucket, path: data.path, public_url: publicUrl, size: file.size, mime: file.type }, undefined, 201);
    }

    // ── POST /signed-url ─────────────────────────────────────
    if (req.method === "POST" && path === "/signed-url") {
      const body = await req.json();
      if (!body.bucket || !body.path) return fail("VALIDATION", "Missing bucket or path");
      const expiresIn = Math.min(3600, Math.max(60, Number(body.expires_in) || 300));
      // Outlet-scoped buckets: verify access via first path segment
      if (["maintenance-photos", "visit-photos"].includes(body.bucket)) {
        const outlet = String(body.path).split("/")[0];
        if (!(await canAccessOutlet(ctx, outlet))) return forbidden();
      }
      if (["invoices", "supplier-documents"].includes(body.bucket) && !hasRole(ctx, HOD_PLUS)) return forbidden();
      const { data, error } = await admin.storage.from(String(body.bucket)).createSignedUrl(String(body.path), expiresIn);
      if (error) return fail("SIGN_ERROR", error.message, 400);
      return ok({ signed_url: data.signedUrl, expires_in: expiresIn });
    }

    // ── DELETE /object ───────────────────────────────────────
    if (req.method === "DELETE" && path === "/object") {
      const body = await req.json();
      if (!body.bucket || !body.path) return fail("VALIDATION", "Missing bucket or path");
      // Only owner (path starts with their id) or HOD+ can delete
      const owner = String(body.path).split("/")[0];
      if (owner !== ctx.userId && owner !== ctx.outletId && !hasRole(ctx, HOD_PLUS)) {
        const outletOk = await canAccessOutlet(ctx, owner);
        if (!outletOk) return forbidden("Cannot delete this object");
      }
      const { error } = await admin.storage.from(String(body.bucket)).remove([String(body.path)]);
      if (error) return fail("DELETE_ERROR", error.message, 400);
      audit({ action: "delete", tableName: `storage.${body.bucket}`, recordId: String(body.path), userId: ctx.userId, event: "delete_file", req });
      return ok({ deleted: true });
    }

    return fail("NOT_FOUND", "Unknown files route", 404);
  } catch (e) {
    console.error("[upload]", e);
    return serverError();
  }
});
