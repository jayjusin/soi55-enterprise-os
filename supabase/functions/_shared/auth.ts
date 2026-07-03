/**
 * Authentication and RBAC middleware.
 * Validates the Supabase JWT, loads the caller's profile row,
 * and returns a typed AuthContext. All role checks derive from
 * the DATABASE role (not JWT claims) so revocations apply instantly.
 */
import { adminClient } from "./supabase.ts";
import type { AuthContext, UserRole } from "./types.ts";
import { ROLE_LEVEL } from "./types.ts";

export async function authenticate(req: Request): Promise<AuthContext | null> {
  const authHeader = req.headers.get("Authorization");
  if (!authHeader?.startsWith("Bearer ")) return null;
  const jwt = authHeader.slice(7);

  const admin = adminClient();
  const { data: { user }, error } = await admin.auth.getUser(jwt);
  if (error || !user) return null;

  const { data: profile } = await admin
    .from("users")
    .select("id, role, outlet_id, area_manager_id, email, is_active, deleted_at")
    .eq("id", user.id)
    .single();

  if (!profile || !profile.is_active || profile.deleted_at) return null;

  return {
    userId: profile.id,
    role: profile.role as UserRole,
    outletId: profile.outlet_id,
    areaManagerId: profile.area_manager_id,
    email: profile.email,
    jwt,
  };
}

export function hasRole(ctx: AuthContext, allowed: UserRole[]): boolean {
  return allowed.includes(ctx.role);
}

export function hasMinLevel(ctx: AuthContext, minRole: UserRole): boolean {
  return ROLE_LEVEL[ctx.role] >= ROLE_LEVEL[minRole];
}

/** Server-side outlet access check — mirrors public.can_access_outlet() */
export async function canAccessOutlet(ctx: AuthContext, outletId: string): Promise<boolean> {
  if (ROLE_LEVEL[ctx.role] >= ROLE_LEVEL.head_of_department) return true;
  if (ctx.outletId === outletId) return true;

  const admin = adminClient();
  const { data: perm } = await admin
    .from("user_outlet_permissions")
    .select("id")
    .eq("user_id", ctx.userId)
    .eq("outlet_id", outletId)
    .eq("can_read", true)
    .or("expires_at.is.null,expires_at.gt.now()")
    .maybeSingle();
  if (perm) return true;

  if (ctx.role === "area_manager") {
    const { data: amOutlet } = await admin
      .from("outlets")
      .select("id, area_managers!inner(user_id)")
      .eq("id", outletId)
      .eq("area_managers.user_id", ctx.userId)
      .maybeSingle();
    if (amOutlet) return true;
  }
  return false;
}
