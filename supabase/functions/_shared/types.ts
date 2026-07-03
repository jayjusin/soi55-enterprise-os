/**
 * SOI55 Enterprise OS — Backend Phase 2
 * Shared TypeScript types for all Edge Functions
 */

export type UserRole =
  | "super_admin" | "managing_director" | "ceo" | "head_of_department"
  | "area_manager" | "supervisor" | "staff" | "vendor" | "investor";

export type PriorityLevel = "critical" | "high" | "medium" | "low" | "info";
export type ApprovalStatus = "draft" | "pending" | "approved" | "rejected" | "cancelled" | "expired";
export type PeriodType = "daily" | "weekly" | "monthly" | "quarterly" | "yearly";
export type NotificationChannel = "push" | "whatsapp" | "email" | "telegram" | "slack" | "sms" | "in_app";

export interface AuthContext {
  userId: string;
  role: UserRole;
  outletId: string | null;
  areaManagerId: string | null;
  email: string;
  jwt: string;
}

export interface ApiError {
  code: string;
  message: string;
  details?: unknown;
}

export interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: ApiError;
  meta?: PaginationMeta;
}

export interface PaginationMeta {
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
}

export interface PaginationParams {
  page: number;
  pageSize: number;
  sortBy?: string;
  sortDir: "asc" | "desc";
  search?: string;
  filters: Record<string, string>;
}

/** Role hierarchy value — higher number = more privilege */
export const ROLE_LEVEL: Record<UserRole, number> = {
  super_admin: 100,
  managing_director: 90,
  ceo: 90,
  head_of_department: 70,
  area_manager: 50,
  supervisor: 30,
  staff: 10,
  vendor: 5,
  investor: 5,
};

export const EXEC_ROLES: UserRole[] = ["super_admin", "managing_director", "ceo"];
export const HOD_PLUS: UserRole[] = [...EXEC_ROLES, "head_of_department"];
export const AM_PLUS: UserRole[] = [...HOD_PLUS, "area_manager"];
