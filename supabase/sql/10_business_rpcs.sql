-- ============================================================
-- SOI55 ENTERPRISE OS — Backend Phase 2
-- File: 10_business_rpcs.sql
-- Purpose: Reusable business RPCs + webhook_idempotency table
-- Run AFTER Phase 1 files 00–09.
-- ============================================================

-- ────────────────────────────────────────────────────────────
-- IDEMPOTENCY STORE (required by _shared/idempotency.ts)
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.webhook_idempotency (
  idempotency_key   text        PRIMARY KEY,
  response_status   integer     NOT NULL,
  response_body     text        NOT NULL,
  created_at        timestamptz NOT NULL DEFAULT now(),
  expires_at        timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON public.webhook_idempotency (expires_at);
ALTER TABLE public.webhook_idempotency ENABLE ROW LEVEL SECURITY;
-- No client policy — service_role only.

-- ════════════════════════════════════════════════════════════
-- INVENTORY RPCs
-- ════════════════════════════════════════════════════════════

-- Items below reorder point across (optionally) one outlet
CREATE OR REPLACE FUNCTION public.rpc_inventory_reorder_list(p_outlet_id text DEFAULT NULL)
RETURNS TABLE (outlet_id text, ingredient_id text, ingredient_name text,
               quantity_on_hand numeric, reorder_point numeric, shortfall numeric)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT s.outlet_id, s.ingredient_id, i.name,
         s.quantity_on_hand, s.reorder_point,
         GREATEST(0, COALESCE(s.par_level, s.reorder_point) - s.quantity_on_hand)
  FROM public.inventory_stock s
  JOIN public.ingredients i ON i.id = s.ingredient_id
  WHERE s.quantity_on_hand < s.reorder_point
    AND (p_outlet_id IS NULL OR s.outlet_id = p_outlet_id)
  ORDER BY s.outlet_id, i.name
$$;

-- Batches expiring within N days (FEFO planning)
CREATE OR REPLACE FUNCTION public.rpc_inventory_expiring(p_days integer DEFAULT 7, p_outlet_id text DEFAULT NULL)
RETURNS TABLE (outlet_id text, ingredient_id text, batch_number text,
               quantity_remaining numeric, expiry_date date, days_left integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT b.outlet_id, b.ingredient_id, b.batch_number,
         b.quantity_remaining, b.expiry_date, (b.expiry_date - CURRENT_DATE)
  FROM public.inventory_batches b
  WHERE b.is_active AND b.quantity_remaining > 0
    AND b.expiry_date IS NOT NULL
    AND b.expiry_date <= CURRENT_DATE + p_days
    AND (p_outlet_id IS NULL OR b.outlet_id = p_outlet_id)
  ORDER BY b.expiry_date ASC
$$;

-- ════════════════════════════════════════════════════════════
-- SALES RPCs
-- ════════════════════════════════════════════════════════════

CREATE OR REPLACE FUNCTION public.rpc_sales_summary(
  p_outlet_id text DEFAULT NULL, p_from date DEFAULT CURRENT_DATE, p_to date DEFAULT CURRENT_DATE)
RETURNS TABLE (outlet_id text, total_revenue numeric, transaction_count bigint,
               avg_basket numeric, dine_in numeric, delivery numeric)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT t.outlet_id,
         SUM(t.net_amount),
         COUNT(*),
         ROUND(AVG(t.net_amount), 2),
         SUM(t.net_amount) FILTER (WHERE t.channel = 'dine_in'),
         SUM(t.net_amount) FILTER (WHERE t.channel = 'delivery')
  FROM public.sales_transactions t
  WHERE t.order_time::date BETWEEN p_from AND p_to
    AND (p_outlet_id IS NULL OR t.outlet_id = p_outlet_id)
  GROUP BY t.outlet_id
  ORDER BY 2 DESC
$$;

-- Daily revenue trend for charting
CREATE OR REPLACE FUNCTION public.rpc_sales_trend(p_outlet_id text, p_days integer DEFAULT 30)
RETURNS TABLE (sale_date date, revenue numeric, transactions bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT t.order_time::date, SUM(t.net_amount), COUNT(*)
  FROM public.sales_transactions t
  WHERE t.outlet_id = p_outlet_id
    AND t.order_time >= CURRENT_DATE - p_days
  GROUP BY 1 ORDER BY 1
$$;

-- ════════════════════════════════════════════════════════════
-- FORECAST RPC
-- ════════════════════════════════════════════════════════════

CREATE OR REPLACE FUNCTION public.rpc_forecast_accuracy(p_outlet_id text DEFAULT NULL, p_horizon period_type DEFAULT 'daily')
RETURNS TABLE (outlet_id text, avg_accuracy numeric, forecast_count bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT f.outlet_id, ROUND(AVG(f.forecast_accuracy_pct), 2), COUNT(*)
  FROM public.sales_forecasts f
  WHERE f.actual_revenue IS NOT NULL AND f.horizon = p_horizon
    AND (p_outlet_id IS NULL OR f.outlet_id = p_outlet_id)
  GROUP BY f.outlet_id
$$;

-- ════════════════════════════════════════════════════════════
-- LABOUR RPC
-- ════════════════════════════════════════════════════════════

CREATE OR REPLACE FUNCTION public.rpc_labour_summary(
  p_outlet_id text DEFAULT NULL, p_from date DEFAULT date_trunc('month', CURRENT_DATE)::date, p_to date DEFAULT CURRENT_DATE)
RETURNS TABLE (outlet_id text, total_labour numeric, avg_labour_pct numeric,
               overtime_hours numeric, staff_days bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT l.outlet_id, SUM(l.total_cost), ROUND(AVG(l.labour_pct), 2),
         SUM(l.overtime_hours), COUNT(*)
  FROM public.labour_costs l
  WHERE l.cost_date BETWEEN p_from AND p_to
    AND (p_outlet_id IS NULL OR l.outlet_id = p_outlet_id)
  GROUP BY l.outlet_id
$$;

-- ════════════════════════════════════════════════════════════
-- FINANCE RPC — outlet P&L snapshot
-- ════════════════════════════════════════════════════════════

CREATE OR REPLACE FUNCTION public.rpc_finance_pnl(p_outlet_id text, p_month date DEFAULT date_trunc('month', CURRENT_DATE)::date)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_rev numeric; v_cogs numeric; v_labour numeric; v_month_end date;
BEGIN
  v_month_end := (p_month + interval '1 month' - interval '1 day')::date;
  SELECT COALESCE(SUM(net_amount),0) INTO v_rev FROM public.sales_transactions
    WHERE outlet_id = p_outlet_id AND order_time::date BETWEEN p_month AND v_month_end;
  SELECT COALESCE(SUM(cost_amount),0) INTO v_cogs FROM public.cogs_entries
    WHERE outlet_id = p_outlet_id AND entry_date BETWEEN p_month AND v_month_end;
  SELECT COALESCE(SUM(total_cost),0) INTO v_labour FROM public.labour_costs
    WHERE outlet_id = p_outlet_id AND cost_date BETWEEN p_month AND v_month_end;
  RETURN jsonb_build_object(
    'outlet_id', p_outlet_id, 'month', p_month,
    'revenue', v_rev, 'cogs', v_cogs, 'labour', v_labour,
    'gross_profit', v_rev - v_cogs,
    'net_profit', v_rev - v_cogs - v_labour,
    'cogs_pct', CASE WHEN v_rev > 0 THEN ROUND(v_cogs / v_rev * 100, 2) END,
    'labour_pct', CASE WHEN v_rev > 0 THEN ROUND(v_labour / v_rev * 100, 2) END
  );
END;
$$;

-- ════════════════════════════════════════════════════════════
-- KPI RPC — staff leaderboard for a period
-- ════════════════════════════════════════════════════════════

CREATE OR REPLACE FUNCTION public.rpc_kpi_leaderboard(
  p_outlet_id text DEFAULT NULL, p_from date DEFAULT CURRENT_DATE - 30, p_to date DEFAULT CURRENT_DATE, p_limit integer DEFAULT 10)
RETURNS TABLE (staff_id text, staff_name text, outlet_id text, avg_score numeric, kpi_entries bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT k.staff_id, s.full_name, k.outlet_id, ROUND(AVG(k.score_pct), 2), COUNT(*)
  FROM public.daily_kpi k
  JOIN public.staff s ON s.id = k.staff_id
  WHERE k.for_date BETWEEN p_from AND p_to
    AND (p_outlet_id IS NULL OR k.outlet_id = p_outlet_id)
  GROUP BY k.staff_id, s.full_name, k.outlet_id
  ORDER BY 4 DESC
  LIMIT p_limit
$$;

-- ════════════════════════════════════════════════════════════
-- EXECUTIVE DASHBOARD RPC — full network snapshot builder
-- ════════════════════════════════════════════════════════════

CREATE OR REPLACE FUNCTION public.rpc_executive_snapshot()
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_today date := CURRENT_DATE;
  v_month date := date_trunc('month', CURRENT_DATE)::date;
  v_result jsonb;
BEGIN
  v_result := jsonb_build_object(
    'today_revenue', (SELECT COALESCE(SUM(net_amount),0) FROM public.sales_transactions WHERE order_time::date = v_today),
    'today_transactions', (SELECT COUNT(*) FROM public.sales_transactions WHERE order_time::date = v_today),
    'mtd_revenue', (SELECT COALESCE(SUM(net_amount),0) FROM public.sales_transactions WHERE order_time::date >= v_month),
    'outlets_total', (SELECT COUNT(*) FROM public.outlets WHERE is_active AND deleted_at IS NULL),
    'outlets_red', (SELECT COUNT(*) FROM public.outlet_financial_health WHERE period_type='monthly' AND for_date >= v_month AND classification='red'),
    'staff_present', (SELECT COUNT(*) FROM public.attendance_records WHERE work_date = v_today AND status IN ('clocked_in','clocked_out')),
    'open_maintenance', (SELECT COUNT(*) FROM public.maintenance_tickets WHERE status IN ('open','assigned','in_progress')),
    'critical_maintenance', (SELECT COUNT(*) FROM public.maintenance_tickets WHERE priority='critical' AND status != 'completed'),
    'pending_approvals', (SELECT COUNT(*) FROM public.purchase_orders WHERE status='pending'),
    'open_complaints', (SELECT COUNT(*) FROM public.customer_feedback WHERE is_complaint AND status NOT IN ('closed','published')),
    'generated_at', now()
  );
  RETURN v_result;
END;
$$;

-- ════════════════════════════════════════════════════════════
-- GRANTS — expose RPCs to authenticated + service_role
-- (RLS still applies to the underlying tables for non-SECURITY-DEFINER paths;
--  these are SECURITY DEFINER so callers get aggregated data without row leakage.)
-- ════════════════════════════════════════════════════════════
GRANT EXECUTE ON FUNCTION
  public.rpc_inventory_reorder_list, public.rpc_inventory_expiring,
  public.rpc_sales_summary, public.rpc_sales_trend, public.rpc_forecast_accuracy,
  public.rpc_labour_summary, public.rpc_finance_pnl, public.rpc_kpi_leaderboard,
  public.rpc_executive_snapshot
TO authenticated, service_role;
