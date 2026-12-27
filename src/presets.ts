import type { AuditConfig } from "./audit.js";

/**
 * Starting point for a Supabase project. A policy counts as scoped when it calls `auth.uid()`
 * or reads the JWT (`auth.jwt()`), the two ways Supabase exposes the caller. Extend
 * `scopeGuards` with your own helpers, e.g. a SECURITY DEFINER `current_org_id()`.
 */
export const supabasePreset = {
  browserRoles: ["anon", "authenticated", "public"],
  scopeGuards: ["auth\\.uid\\s*\\(\\s*\\)", "auth\\.jwt\\s*\\(\\s*\\)"],
  realtimePublications: ["supabase_realtime"],
} as const satisfies AuditConfig;

/** Merge a preset with project settings. Arrays concatenate; table exemptions merge per list. */
export function withPreset(preset: AuditConfig, config: Partial<AuditConfig>): AuditConfig {
  const concat = (a?: readonly string[], b?: readonly string[]) => (a || b ? [...(a ?? []), ...(b ?? [])] : undefined);
  const pt = preset.tables ?? {};
  const ct = config.tables ?? {};
  return {
    browserRoles: config.browserRoles ?? preset.browserRoles,
    scopeGuards: concat(preset.scopeGuards, config.scopeGuards) ?? [],
    adminGuards: concat(preset.adminGuards, config.adminGuards),
    realtimePublications: config.realtimePublications ?? preset.realtimePublications,
    tables: {
      rlsDisabled: concat(pt.rlsDisabled, ct.rlsDisabled),
      denyAll: concat(pt.denyAll, ct.denyAll),
      public: concat(pt.public, ct.public),
      adminOnly: concat(pt.adminOnly, ct.adminOnly),
      unscopedPolicies: { ...pt.unscopedPolicies, ...ct.unscopedPolicies },
    },
  };
}
