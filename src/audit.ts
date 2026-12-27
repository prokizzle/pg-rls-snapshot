import type { Snapshot, SnapshotPolicy, SnapshotTable } from "./snapshot.js";

/**
 * What the audit enforces. Guards are regular-expression sources (strings, so the config can
 * live in JSON) matched case-insensitively against a policy's `USING` and `WITH CHECK` text.
 */
export interface AuditConfig {
  /**
   * Roles a client can authenticate as. Scoping only has to hold for policies granted to one of
   * these; a policy granted only to a server role is out of scope. Default: `anon`,
   * `authenticated`, `public`.
   */
  browserRoles?: readonly string[];
  /** A browser-reachable policy must match at least one, e.g. `"auth\\.uid\\(\\)"`. */
  scopeGuards: readonly string[];
  /** A `SELECT` policy on an `adminOnly` table must match at least one. */
  adminGuards?: readonly string[];
  /** Publications whose tables broadcast rows to clients (e.g. `supabase_realtime`). */
  realtimePublications?: readonly string[];
  tables?: TableExemptions;
}

export interface TableExemptions {
  /** May have RLS disabled. */
  rlsDisabled?: readonly string[];
  /** RLS on with no policy on purpose: only bypass-RLS roles may touch them. */
  denyAll?: readonly string[];
  /** Policies may be unscoped (public reference data, listings). */
  public?: readonly string[];
  /** `SELECT` policies must match `adminGuards`. */
  adminOnly?: readonly string[];
  /** Individual policies allowed to be unscoped, keyed by table. Prefer fixing over listing. */
  unscopedPolicies?: Readonly<Record<string, readonly string[]>>;
}

export type RuleId =
  | "rls-disabled"
  | "no-policies"
  | "unscoped-policy"
  | "admin-select-unguarded"
  | "realtime-unscoped"
  | "stale-exemption";

export interface Finding {
  rule: RuleId;
  table: string;
  policy?: string;
  message: string;
}

export const DEFAULT_BROWSER_ROLES: readonly string[] = ["anon", "authenticated", "public"];

function compile(sources: readonly string[] | undefined): RegExp[] {
  return (sources ?? []).map((s) => new RegExp(s, "i"));
}

function policyText(p: SnapshotPolicy): string {
  return `${p.using ?? ""}\n${p.with_check ?? ""}`;
}

function matchesAny(p: SnapshotPolicy, guards: readonly RegExp[]): boolean {
  const text = policyText(p);
  return guards.some((g) => g.test(text));
}

const readsRows = (p: SnapshotPolicy) => p.cmd === "SELECT" || p.cmd === "ALL";

/**
 * Lint a snapshot. Pure and synchronous, so it runs in any test runner or CI step without a
 * database. Returns every finding; an empty array means the posture passes.
 */
export function auditSnapshot(snapshot: Snapshot, config: AuditConfig): Finding[] {
  if (!config.scopeGuards?.length) {
    throw new Error("auditSnapshot: `scopeGuards` must list at least one pattern.");
  }

  const browserRoles = new Set(config.browserRoles ?? DEFAULT_BROWSER_ROLES);
  const scopeGuards = compile(config.scopeGuards);
  const adminGuards = compile(config.adminGuards);
  const realtime = new Set(config.realtimePublications ?? []);
  const ex = config.tables ?? {};
  const rlsDisabled = new Set(ex.rlsDisabled ?? []);
  const denyAll = new Set(ex.denyAll ?? []);
  const publicTables = new Set(ex.public ?? []);
  const adminOnly = new Set(ex.adminOnly ?? []);
  const unscopedOk = ex.unscopedPolicies ?? {};

  const reachable = (p: SnapshotPolicy) => p.roles.some((r) => browserRoles.has(r));
  const findings: Finding[] = [];

  for (const t of snapshot.tables) {
    if (!t.rls_enabled) {
      if (!rlsDisabled.has(t.table)) {
        findings.push({
          rule: "rls-disabled",
          table: t.table,
          message: `RLS is disabled. Run: ALTER TABLE ${snapshot.schema}.${t.table} ENABLE ROW LEVEL SECURITY;`,
        });
      }
    } else if (t.policies.length === 0 && !denyAll.has(t.table)) {
      findings.push({
        rule: "no-policies",
        table: t.table,
        message:
          "RLS is enabled but there is no policy. Add one, or list the table under `denyAll` if that is intended.",
      });
    }

    for (const p of t.policies) {
      if (!reachable(p)) continue;

      if (adminOnly.has(t.table)) {
        if (readsRows(p) && !matchesAny(p, adminGuards)) {
          findings.push({
            rule: "admin-select-unguarded",
            table: t.table,
            policy: p.name,
            message: "Admin-only table has a SELECT policy that matches no admin guard.",
          });
        }
        continue;
      }

      if (publicTables.has(t.table)) continue;
      if (unscopedOk[t.table]?.includes(p.name)) continue;
      if (!matchesAny(p, scopeGuards)) {
        findings.push({
          rule: "unscoped-policy",
          table: t.table,
          policy: p.name,
          message: `Policy is granted to ${p.roles.join(", ")} but matches no scope guard.`,
        });
      }
    }

    findings.push(...auditRealtime(t, realtime, publicTables, reachable, scopeGuards));
  }

  findings.push(...staleExemptions(snapshot, ex));
  return findings;
}

/**
 * A published table broadcasts row changes to subscribers, filtered by the subscriber's SELECT
 * policies. Without RLS, or without a scoped policy that lets a client read rows, it either
 * leaks every row or delivers nothing.
 */
function auditRealtime(
  t: SnapshotTable,
  realtime: ReadonlySet<string>,
  publicTables: ReadonlySet<string>,
  reachable: (p: SnapshotPolicy) => boolean,
  scopeGuards: readonly RegExp[],
): Finding[] {
  const published = t.publications.filter((p) => realtime.has(p));
  if (published.length === 0 || publicTables.has(t.table)) return [];

  if (!t.rls_enabled) {
    return [
      {
        rule: "realtime-unscoped",
        table: t.table,
        message: `Published to ${published.join(", ")} with RLS disabled: every subscriber receives every row.`,
      },
    ];
  }
  const scopedRead = t.policies.some((p) => reachable(p) && readsRows(p) && matchesAny(p, scopeGuards));
  if (scopedRead) return [];
  return [
    {
      rule: "realtime-unscoped",
      table: t.table,
      message: `Published to ${published.join(", ")} but no scoped SELECT policy lets a client receive rows.`,
    },
  ];
}

/**
 * An exemption that no longer matches reality reads as debt that does not exist and hides the
 * debt that does. Flag entries for missing tables, and entries the table has outgrown.
 */
function staleExemptions(snapshot: Snapshot, ex: TableExemptions): Finding[] {
  const tables = new Map(snapshot.tables.map((t) => [t.table, t]));
  const findings: Finding[] = [];
  const stale = (table: string, message: string, policy?: string) =>
    findings.push({ rule: "stale-exemption", table, ...(policy ? { policy } : {}), message });

  const lists: [keyof TableExemptions, readonly string[] | undefined][] = [
    ["rlsDisabled", ex.rlsDisabled],
    ["denyAll", ex.denyAll],
    ["public", ex.public],
    ["adminOnly", ex.adminOnly],
  ];
  for (const [list, names] of lists) {
    for (const name of names ?? []) {
      if (!tables.has(name)) stale(name, `Listed under \`${list}\` but the table does not exist.`);
    }
  }

  for (const name of ex.rlsDisabled ?? []) {
    if (tables.get(name)?.rls_enabled) stale(name, "Listed under `rlsDisabled` but RLS is enabled. Remove the entry.");
  }
  for (const name of ex.denyAll ?? []) {
    const t = tables.get(name);
    if (t && t.policies.length > 0) stale(name, "Listed under `denyAll` but the table has policies. Remove the entry.");
  }
  for (const [name, policies] of Object.entries(ex.unscopedPolicies ?? {})) {
    const t = tables.get(name);
    if (!t) {
      stale(name, "Listed under `unscopedPolicies` but the table does not exist.");
      continue;
    }
    for (const policy of policies) {
      if (!t.policies.some((p) => p.name === policy)) {
        stale(name, "Listed under `unscopedPolicies` but the policy does not exist.", policy);
      }
    }
  }
  return findings;
}

/** Human-readable report, one finding per line, grouped by rule. */
export function formatFindings(findings: readonly Finding[]): string {
  if (findings.length === 0) return "No findings.";
  const byRule = new Map<RuleId, Finding[]>();
  for (const f of findings) byRule.set(f.rule, [...(byRule.get(f.rule) ?? []), f]);
  const sections = [...byRule].map(([rule, items]) => {
    const lines = items.map((f) => `  - ${f.table}${f.policy ? `.${f.policy}` : ""}: ${f.message}`);
    return `${rule} (${items.length})\n${lines.join("\n")}`;
  });
  return `${findings.length} finding(s)\n\n${sections.join("\n\n")}`;
}

/** Throws with the formatted report when there are findings. Handy inside a test. */
export function assertNoFindings(snapshot: Snapshot, config: AuditConfig): void {
  const findings = auditSnapshot(snapshot, config);
  if (findings.length > 0) throw new Error(formatFindings(findings));
}
