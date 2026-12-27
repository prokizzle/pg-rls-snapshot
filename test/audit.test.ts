import { describe, expect, it } from "vitest";

import { type AuditConfig, assertNoFindings, auditSnapshot, formatFindings } from "../src/audit.js";
import { supabasePreset, withPreset } from "../src/presets.js";
import { policy, snapshot, table } from "./helpers.js";

const config: AuditConfig = {
  scopeGuards: ["auth\\.uid\\(\\)", "current_org_id\\(\\)"],
  adminGuards: ["is_admin\\(\\)"],
  realtimePublications: ["supabase_realtime"],
};

const scoped = (name: string, cmd = "SELECT") => policy({ name, cmd, using: "(owner = auth.uid())" });
const rules = (snap: ReturnType<typeof snapshot>, cfg: AuditConfig = config) =>
  auditSnapshot(snap, cfg).map((f) => `${f.rule}:${f.table}${f.policy ? `.${f.policy}` : ""}`);

describe("auditSnapshot", () => {
  it("passes a well-scoped schema", () => {
    expect(rules(snapshot([table({ table: "posts", policies: [scoped("posts_select")] })]))).toEqual([]);
  });

  it("requires at least one scope guard", () => {
    expect(() => auditSnapshot(snapshot([]), { scopeGuards: [] })).toThrow(/scopeGuards/);
  });

  describe("rls-disabled", () => {
    it("flags a table without RLS unless exempted", () => {
      const snap = snapshot([table({ table: "accounts", rls_enabled: false })]);
      expect(rules(snap)).toEqual(["rls-disabled:accounts"]);
      expect(rules(snap, { ...config, tables: { rlsDisabled: ["accounts"] } })).toEqual([]);
    });
  });

  describe("no-policies", () => {
    it("flags RLS with no policy unless listed as deny-all", () => {
      const snap = snapshot([table({ table: "tokens" })]);
      expect(rules(snap)).toEqual(["no-policies:tokens"]);
      expect(rules(snap, { ...config, tables: { denyAll: ["tokens"] } })).toEqual([]);
    });
  });

  describe("unscoped-policy", () => {
    it("flags a browser-reachable policy with no guard", () => {
      const snap = snapshot([table({ table: "posts", policies: [policy({ name: "posts_all", using: "true" })] })]);
      expect(rules(snap)).toEqual(["unscoped-policy:posts.posts_all"]);
    });

    it("checks WITH CHECK as well as USING", () => {
      const p = policy({ name: "posts_insert", cmd: "INSERT", with_check: "(org_id = current_org_id())" });
      expect(rules(snapshot([table({ table: "posts", policies: [p] })]))).toEqual([]);
    });

    it("ignores a policy granted only to server roles", () => {
      const p = policy({ name: "hook", roles: ["supabase_auth_admin"], using: "true" });
      expect(rules(snapshot([table({ table: "profiles", policies: [p] })]))).toEqual([]);
    });

    it("treats the public grantee as browser-reachable", () => {
      const p = policy({ name: "open", roles: ["public"], using: "true" });
      expect(rules(snapshot([table({ table: "posts", policies: [p] })]))).toEqual(["unscoped-policy:posts.open"]);
    });

    it("skips public tables and allowlisted policies", () => {
      const snap = snapshot([
        table({ table: "listings", policies: [policy({ name: "listings_read", using: "true" })] }),
        table({ table: "catalog", policies: [policy({ name: "catalog_read", using: "true" })] }),
      ]);
      const cfg = { ...config, tables: { public: ["listings"], unscopedPolicies: { catalog: ["catalog_read"] } } };
      expect(rules(snap, cfg)).toEqual([]);
    });
  });

  describe("admin-select-unguarded", () => {
    const cfg = { ...config, tables: { adminOnly: ["api_keys"] } };

    it("flags an admin-only SELECT policy without an admin guard, even when user-scoped", () => {
      const snap = snapshot([table({ table: "api_keys", policies: [scoped("api_keys_select")] })]);
      expect(rules(snap, cfg)).toEqual(["admin-select-unguarded:api_keys.api_keys_select"]);
    });

    it("counts ALL as a read and accepts an admin guard", () => {
      const bad = policy({ name: "k_all", cmd: "ALL", using: "true" });
      const good = policy({ name: "k_sel", using: "is_admin()" });
      const snap = snapshot([table({ table: "api_keys", policies: [bad, good] })]);
      expect(rules(snap, cfg)).toEqual(["admin-select-unguarded:api_keys.k_all"]);
    });

    it("does not require an admin guard on writes", () => {
      const p = policy({ name: "k_insert", cmd: "INSERT", with_check: "true" });
      expect(rules(snapshot([table({ table: "api_keys", policies: [p] })]), cfg)).toEqual([]);
    });
  });

  describe("realtime-unscoped", () => {
    it("flags a published table with RLS off", () => {
      const snap = snapshot([table({ table: "msgs", rls_enabled: false, publications: ["supabase_realtime"] })]);
      expect(rules(snap, { ...config, tables: { rlsDisabled: ["msgs"] } })).toEqual(["realtime-unscoped:msgs"]);
    });

    it("flags a published table whose only scoped policy is a write", () => {
      const snap = snapshot([
        table({ table: "msgs", publications: ["supabase_realtime"], policies: [scoped("msgs_insert", "INSERT")] }),
      ]);
      expect(rules(snap)).toEqual(["realtime-unscoped:msgs"]);
    });

    it("passes with a scoped SELECT and ignores publications not configured", () => {
      expect(
        rules(snapshot([table({ table: "msgs", publications: ["supabase_realtime"], policies: [scoped("s")] })])),
      ).toEqual([]);
      expect(
        rules(snapshot([table({ table: "t", publications: ["other"], policies: [scoped("s", "INSERT")] })])),
      ).toEqual([]);
    });
  });

  describe("stale-exemption", () => {
    it("flags exemptions for missing tables and outgrown entries", () => {
      const snap = snapshot([
        table({ table: "was_disabled", policies: [scoped("s")] }),
        table({ table: "was_deny_all", policies: [scoped("s")] }),
        table({ table: "posts", policies: [scoped("s")] }),
      ]);
      const cfg: AuditConfig = {
        ...config,
        tables: {
          rlsDisabled: ["was_disabled"],
          denyAll: ["was_deny_all", "gone"],
          unscopedPolicies: { posts: ["old_policy"], missing: ["x"] },
        },
      };
      expect(rules(snap, cfg).sort()).toEqual(
        [
          "stale-exemption:gone",
          "stale-exemption:missing",
          "stale-exemption:posts.old_policy",
          "stale-exemption:was_deny_all",
          "stale-exemption:was_disabled",
        ].sort(),
      );
    });
  });
});

describe("formatFindings / assertNoFindings", () => {
  it("groups findings by rule", () => {
    const snap = snapshot([table({ table: "a", rls_enabled: false }), table({ table: "b" })]);
    const text = formatFindings(auditSnapshot(snap, config));
    expect(text).toContain("2 finding(s)");
    expect(text).toContain("rls-disabled (1)\n  - a:");
    expect(text).toContain("no-policies (1)\n  - b:");
    expect(formatFindings([])).toBe("No findings.");
  });

  it("throws the report when there are findings", () => {
    expect(() => assertNoFindings(snapshot([table({ table: "a", rls_enabled: false })]), config)).toThrow(
      /rls-disabled/,
    );
    expect(() => assertNoFindings(snapshot([]), config)).not.toThrow();
  });
});

describe("supabasePreset", () => {
  it("accepts auth.uid() and auth.jwt() and merges project guards", () => {
    const cfg = withPreset(supabasePreset, { scopeGuards: ["current_org_id\\(\\)"], tables: { denyAll: ["t"] } });
    const snap = snapshot([
      table({ table: "a", policies: [policy({ name: "p", using: "(user_id = auth.uid())" })] }),
      table({ table: "b", policies: [policy({ name: "p", using: "((auth.jwt() ->> 'org') = org)" })] }),
      table({ table: "c", policies: [policy({ name: "p", using: "(org_id = current_org_id())" })] }),
      table({ table: "t" }),
    ]);
    expect(auditSnapshot(snap, cfg)).toEqual([]);
    expect(cfg.realtimePublications).toEqual(["supabase_realtime"]);
  });
});
