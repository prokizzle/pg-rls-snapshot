import postgres from "postgres";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { auditSnapshot } from "../src/audit.js";
import { supabasePreset } from "../src/presets.js";
import { captureSnapshot, type QueryExecutor } from "../src/snapshot.js";

/**
 * Runs the real catalog query against Postgres. Set DATABASE_URL to a disposable database
 * (CI uses a postgres service container). The test creates and drops its own schema.
 */
const url = process.env.DATABASE_URL;
const SCHEMA = "rls_snapshot_it";
const PUB = "rls_snapshot_it_pub";

describe.skipIf(!url)("captureSnapshot against Postgres", () => {
  const sql = postgres(url ?? "", { max: 1, onnotice: () => {} });
  const query: QueryExecutor = (text, params) =>
    sql.unsafe(text, params as never[]) as unknown as Promise<Record<string, unknown>[]>;

  beforeAll(async () => {
    await sql.unsafe(`
      DROP PUBLICATION IF EXISTS ${PUB};
      DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE;
      CREATE SCHEMA ${SCHEMA};
      DO $$ BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN CREATE ROLE authenticated; END IF;
      END $$;
      CREATE TABLE ${SCHEMA}.posts (id int PRIMARY KEY, owner text, body text);
      CREATE TABLE ${SCHEMA}.secrets (id int PRIMARY KEY);
      CREATE TABLE ${SCHEMA}.open_table (id int PRIMARY KEY);
      ALTER TABLE ${SCHEMA}.posts ENABLE ROW LEVEL SECURITY;
      ALTER TABLE ${SCHEMA}.secrets ENABLE ROW LEVEL SECURITY;
      ALTER TABLE ${SCHEMA}.secrets FORCE ROW LEVEL SECURITY;
      CREATE POLICY posts_select ON ${SCHEMA}.posts FOR SELECT TO authenticated
        USING (owner = current_setting('request.jwt.claim.sub', true));
      CREATE POLICY posts_insert ON ${SCHEMA}.posts FOR INSERT TO authenticated, public WITH CHECK (true);
      CREATE PUBLICATION ${PUB} FOR TABLE ${SCHEMA}.posts;
    `);
  });

  afterAll(async () => {
    await sql.unsafe(`DROP PUBLICATION IF EXISTS ${PUB}; DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE;`);
    await sql.end({ timeout: 5 });
  });

  it("captures tables, RLS flags, policies and publication membership", async () => {
    const snap = await captureSnapshot(query, { schema: SCHEMA, publications: [PUB] });
    expect(snap.schema).toBe(SCHEMA);
    expect(snap.tables.map((t) => t.table)).toEqual(["open_table", "posts", "secrets"]);

    const [open, posts, secrets] = snap.tables;
    expect(open).toMatchObject({ rls_enabled: false, publications: [], policies: [] });
    expect(secrets).toMatchObject({ rls_enabled: true, rls_forced: true, policies: [] });
    expect(posts?.publications).toEqual([PUB]);
    expect(posts?.policies).toEqual([
      {
        name: "posts_insert",
        cmd: "INSERT",
        permissive: "PERMISSIVE",
        // Postgres collapses a grant list that includes PUBLIC to just {public}.
        roles: ["public"],
        using: null,
        with_check: "true",
      },
      {
        name: "posts_select",
        cmd: "SELECT",
        permissive: "PERMISSIVE",
        roles: ["authenticated"],
        using: expect.stringContaining("current_setting"),
        with_check: null,
      },
    ]);
  });

  it("is stable across captures", async () => {
    const a = await captureSnapshot(query, { schema: SCHEMA, publications: [PUB] });
    const b = await captureSnapshot(query, { schema: SCHEMA, publications: [PUB] });
    expect(b).toEqual(a);
  });

  it("feeds the audit", async () => {
    const snap = await captureSnapshot(query, { schema: SCHEMA, publications: [PUB] });
    const findings = auditSnapshot(snap, {
      ...supabasePreset,
      scopeGuards: ["request\\.jwt\\.claim\\.sub"],
      realtimePublications: [PUB],
    });
    expect(findings.map((f) => `${f.rule}:${f.table}${f.policy ? `.${f.policy}` : ""}`).sort()).toEqual([
      "no-policies:secrets",
      "rls-disabled:open_table",
      "unscoped-policy:posts.posts_insert",
    ]);
  });
});
