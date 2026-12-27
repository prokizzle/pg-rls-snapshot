import { describe, expect, it, vi } from "vitest";

import {
  captureSnapshot,
  normalizeSnapshot,
  parseRoles,
  parseSnapshot,
  SNAPSHOT_QUERY,
  serializeSnapshot,
} from "../src/snapshot.js";

const rawRows = [
  {
    table_name: "posts",
    rls_enabled: true,
    rls_forced: false,
    policies: [
      {
        name: "posts_update",
        cmd: "UPDATE",
        permissive: "PERMISSIVE",
        roles: "{authenticated}",
        using: "(auth.uid() = owner)",
        with_check: null,
      },
      { name: "posts_select", cmd: "SELECT", permissive: "PERMISSIVE", roles: '{"anon",authenticated}', using: "true" },
    ],
    publications: ["supabase_realtime"],
  },
  { table_name: "accounts", rls_enabled: false, rls_forced: false, policies: [], publications: [] },
];

describe("parseRoles", () => {
  it("parses the Postgres array text form, unquoting and sorting", () => {
    expect(parseRoles('{"service role",anon}')).toEqual(["anon", "service role"]);
  });

  it("accepts a real array and tolerates junk", () => {
    expect(parseRoles(["b", "a"])).toEqual(["a", "b"]);
    expect(parseRoles(null)).toEqual([]);
    expect(parseRoles("{}")).toEqual([]);
  });
});

describe("normalizeSnapshot", () => {
  it("sorts tables and policies by name and fills missing fields", () => {
    const snap = normalizeSnapshot(rawRows);
    expect(snap.tables.map((t) => t.table)).toEqual(["accounts", "posts"]);
    expect(snap.tables[1]?.policies.map((p) => p.name)).toEqual(["posts_select", "posts_update"]);
    expect(snap.tables[1]?.policies[0]).toEqual({
      name: "posts_select",
      cmd: "SELECT",
      permissive: "PERMISSIVE",
      roles: ["anon", "authenticated"],
      using: "true",
      with_check: null,
    });
  });

  it("is byte-identical regardless of input order", () => {
    const a = serializeSnapshot(normalizeSnapshot(rawRows));
    const b = serializeSnapshot(normalizeSnapshot([...rawRows].reverse()));
    expect(a).toBe(b);
  });

  it("decodes json columns a driver returned as text", () => {
    const snap = normalizeSnapshot([
      { table_name: "t", rls_enabled: true, rls_forced: true, policies: "[]", publications: '["pub"]' },
    ]);
    expect(snap.tables[0]).toMatchObject({ rls_forced: true, publications: ["pub"], policies: [] });
  });

  it("handles an empty schema", () => {
    expect(normalizeSnapshot([], { schema: "app" })).toEqual({
      $comment: expect.any(String),
      schema: "app",
      tables: [],
    });
  });

  it("serializes with a trailing newline", () => {
    expect(serializeSnapshot(normalizeSnapshot([])).endsWith("}\n")).toBe(true);
  });
});

describe("captureSnapshot", () => {
  it("passes schema and publications as parameters, never interpolated", async () => {
    const query = vi.fn().mockResolvedValue(rawRows);
    const snap = await captureSnapshot(query, { schema: "app", publications: ["supabase_realtime"] });
    expect(query).toHaveBeenCalledWith(SNAPSHOT_QUERY, ["app", ["supabase_realtime"]]);
    expect(snap.schema).toBe("app");
    expect(snap.tables).toHaveLength(2);
  });
});

describe("parseSnapshot", () => {
  it("round-trips a serialized snapshot", () => {
    const text = serializeSnapshot(normalizeSnapshot(rawRows));
    expect(parseSnapshot(text)).toEqual(JSON.parse(text));
  });

  it("rejects a file that is not a snapshot", () => {
    expect(() => parseSnapshot("{}")).toThrow(/Not an RLS snapshot/);
  });
});
