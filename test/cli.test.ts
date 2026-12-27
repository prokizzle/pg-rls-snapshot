import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { run } from "../src/cli.js";
import { serializeSnapshot } from "../src/snapshot.js";
import { policy, snapshot, table } from "./helpers.js";

let dir: string;
let out: string;
let err: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "rls-cli-"));
  out = "";
  err = "";
  vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
    out += String(chunk);
    return true;
  });
  vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
    err += String(chunk);
    return true;
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function writeFixture(tables: Parameters<typeof snapshot>[0], config: object) {
  writeFileSync(join(dir, "rls-snapshot.json"), serializeSnapshot(snapshot(tables)));
  const configPath = join(dir, "rls-snapshot.config.json");
  writeFileSync(configPath, JSON.stringify(config));
  return configPath;
}

describe("cli lint", () => {
  it("exits 0 when the snapshot passes", async () => {
    const cfg = writeFixture([table({ table: "a", policies: [policy({ name: "p", using: "auth.uid() = id" })] })], {
      preset: "supabase",
    });
    expect(await run(["lint", "--config", cfg])).toBe(0);
    expect(out).toContain("No findings.");
  });

  it("exits 1 and reports findings, resolving the snapshot next to the config", async () => {
    const cfg = writeFixture([table({ table: "a", rls_enabled: false })], { preset: "supabase" });
    expect(await run(["lint", "--config", cfg])).toBe(1);
    expect(out).toContain("rls-disabled");
  });

  it("prints JSON with --json", async () => {
    const cfg = writeFixture([table({ table: "a" })], { preset: "supabase" });
    expect(await run(["lint", "--config", cfg, "--json"])).toBe(1);
    expect(JSON.parse(out)).toEqual([expect.objectContaining({ rule: "no-policies", table: "a" })]);
  });

  it("exits 2 without scope guards or without a snapshot", async () => {
    const cfg = writeFixture([], {});
    expect(await run(["lint", "--config", cfg])).toBe(2);
    expect(err).toContain("scope guards");

    expect(await run(["lint", "--config", cfg, "--snapshot", join(dir, "nope.json")])).toBe(2);
    expect(err).toContain("Snapshot not found");
  });
});

describe("cli usage", () => {
  it("prints help and rejects unknown commands", async () => {
    expect(await run(["--help"])).toBe(0);
    expect(out).toContain("Usage: pg-rls-snapshot");
    expect(await run(["bogus", "--config", writeFixture([], {})])).toBe(2);
    expect(err).toContain("Unknown command: bogus");
  });

  it("requires a connection string for generate", async () => {
    const prev = process.env.DATABASE_URL;
    delete process.env.DATABASE_URL;
    try {
      expect(await run(["generate", "--config", writeFixture([], {})])).toBe(2);
      expect(err).toContain("DATABASE_URL");
    } finally {
      if (prev !== undefined) process.env.DATABASE_URL = prev;
    }
  });
});
