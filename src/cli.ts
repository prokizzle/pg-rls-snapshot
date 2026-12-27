import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

import { type AuditConfig, auditSnapshot, formatFindings } from "./audit.js";
import { supabasePreset, withPreset } from "./presets.js";
import { captureSnapshot, parseSnapshot, type QueryExecutor, serializeSnapshot } from "./snapshot.js";

/** Shape of `rls-snapshot.config.json` (or `.mjs` / `.js` default export). Every field is optional. */
export interface CliConfig {
  /** Snapshot file path, relative to the config file's directory. Default `rls-snapshot.json`. */
  snapshot?: string;
  schema?: string;
  publications?: string[];
  /** Start from a preset. `"supabase"` is the only one today. */
  preset?: "supabase";
  audit?: Partial<AuditConfig>;
}

const DEFAULT_CONFIG_FILES = ["rls-snapshot.config.json", "rls-snapshot.config.mjs", "rls-snapshot.config.js"];

const USAGE = `Usage: pg-rls-snapshot <command> [options]

Commands:
  generate   Query the database and write the snapshot file
  check      Exit 1 if the snapshot file differs from the database
  lint       Audit the snapshot file against the config (no database needed)

Options:
  --config <file>        Config file (default: ${DEFAULT_CONFIG_FILES.join(" | ")})
  --snapshot <file>      Snapshot path (default: rls-snapshot.json)
  --db-url <url>         Connection string (default: $DATABASE_URL)
  --schema <name>        Schema to snapshot (default: public)
  --publication <name>   Record membership in this publication; repeatable
  --json                 lint: print findings as JSON
  -h, --help             Show this help
`;

async function loadConfig(path: string | undefined): Promise<{ config: CliConfig; dir: string }> {
  const candidate = path ?? DEFAULT_CONFIG_FILES.find((f) => existsSync(f));
  if (!candidate) return { config: {}, dir: process.cwd() };
  const abs = resolve(candidate);
  if (!existsSync(abs)) throw new Error(`Config file not found: ${candidate}`);
  const dir = resolve(abs, "..");
  if (abs.endsWith(".json")) return { config: JSON.parse(readFileSync(abs, "utf8")) as CliConfig, dir };
  const mod = (await import(pathToFileURL(abs).href)) as { default?: CliConfig };
  return { config: mod.default ?? {}, dir };
}

async function connect(url: string): Promise<{ query: QueryExecutor; close: () => Promise<void> }> {
  const { default: postgres } = await import("postgres");
  const sql = postgres(url, { max: 1, onnotice: () => {} });
  return {
    query: (text, params) => sql.unsafe(text, params as never[]) as unknown as Promise<Record<string, unknown>[]>,
    close: () => sql.end({ timeout: 5 }),
  };
}

function auditConfigFrom(config: CliConfig): AuditConfig {
  const base: AuditConfig = config.preset === "supabase" ? supabasePreset : { scopeGuards: [] };
  return withPreset(base, config.audit ?? {});
}

export async function run(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      config: { type: "string" },
      snapshot: { type: "string" },
      "db-url": { type: "string" },
      schema: { type: "string" },
      publication: { type: "string", multiple: true },
      json: { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });

  const command = positionals[0];
  if (values.help || !command) {
    process.stdout.write(USAGE);
    return values.help ? 0 : 2;
  }

  const { config, dir } = await loadConfig(values.config);
  const snapshotPath = values.snapshot
    ? resolve(values.snapshot)
    : resolve(dir, config.snapshot ?? "rls-snapshot.json");

  if (command === "lint") {
    if (!existsSync(snapshotPath)) {
      process.stderr.write(`Snapshot not found: ${snapshotPath}. Run \`pg-rls-snapshot generate\` first.\n`);
      return 2;
    }
    const auditConfig = auditConfigFrom(config);
    if (auditConfig.scopeGuards.length === 0) {
      process.stderr.write('lint needs scope guards: set "preset": "supabase" or "audit.scopeGuards" in the config.\n');
      return 2;
    }
    const findings = auditSnapshot(parseSnapshot(readFileSync(snapshotPath, "utf8")), auditConfig);
    process.stdout.write(values.json ? `${JSON.stringify(findings, null, 2)}\n` : `${formatFindings(findings)}\n`);
    return findings.length === 0 ? 0 : 1;
  }

  if (command !== "generate" && command !== "check") {
    process.stderr.write(`Unknown command: ${command}\n\n${USAGE}`);
    return 2;
  }

  const url = values["db-url"] ?? process.env.DATABASE_URL;
  if (!url) {
    process.stderr.write("A connection string is required: pass --db-url or set DATABASE_URL.\n");
    return 2;
  }
  const db = await connect(url);
  let next: string;
  try {
    const snapshot = await captureSnapshot(db.query, {
      schema: values.schema ?? config.schema,
      publications:
        values.publication ?? config.publications ?? (config.preset === "supabase" ? ["supabase_realtime"] : []),
    });
    next = serializeSnapshot(snapshot);
  } finally {
    await db.close();
  }

  if (command === "check") {
    const current = existsSync(snapshotPath) ? readFileSync(snapshotPath, "utf8") : "";
    if (current !== next) {
      process.stderr.write(`${snapshotPath} is stale. Regenerate with: pg-rls-snapshot generate\n`);
      return 1;
    }
    process.stdout.write(`${snapshotPath} is up to date.\n`);
    return 0;
  }

  writeFileSync(snapshotPath, next);
  const parsed = parseSnapshot(next);
  const policies = parsed.tables.reduce((n, t) => n + t.policies.length, 0);
  process.stdout.write(`Wrote ${snapshotPath}: ${parsed.tables.length} tables, ${policies} policies.\n`);
  return 0;
}
