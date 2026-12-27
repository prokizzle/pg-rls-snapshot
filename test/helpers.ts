import type { Snapshot, SnapshotPolicy, SnapshotTable } from "../src/snapshot.js";

export function policy(overrides: Partial<SnapshotPolicy> & { name: string }): SnapshotPolicy {
  return {
    cmd: "SELECT",
    permissive: "PERMISSIVE",
    roles: ["authenticated"],
    using: null,
    with_check: null,
    ...overrides,
  };
}

export function table(overrides: Partial<SnapshotTable> & { table: string }): SnapshotTable {
  return { rls_enabled: true, rls_forced: false, publications: [], policies: [], ...overrides };
}

export function snapshot(tables: SnapshotTable[]): Snapshot {
  return { $comment: "test", schema: "public", tables };
}
