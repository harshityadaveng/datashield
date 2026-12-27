import Database from "better-sqlite3";
import fs from "fs";
import path from "path";
import { ALL_MIGRATIONS } from "./migrations/002_phase4_network_rules";
import type { DatabaseInfo } from "../types/shared";

const MANAGED_TABLES = [
  "SecurityEvents",
  "FileEvents",
  "NetworkEvents",
  "ProcessEvents",
  "NetworkRules",
  "DestinationIntel",
  "SecretFindings",
  "ThreatAlerts",
  "Investigations",
  "ProtectedFolders",
  "ExcludedFolders",
  "FirewallRules",
  "ApplicationSettings",
  "AuditLogs",
];

export class DataShieldDatabase {
  public readonly dbPath: string;
  public readonly db: Database.Database;
  private schemaVersion = 0;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new Database(dbPath, { timeout: 5000 });
    this.db.pragma("journal_mode = WAL");
    this.db.pragma("synchronous = NORMAL");
    this.db.pragma("foreign_keys = ON");
    this.db.pragma("busy_timeout = 5000");
    this.runMigrations();
  }

  private runMigrations(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS SchemaMigrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
    `);

    const appliedRows = this.db
      .prepare("SELECT version FROM SchemaMigrations ORDER BY version ASC")
      .all() as Array<{ version: number }>;
    const applied = new Set(appliedRows.map((r) => r.version));

    for (const migration of ALL_MIGRATIONS) {
      if (applied.has(migration.version)) {
        this.schemaVersion = Math.max(this.schemaVersion, migration.version);
        continue;
      }
      const tx = this.db.transaction(() => {
        migration.up(this.db);
        this.db
          .prepare("INSERT INTO SchemaMigrations (version, name, applied_at) VALUES (?, ?, ?)")
          .run(migration.version, migration.name, new Date().toISOString());
      });
      tx();
      this.schemaVersion = Math.max(this.schemaVersion, migration.version);
    }
  }

  public checkIntegrity(): string {
    try {
      const row = this.db.pragma("integrity_check", { simple: true }) as string;
      return String(row || "unknown");
    } catch (err) {
      return `error: ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  public getInfo(): DatabaseInfo {
    let sizeBytes = 0;
    try {
      sizeBytes = fs.statSync(this.dbPath).size;
    } catch {
      sizeBytes = 0;
    }
    const tableCounts: Record<string, number> = {};
    for (const table of MANAGED_TABLES) {
      const row = this.db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get() as { count: number };
      tableCounts[table] = row?.count ?? 0;
    }
    return {
      dbPath: this.dbPath,
      sizeBytes,
      integrity: this.checkIntegrity(),
      schemaVersion: this.schemaVersion,
      tableCounts,
    };
  }

  public enforceRetention(retentionDays: number): number {
    const days = Math.max(1, Math.min(3650, Math.floor(retentionDays)));
    const cutoff = new Date(Date.now() - days * 86_400_000).toISOString();
    const tx = this.db.transaction(() => {
      const r1 = this.db.prepare("DELETE FROM FileEvents WHERE timestamp < ?").run(cutoff);
      const r2 = this.db.prepare("DELETE FROM SecurityEvents WHERE timestamp < ?").run(cutoff);
      const r3 = this.db.prepare("DELETE FROM NetworkEvents WHERE last_seen < ?").run(cutoff);
      const r4 = this.db.prepare("DELETE FROM ProcessEvents WHERE last_seen < ?").run(cutoff);
      const r5 = this.db.prepare("DELETE FROM DestinationIntel WHERE last_seen < ?").run(cutoff);
      return r1.changes + r2.changes + r3.changes + r4.changes + r5.changes;
    });
    return tx();
  }

  public clearEventHistory(): number {
    const tx = this.db.transaction(() => {
      const r1 = this.db.prepare("DELETE FROM FileEvents").run();
      const r2 = this.db.prepare("DELETE FROM SecurityEvents").run();
      const r3 = this.db.prepare("DELETE FROM NetworkEvents").run();
      const r4 = this.db.prepare("DELETE FROM ProcessEvents").run();
      const r5 = this.db.prepare("DELETE FROM DestinationIntel").run();
      return r1.changes + r2.changes + r3.changes + r4.changes + r5.changes;
    });
    const cleared = tx();
    this.db.pragma("optimize");
    return cleared;
  }

  public close(): void {
    try {
      this.db.pragma("wal_checkpoint(TRUNCATE)");
    } catch {
      // safe close even if checkpoint fails
    }
    this.db.close();
  }
}
