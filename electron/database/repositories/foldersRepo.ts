import type Database from "better-sqlite3";
import path from "path";
import type { ExcludedFolder, ProtectedFolder } from "../../types/shared";

interface RawFolderRow {
  id: number;
  path: string;
  label: string;
  recursive: number;
  enabled: number;
  sensitivity: "standard" | "high";
  added_at: string;
}

interface RawExclusionRow {
  id: number;
  pattern: string;
  reason: string | null;
  added_at: string;
}

export class FoldersRepository {
  constructor(private readonly db: Database.Database) {}

  public listProtected(): ProtectedFolder[] {
    const rows = this.db
      .prepare("SELECT * FROM ProtectedFolders ORDER BY id ASC")
      .all() as RawFolderRow[];
    return rows.map((r) => ({
      id: r.id,
      path: r.path,
      label: r.label,
      recursive: Boolean(r.recursive),
      enabled: Boolean(r.enabled),
      sensitivity: r.sensitivity,
      status: r.enabled ? "stopped" : "paused",
      lastError: null,
      addedAt: r.added_at,
    }));
  }

  public addProtected(input: {
    folderPath: string;
    label?: string;
    recursive?: boolean;
    sensitivity?: "standard" | "high";
  }): ProtectedFolder {
    const normalized = path.resolve(input.folderPath);
    const label = (input.label || path.basename(normalized) || normalized).trim().slice(0, 80);
    const recursive = input.recursive === false ? 0 : 1;
    const sensitivity = input.sensitivity === "high" ? "high" : "standard";
    const addedAt = new Date().toISOString();

    const info = this.db
      .prepare(
        `INSERT INTO ProtectedFolders (path, label, recursive, enabled, sensitivity, added_at)
         VALUES (?, ?, ?, 1, ?, ?)`
      )
      .run(normalized, label, recursive, sensitivity, addedAt);

    return {
      id: Number(info.lastInsertRowid),
      path: normalized,
      label,
      recursive: Boolean(recursive),
      enabled: true,
      sensitivity,
      status: "stopped",
      lastError: null,
      addedAt,
    };
  }

  public removeProtected(id: number): boolean {
    const info = this.db.prepare("DELETE FROM ProtectedFolders WHERE id = ?").run(id);
    return info.changes > 0;
  }

  public setProtectedEnabled(id: number, enabled: boolean): boolean {
    const info = this.db
      .prepare("UPDATE ProtectedFolders SET enabled = ? WHERE id = ?")
      .run(enabled ? 1 : 0, id);
    return info.changes > 0;
  }

  public listExcluded(): ExcludedFolder[] {
    const rows = this.db
      .prepare("SELECT * FROM ExcludedFolders ORDER BY id ASC")
      .all() as RawExclusionRow[];
    return rows.map((r) => ({
      id: r.id,
      pattern: r.pattern,
      reason: r.reason,
      addedAt: r.added_at,
    }));
  }

  public addExcluded(pattern: string, reason?: string): ExcludedFolder {
    const cleaned = pattern.trim();
    const addedAt = new Date().toISOString();
    const info = this.db
      .prepare("INSERT INTO ExcludedFolders (pattern, reason, added_at) VALUES (?, ?, ?)")
      .run(cleaned, reason?.trim() || null, addedAt);
    return {
      id: Number(info.lastInsertRowid),
      pattern: cleaned,
      reason: reason?.trim() || null,
      addedAt,
    };
  }

  public removeExcluded(id: number): boolean {
    const info = this.db.prepare("DELETE FROM ExcludedFolders WHERE id = ?").run(id);
    return info.changes > 0;
  }
}
