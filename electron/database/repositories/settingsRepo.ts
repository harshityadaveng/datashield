import type Database from "better-sqlite3";
import type { ApplicationSettings } from "../../types/shared";

export const DEFAULT_SETTINGS: ApplicationSettings = {
  minimizeToTray: true,
  startMinimized: false,
  launchAtStartup: false,
  notificationsEnabled: true,
  fileMonitorEnabled: true,
  hashEnabled: true,
  maxHashSizeMb: 25,
  largeChangeMb: 10,
  debounceMs: 350,
  watchedExtensions: [],
  retentionDays: 90,
  localOnlyMode: true,
  networkMonitorEnabled: true,
  networkPollMs: 4000,
  processMonitorEnabled: true,
  processPollMs: 6000,
  alertOnNewAppConnection: true,
  repeatedConnThreshold: 8,
};

export class SettingsRepository {
  constructor(private readonly db: Database.Database) {
    this.ensureDefaults();
  }

  private ensureDefaults(): void {
    const now = new Date().toISOString();
    const stmt = this.db.prepare(
      "INSERT OR IGNORE INTO ApplicationSettings (key, value_json, updated_at) VALUES (?, ?, ?)"
    );
    const tx = this.db.transaction(() => {
      for (const [key, val] of Object.entries(DEFAULT_SETTINGS)) {
        stmt.run(key, JSON.stringify(val), now);
      }
    });
    tx();
  }

  public getAll(): ApplicationSettings {
    const rows = this.db
      .prepare("SELECT key, value_json FROM ApplicationSettings")
      .all() as Array<{ key: string; value_json: string }>;
    const merged: Record<string, unknown> = { ...DEFAULT_SETTINGS };
    for (const row of rows) {
      if (!(row.key in DEFAULT_SETTINGS)) continue;
      try {
        merged[row.key] = JSON.parse(row.value_json);
      } catch {
        // keep default value if corrupted
      }
    }
    return merged as unknown as ApplicationSettings;
  }

  public update(patch: Partial<ApplicationSettings>): ApplicationSettings {
    const current = this.getAll();
    const next: ApplicationSettings = { ...current, ...patch, localOnlyMode: true };
    const now = new Date().toISOString();
    const stmt = this.db.prepare(
      `INSERT INTO ApplicationSettings (key, value_json, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET
         value_json = excluded.value_json,
         updated_at = excluded.updated_at`
    );
    const tx = this.db.transaction(() => {
      for (const [key, val] of Object.entries(next)) {
        stmt.run(key, JSON.stringify(val), now);
      }
    });
    tx();
    return next;
  }
}
