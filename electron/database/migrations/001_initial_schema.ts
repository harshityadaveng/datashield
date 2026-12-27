import type Database from "better-sqlite3";

export interface Migration {
  version: number;
  name: string;
  up: (db: Database.Database) => void;
}

export const INITIAL_MIGRATION: Migration = {
  version: 1,
  name: "initial_schema",
  up: (db: Database.Database) => {
    db.exec(`
      CREATE TABLE IF NOT EXISTS SchemaMigrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS SecurityEvents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        category TEXT NOT NULL,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        severity TEXT NOT NULL,
        evidence_label TEXT NOT NULL DEFAULT 'observed',
        evidence_source TEXT NOT NULL,
        related_path TEXT,
        timestamp TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_security_events_ts ON SecurityEvents(timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_security_events_severity ON SecurityEvents(severity);

      CREATE TABLE IF NOT EXISTS FileEvents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_path TEXT NOT NULL,
        file_name TEXT NOT NULL,
        event_type TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        process_name TEXT,
        pid INTEGER,
        file_size INTEGER,
        previous_path TEXT,
        sha256 TEXT,
        severity TEXT NOT NULL,
        evidence_label TEXT NOT NULL DEFAULT 'observed',
        evidence_source TEXT NOT NULL,
        details TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_file_events_ts ON FileEvents(timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_file_events_type ON FileEvents(event_type);
      CREATE INDEX IF NOT EXISTS idx_file_events_severity ON FileEvents(severity);

      CREATE TABLE IF NOT EXISTS NetworkEvents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        process_name TEXT,
        pid INTEGER,
        executable_path TEXT,
        remote_ip TEXT NOT NULL,
        remote_port INTEGER NOT NULL,
        protocol TEXT NOT NULL,
        connection_state TEXT,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        duration_ms INTEGER,
        severity TEXT NOT NULL DEFAULT 'info',
        evidence_label TEXT NOT NULL DEFAULT 'observed',
        evidence_source TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_network_events_last_seen ON NetworkEvents(last_seen DESC);

      CREATE TABLE IF NOT EXISTS ProcessEvents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        process_name TEXT NOT NULL,
        pid INTEGER NOT NULL,
        executable_path TEXT,
        publisher TEXT,
        is_signed INTEGER,
        cpu_percent REAL,
        memory_bytes INTEGER,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        trust_assessment TEXT NOT NULL DEFAULT 'unknown'
      );
      CREATE INDEX IF NOT EXISTS idx_process_events_last_seen ON ProcessEvents(last_seen DESC);

      CREATE TABLE IF NOT EXISTS SecretFindings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_type TEXT NOT NULL,
        file_path TEXT NOT NULL,
        line_number INTEGER,
        redacted_preview TEXT NOT NULL,
        severity TEXT NOT NULL,
        remediation TEXT,
        status TEXT NOT NULL DEFAULT 'open',
        detected_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_secret_findings_severity ON SecretFindings(severity);

      CREATE TABLE IF NOT EXISTS ThreatAlerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        reason TEXT NOT NULL,
        severity TEXT NOT NULL,
        evidence_label TEXT NOT NULL DEFAULT 'suspicious',
        related_file TEXT,
        related_process TEXT,
        related_destination TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        created_at TEXT NOT NULL,
        resolved_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_threat_alerts_status ON ThreatAlerts(status);

      CREATE TABLE IF NOT EXISTS Investigations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_key TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        confidence_level TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        involved_paths_json TEXT NOT NULL DEFAULT '[]',
        related_process TEXT,
        executable_path TEXT,
        network_destination TEXT,
        timeline_json TEXT NOT NULL DEFAULT '[]',
        evidence_source TEXT NOT NULL,
        notes TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ProtectedFolders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        path TEXT NOT NULL UNIQUE,
        label TEXT NOT NULL,
        recursive INTEGER NOT NULL DEFAULT 1,
        enabled INTEGER NOT NULL DEFAULT 1,
        sensitivity TEXT NOT NULL DEFAULT 'standard',
        added_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ExcludedFolders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        pattern TEXT NOT NULL UNIQUE,
        reason TEXT,
        added_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS FirewallRules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_name TEXT NOT NULL UNIQUE,
        target_type TEXT NOT NULL,
        target_value TEXT NOT NULL,
        direction TEXT NOT NULL DEFAULT 'outbound',
        action TEXT NOT NULL DEFAULT 'block',
        reason TEXT NOT NULL,
        approved_by_user INTEGER NOT NULL DEFAULT 1,
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        removed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS ApplicationSettings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS AuditLogs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT,
        outcome TEXT NOT NULL,
        details TEXT,
        timestamp TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON AuditLogs(timestamp DESC);
    `);

    // Default safe noise exclusions (non-personal build/cache folders)
    const now = new Date().toISOString();
    const insertExclusion = db.prepare(
      "INSERT OR IGNORE INTO ExcludedFolders (pattern, reason, added_at) VALUES (?, ?, ?)"
    );
    const defaults: Array<[string, string]> = [
      ["node_modules", "Package dependency cache (high event noise)"],
      [".git/objects", "Git internal object store"],
      ["__pycache__", "Python bytecode cache"],
    ];
    for (const [pattern, reason] of defaults) {
      insertExclusion.run(pattern, reason, now);
    }
  },
};

export const MIGRATIONS: Migration[] = [INITIAL_MIGRATION];
