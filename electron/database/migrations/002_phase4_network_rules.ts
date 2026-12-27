import type Database from "better-sqlite3";
import { INITIAL_MIGRATION, type Migration } from "./001_initial_schema";

export const PHASE4_NETWORK_MIGRATION: Migration = {
  version: 2,
  name: "phase4_network_rules_and_destination_intel",
  up: (db: Database.Database) => {
    db.exec(`
      CREATE TABLE IF NOT EXISTS NetworkRules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_type TEXT NOT NULL CHECK(rule_type IN ('allow', 'block')),
        target_type TEXT NOT NULL CHECK(target_type IN ('ip', 'process', 'port')),
        target_value TEXT NOT NULL,
        reason TEXT,
        created_at TEXT NOT NULL,
        UNIQUE(target_type, target_value)
      );
      CREATE INDEX IF NOT EXISTS idx_network_rules_type ON NetworkRules(rule_type);

      CREATE TABLE IF NOT EXISTS DestinationIntel (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        remote_ip TEXT NOT NULL,
        remote_port INTEGER NOT NULL,
        protocol TEXT NOT NULL,
        ip_scope TEXT NOT NULL,
        service_label TEXT,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        hit_count INTEGER NOT NULL DEFAULT 1,
        distinct_processes INTEGER NOT NULL DEFAULT 1,
        flagged INTEGER NOT NULL DEFAULT 0,
        flag_reason TEXT,
        UNIQUE(remote_ip, remote_port, protocol)
      );
      CREATE INDEX IF NOT EXISTS idx_dest_intel_last_seen ON DestinationIntel(last_seen DESC);
      CREATE INDEX IF NOT EXISTS idx_dest_intel_flagged ON DestinationIntel(flagged);

      CREATE INDEX IF NOT EXISTS idx_network_events_dest ON NetworkEvents(remote_ip, remote_port);
      CREATE INDEX IF NOT EXISTS idx_network_events_pid ON NetworkEvents(pid);
      CREATE INDEX IF NOT EXISTS idx_process_events_pid ON ProcessEvents(pid);
    `);
  },
};

export const ALL_MIGRATIONS: Migration[] = [INITIAL_MIGRATION, PHASE4_NETWORK_MIGRATION];
