import type Database from "better-sqlite3";

export interface AuditLogInput {
  actor: "user" | "system" | "file-guard";
  action: string;
  target?: string | null;
  outcome: "ok" | "denied" | "error";
  details?: string | null;
}

export class AuditService {
  private readonly insertStmt: Database.Statement;

  constructor(private readonly db: Database.Database) {
    this.insertStmt = this.db.prepare(
      `INSERT INTO AuditLogs (actor, action, target, outcome, details, timestamp)
       VALUES (@actor, @action, @target, @outcome, @details, @timestamp)`
    );
  }

  public record(entry: AuditLogInput): void {
    try {
      this.insertStmt.run({
        actor: entry.actor,
        action: entry.action.slice(0, 120),
        target: entry.target ? entry.target.slice(0, 500) : null,
        outcome: entry.outcome,
        details: entry.details ? entry.details.slice(0, 1000) : null,
        timestamp: new Date().toISOString(),
      });
    } catch {
      // Avoid crashing monitoring flows on audit write failure
    }
  }
}
