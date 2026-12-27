import type Database from "better-sqlite3";
import type { SecurityEventRecord } from "../../types/shared";

export type NewSecurityEvent = Omit<SecurityEventRecord, "id">;

interface RawSecurityRow {
  id: number;
  category: SecurityEventRecord["category"];
  title: string;
  summary: string;
  severity: SecurityEventRecord["severity"];
  evidence_label: SecurityEventRecord["evidenceLabel"];
  evidence_source: string;
  related_path: string | null;
  timestamp: string;
}

export class SecurityEventsRepository {
  private readonly insertStmt: Database.Statement;

  constructor(private readonly db: Database.Database) {
    this.insertStmt = this.db.prepare(
      `INSERT INTO SecurityEvents (
         category, title, summary, severity, evidence_label,
         evidence_source, related_path, timestamp
       ) VALUES (
         @category, @title, @summary, @severity, @evidenceLabel,
         @evidenceSource, @relatedPath, @timestamp
       )`
    );
  }

  public insertBatch(items: NewSecurityEvent[]): void {
    if (items.length === 0) return;
    const tx = this.db.transaction((batch: NewSecurityEvent[]) => {
      for (const item of batch) {
        this.insertStmt.run(item);
      }
    });
    tx(items);
  }

  public recordOne(item: NewSecurityEvent): void {
    this.insertStmt.run(item);
  }

  public listRecent(limit = 20): SecurityEventRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM SecurityEvents ORDER BY id DESC LIMIT ?")
      .all(Math.max(1, Math.min(200, limit))) as RawSecurityRow[];
    return rows.map((r) => ({
      id: r.id,
      category: r.category,
      title: r.title,
      summary: r.summary,
      severity: r.severity,
      evidenceLabel: r.evidence_label,
      evidenceSource: r.evidence_source,
      relatedPath: r.related_path,
      timestamp: r.timestamp,
    }));
  }
}
