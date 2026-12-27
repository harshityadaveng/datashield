import type Database from "better-sqlite3";
import type { FileEventRecord, FileEventsFilter } from "../../types/shared";

export type NewFileEvent = Omit<FileEventRecord, "id">;

interface RawFileEventRow {
  id: number;
  file_path: string;
  file_name: string;
  event_type: FileEventRecord["eventType"];
  timestamp: string;
  process_name: string | null;
  pid: number | null;
  file_size: number | null;
  previous_path: string | null;
  sha256: string | null;
  severity: FileEventRecord["severity"];
  evidence_label: FileEventRecord["evidenceLabel"];
  evidence_source: string;
  details: string | null;
}

function mapRow(r: RawFileEventRow): FileEventRecord {
  return {
    id: r.id,
    filePath: r.file_path,
    fileName: r.file_name,
    eventType: r.event_type,
    timestamp: r.timestamp,
    processName: r.process_name,
    pid: r.pid,
    fileSize: r.file_size,
    previousPath: r.previous_path,
    sha256: r.sha256,
    severity: r.severity,
    evidenceLabel: r.evidence_label,
    evidenceSource: r.evidence_source,
    details: r.details,
  };
}

export class FileEventsRepository {
  private readonly insertStmt: Database.Statement;

  constructor(private readonly db: Database.Database) {
    this.insertStmt = this.db.prepare(
      `INSERT INTO FileEvents (
         file_path, file_name, event_type, timestamp,
         process_name, pid, file_size, previous_path,
         sha256, severity, evidence_label, evidence_source, details
       ) VALUES (
         @filePath, @fileName, @eventType, @timestamp,
         @processName, @pid, @fileSize, @previousPath,
         @sha256, @severity, @evidenceLabel, @evidenceSource, @details
       )`
    );
  }

  public insertBatch(items: NewFileEvent[]): FileEventRecord[] {
    if (items.length === 0) return [];
    const inserted: FileEventRecord[] = [];
    const tx = this.db.transaction((batch: NewFileEvent[]) => {
      for (const item of batch) {
        const info = this.insertStmt.run(item);
        inserted.push({ id: Number(info.lastInsertRowid), ...item });
      }
    });
    tx(items);
    return inserted;
  }

  public list(filter: FileEventsFilter = {}): { rows: FileEventRecord[]; total: number } {
    const clauses: string[] = [];
    const params: unknown[] = [];

    if (filter.search && filter.search.trim()) {
      const like = `%${filter.search.trim()}%`;
      clauses.push("(file_path LIKE ? OR file_name LIKE ? OR COALESCE(details, '') LIKE ?)");
      params.push(like, like, like);
    }
    if (filter.eventType && filter.eventType !== "all") {
      clauses.push("event_type = ?");
      params.push(filter.eventType);
    }
    if (filter.severity && filter.severity !== "all") {
      clauses.push("severity = ?");
      params.push(filter.severity);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const limit = Math.max(1, Math.min(500, Math.floor(filter.limit ?? 100)));
    const offset = Math.max(0, Math.floor(filter.offset ?? 0));

    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS count FROM FileEvents ${where}`)
      .get(...params) as { count: number };

    const rawRows = this.db
      .prepare(`SELECT * FROM FileEvents ${where} ORDER BY id DESC LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as RawFileEventRow[];

    return {
      rows: rawRows.map(mapRow),
      total: totalRow?.count ?? 0,
    };
  }
}
