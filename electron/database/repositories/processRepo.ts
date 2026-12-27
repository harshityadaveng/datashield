import type Database from "better-sqlite3";
import type { TrustAssessment } from "../../types/shared";

export interface UpsertProcessInput {
  processName: string;
  pid: number;
  executablePath: string | null;
  publisher: string | null;
  isSigned: boolean | null;
  cpuPercent: number | null;
  memoryBytes: number | null;
  observedAt: string;
  trustAssessment: TrustAssessment;
}

export class ProcessRepository {
  constructor(private readonly db: Database.Database) {}

  public upsertProcessesBatch(items: UpsertProcessInput[]): void {
    if (items.length === 0) return;

    const findExisting = this.db.prepare(
      `SELECT id FROM ProcessEvents
       WHERE pid = ? AND process_name = ?
       ORDER BY id DESC LIMIT 1`
    );
    const insertStmt = this.db.prepare(
      `INSERT INTO ProcessEvents (
         process_name, pid, executable_path, publisher, is_signed,
         cpu_percent, memory_bytes, first_seen, last_seen, trust_assessment
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    const updateStmt = this.db.prepare(
      `UPDATE ProcessEvents
       SET executable_path = COALESCE(?, executable_path),
           publisher = COALESCE(?, publisher),
           is_signed = COALESCE(?, is_signed),
           cpu_percent = ?,
           memory_bytes = ?,
           last_seen = ?,
           trust_assessment = ?
       WHERE id = ?`
    );

    const tx = this.db.transaction((batch: UpsertProcessInput[]) => {
      for (const item of batch) {
        const signedVal = item.isSigned === null ? null : item.isSigned ? 1 : 0;
        const existing = findExisting.get(item.pid, item.processName) as { id: number } | undefined;
        if (existing) {
          updateStmt.run(
            item.executablePath,
            item.publisher,
            signedVal,
            item.cpuPercent,
            item.memoryBytes,
            item.observedAt,
            item.trustAssessment,
            existing.id
          );
        } else {
          insertStmt.run(
            item.processName,
            item.pid,
            item.executablePath,
            item.publisher,
            signedVal,
            item.cpuPercent,
            item.memoryBytes,
            item.observedAt,
            item.observedAt,
            item.trustAssessment
          );
        }
      }
    });

    tx(items);
  }

  public getFirstSeenMap(): Map<string, string> {
    const rows = this.db
      .prepare("SELECT pid, process_name, MIN(first_seen) AS first_seen FROM ProcessEvents GROUP BY pid, process_name")
      .all() as Array<{ pid: number; process_name: string; first_seen: string }>;
    const map = new Map<string, string>();
    for (const r of rows) {
      map.set(`${r.pid}|${r.process_name}`, r.first_seen);
    }
    return map;
  }
}
