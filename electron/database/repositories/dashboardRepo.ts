import type Database from "better-sqlite3";
import type {
  EvidenceLabel,
  Severity,
  SeverityCountPoint,
  TimeBucketPoint,
} from "../../types/shared";

export class DashboardRepository {
  constructor(private readonly db: Database.Database) {}

  public getTotals(): {
    protectedFolders: number;
    fileEvents: number;
    networkEvents: number;
    suspiciousEvents: number;
    pendingApprovals: number;
    secretFindings: number;
    openInvestigations: number;
  } {
    const count = (sql: string): number => {
      const row = this.db.prepare(sql).get() as { count: number };
      return row?.count ?? 0;
    };
    return {
      protectedFolders: count("SELECT COUNT(*) AS count FROM ProtectedFolders WHERE enabled = 1"),
      fileEvents: count("SELECT COUNT(*) AS count FROM FileEvents"),
      networkEvents: count("SELECT COUNT(*) AS count FROM NetworkEvents"),
      suspiciousEvents: count(
        "SELECT COUNT(*) AS count FROM SecurityEvents WHERE severity IN ('medium','high','critical') OR evidence_label IN ('suspicious','potential_exposure','confirmed_exposure')"
      ),
      pendingApprovals: count("SELECT COUNT(*) AS count FROM ThreatAlerts WHERE status = 'pending'"),
      secretFindings: count("SELECT COUNT(*) AS count FROM SecretFindings WHERE status = 'open'"),
      openInvestigations: count("SELECT COUNT(*) AS count FROM Investigations WHERE status = 'open'"),
    };
  }

  public getFileActivityLast24Hours(): TimeBucketPoint[] {
    const now = new Date();
    now.setMinutes(0, 0, 0);
    const start = new Date(now.getTime() - 23 * 3_600_000);
    const rows = this.db
      .prepare(
        `SELECT SUBSTR(timestamp, 1, 13) AS hour_key,
                COUNT(*) AS cnt,
                SUM(CASE WHEN severity IN ('medium','high','critical') THEN 1 ELSE 0 END) AS susp
         FROM FileEvents
         WHERE timestamp >= ?
         GROUP BY hour_key`
      )
      .all(start.toISOString()) as Array<{ hour_key: string; cnt: number; susp: number }>;

    const byKey = new Map(rows.map((r) => [r.hour_key, r]));
    const points: TimeBucketPoint[] = [];
    for (let i = 0; i < 24; i++) {
      const d = new Date(start.getTime() + i * 3_600_000);
      const isoHour = d.toISOString().slice(0, 13);
      const found = byKey.get(isoHour);
      points.push({
        bucket: isoHour,
        label: `${String(d.getHours()).padStart(2, "0")}:00`,
        count: found?.cnt ?? 0,
        suspicious: found?.susp ?? 0,
      });
    }
    return points;
  }

  public getNetworkActivityLast24Hours(): TimeBucketPoint[] {
    const now = new Date();
    now.setMinutes(0, 0, 0);
    const start = new Date(now.getTime() - 23 * 3_600_000);
    const rows = this.db
      .prepare(
        `SELECT SUBSTR(last_seen, 1, 13) AS hour_key,
                COUNT(*) AS cnt,
                SUM(CASE WHEN severity IN ('medium','high','critical') THEN 1 ELSE 0 END) AS susp
         FROM NetworkEvents
         WHERE last_seen >= ?
         GROUP BY hour_key`
      )
      .all(start.toISOString()) as Array<{ hour_key: string; cnt: number; susp: number }>;

    const byKey = new Map(rows.map((r) => [r.hour_key, r]));
    const points: TimeBucketPoint[] = [];
    for (let i = 0; i < 24; i++) {
      const d = new Date(start.getTime() + i * 3_600_000);
      const isoHour = d.toISOString().slice(0, 13);
      const found = byKey.get(isoHour);
      points.push({
        bucket: isoHour,
        label: `${String(d.getHours()).padStart(2, "0")}:00`,
        count: found?.cnt ?? 0,
        suspicious: found?.susp ?? 0,
      });
    }
    return points;
  }

  public getSeverityDistribution(): SeverityCountPoint[] {
    const order: Severity[] = ["info", "low", "medium", "high", "critical"];
    const rows = this.db
      .prepare("SELECT severity, COUNT(*) AS cnt FROM SecurityEvents GROUP BY severity")
      .all() as Array<{ severity: Severity; cnt: number }>;
    const bySev = new Map(rows.map((r) => [r.severity, r.cnt]));
    return order.map((severity) => ({ severity, count: bySev.get(severity) ?? 0 }));
  }

  public getEvidenceBreakdown(): Record<EvidenceLabel, number> {
    const base: Record<EvidenceLabel, number> = {
      observed: 0,
      suspicious: 0,
      potential_exposure: 0,
      confirmed_exposure: 0,
      resolved: 0,
    };
    const rows = this.db
      .prepare("SELECT evidence_label, COUNT(*) AS cnt FROM SecurityEvents GROUP BY evidence_label")
      .all() as Array<{ evidence_label: EvidenceLabel; cnt: number }>;
    for (const row of rows) {
      if (row.evidence_label in base) {
        base[row.evidence_label] = row.cnt;
      }
    }
    return base;
  }
}
