import type Database from "better-sqlite3";
import type {
  DestinationIntelRecord,
  EvidenceLabel,
  IpScope,
  NetworkEventRecord,
  NetworkEventsFilter,
  NetworkRule,
  NetworkRuleTargetType,
  NetworkRuleType,
  Severity,
} from "../../types/shared";

export interface UpsertNetworkInput {
  processName: string | null;
  pid: number | null;
  executablePath: string | null;
  remoteIp: string;
  remotePort: number;
  protocol: "TCP" | "UDP";
  connectionState: string | null;
  observedAt: string;
  severity: Severity;
  evidenceLabel: EvidenceLabel;
  evidenceSource: string;
  ipScope: IpScope;
  serviceLabel: string | null;
  flagged: boolean;
  flagReason: string | null;
}

interface RawNetworkEventRow {
  id: number;
  process_name: string | null;
  pid: number | null;
  executable_path: string | null;
  remote_ip: string;
  remote_port: number;
  protocol: "TCP" | "UDP";
  connection_state: string | null;
  first_seen: string;
  last_seen: string;
  duration_ms: number | null;
  severity: Severity;
  evidence_label: EvidenceLabel;
  evidence_source: string;
}

interface RawRuleRow {
  id: number;
  rule_type: NetworkRuleType;
  target_type: NetworkRuleTargetType;
  target_value: string;
  reason: string | null;
  created_at: string;
}

interface RawDestRow {
  id: number;
  remote_ip: string;
  remote_port: number;
  protocol: "TCP" | "UDP";
  ip_scope: IpScope;
  service_label: string | null;
  first_seen: string;
  last_seen: string;
  hit_count: number;
  distinct_processes: number;
  flagged: number;
  flag_reason: string | null;
}

export function classifyIpScope(ip: string): IpScope {
  const cleaned = ip.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!cleaned || cleaned === "*" || cleaned === "0.0.0.0" || cleaned === "::") return "unknown";
  if (cleaned === "127.0.0.1" || cleaned === "::1" || cleaned.startsWith("127.") || cleaned.startsWith("::ffff:127.")) {
    return "loopback";
  }
  const ipv4Match = cleaned.startsWith("::ffff:") ? cleaned.slice(7) : cleaned;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ipv4Match)) {
    const parts = ipv4Match.split(".").map((n) => Number.parseInt(n, 10));
    const [a, b] = parts;
    if (a === 10) return "private_lan";
    if (a === 192 && b === 168) return "private_lan";
    if (a === 172 && b >= 16 && b <= 31) return "private_lan";
    if (a === 169 && b === 254) return "link_local";
    if (a >= 224 && a <= 239) return "multicast";
    if (a === 100 && b >= 64 && b <= 127) return "private_lan"; // CGNAT
    return "public";
  }
  if (cleaned.startsWith("fe80:")) return "link_local";
  if (cleaned.startsWith("fc") || cleaned.startsWith("fd")) return "private_lan";
  if (cleaned.startsWith("ff")) return "multicast";
  if (cleaned.includes(":")) return "public";
  return "unknown";
}

const WELL_KNOWN_PORTS: Record<number, string> = {
  20: "FTP-Data",
  21: "FTP",
  22: "SSH",
  23: "Telnet (insecure)",
  25: "SMTP",
  53: "DNS",
  67: "DHCP",
  68: "DHCP",
  80: "HTTP",
  110: "POP3",
  123: "NTP",
  143: "IMAP",
  389: "LDAP",
  443: "HTTPS / TLS",
  445: "SMB",
  465: "SMTPS",
  587: "SMTP Submission",
  636: "LDAPS",
  993: "IMAPS",
  995: "POP3S",
  1433: "MSSQL",
  3306: "MySQL",
  3389: "RDP",
  4444: "Common Reverse Shell Port",
  5432: "PostgreSQL",
  5900: "VNC",
  6379: "Redis",
  6667: "IRC",
  8080: "HTTP-Alt",
  8443: "HTTPS-Alt",
  9001: "Tor/Relay Port",
  9050: "Tor SOCKS",
};

export function getServiceLabel(port: number): string | null {
  return WELL_KNOWN_PORTS[port] ?? null;
}

export class NetworkRepository {
  constructor(private readonly db: Database.Database) {}

  public evaluateRuleStatus(
    rules: NetworkRule[],
    processName: string | null,
    remoteIp: string,
    remotePort: number
  ): "allow" | "block" | "none" {
    const proc = (processName ?? "").toLowerCase();
    const ip = remoteIp.toLowerCase();
    const portStr = String(remotePort);

    // Block rules take precedence over allow rules for safety visibility
    for (const r of rules) {
      if (r.ruleType !== "block") continue;
      const val = r.targetValue.toLowerCase();
      if (r.targetType === "ip" && ip === val) return "block";
      if (r.targetType === "port" && portStr === val) return "block";
      if (r.targetType === "process" && proc && (proc === val || proc.includes(val))) return "block";
    }
    for (const r of rules) {
      if (r.ruleType !== "allow") continue;
      const val = r.targetValue.toLowerCase();
      if (r.targetType === "ip" && ip === val) return "allow";
      if (r.targetType === "port" && portStr === val) return "allow";
      if (r.targetType === "process" && proc && (proc === val || proc.includes(val))) return "allow";
    }
    return "none";
  }

  public upsertConnectionsBatch(items: UpsertNetworkInput[]): {
    insertedCount: number;
    updatedCount: number;
  } {
    if (items.length === 0) return { insertedCount: 0, updatedCount: 0 };

    const findExisting = this.db.prepare(
      `SELECT id, first_seen FROM NetworkEvents
       WHERE COALESCE(pid, -1) = COALESCE(?, -1)
         AND remote_ip = ?
         AND remote_port = ?
         AND protocol = ?
       ORDER BY id DESC LIMIT 1`
    );
    const insertEvent = this.db.prepare(
      `INSERT INTO NetworkEvents (
         process_name, pid, executable_path, remote_ip, remote_port,
         protocol, connection_state, first_seen, last_seen, duration_ms,
         severity, evidence_label, evidence_source
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
    );
    const updateEvent = this.db.prepare(
      `UPDATE NetworkEvents
       SET process_name = COALESCE(?, process_name),
           executable_path = COALESCE(?, executable_path),
           connection_state = ?,
           last_seen = ?,
           duration_ms = ?,
           severity = ?,
           evidence_label = ?,
           evidence_source = ?
       WHERE id = ?`
    );

    const upsertDest = this.db.prepare(
      `INSERT INTO DestinationIntel (
         remote_ip, remote_port, protocol, ip_scope, service_label,
         first_seen, last_seen, hit_count, distinct_processes, flagged, flag_reason
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?)
       ON CONFLICT(remote_ip, remote_port, protocol) DO UPDATE SET
         last_seen = excluded.last_seen,
         hit_count = DestinationIntel.hit_count + 1,
         flagged = CASE WHEN excluded.flagged = 1 THEN 1 ELSE DestinationIntel.flagged END,
         flag_reason = COALESCE(excluded.flag_reason, DestinationIntel.flag_reason)`
    );

    const refreshDistinctProcs = this.db.prepare(
      `UPDATE DestinationIntel
       SET distinct_processes = (
         SELECT COUNT(DISTINCT COALESCE(process_name, CAST(pid AS TEXT)))
         FROM NetworkEvents
         WHERE remote_ip = DestinationIntel.remote_ip
           AND remote_port = DestinationIntel.remote_port
           AND protocol = DestinationIntel.protocol
       )
       WHERE remote_ip = ? AND remote_port = ? AND protocol = ?`
    );

    let insertedCount = 0;
    let updatedCount = 0;

    const tx = this.db.transaction((batch: UpsertNetworkInput[]) => {
      for (const item of batch) {
        const existing = findExisting.get(
          item.pid,
          item.remoteIp,
          item.remotePort,
          item.protocol
        ) as { id: number; first_seen: string } | undefined;

        if (existing) {
          const durationMs = Math.max(
            0,
            new Date(item.observedAt).getTime() - new Date(existing.first_seen).getTime()
          );
          updateEvent.run(
            item.processName,
            item.executablePath,
            item.connectionState,
            item.observedAt,
            durationMs,
            item.severity,
            item.evidenceLabel,
            item.evidenceSource,
            existing.id
          );
          updatedCount += 1;
        } else {
          insertEvent.run(
            item.processName,
            item.pid,
            item.executablePath,
            item.remoteIp,
            item.remotePort,
            item.protocol,
            item.connectionState,
            item.observedAt,
            item.observedAt,
            item.severity,
            item.evidenceLabel,
            item.evidenceSource
          );
          insertedCount += 1;
        }

        upsertDest.run(
          item.remoteIp,
          item.remotePort,
          item.protocol,
          item.ipScope,
          item.serviceLabel,
          item.observedAt,
          item.observedAt,
          item.flagged ? 1 : 0,
          item.flagReason
        );
        refreshDistinctProcs.run(item.remoteIp, item.remotePort, item.protocol);
      }
    });

    tx(items);
    return { insertedCount, updatedCount };
  }

  public getKnownAppNames(): Set<string> {
    const rows = this.db
      .prepare("SELECT DISTINCT LOWER(process_name) AS name FROM NetworkEvents WHERE process_name IS NOT NULL AND process_name != ''")
      .all() as Array<{ name: string }>;
    return new Set(rows.map((r) => r.name));
  }

  public listEvents(
    filter: NetworkEventsFilter = {},
    liveKeys: Set<string> = new Set()
  ): { rows: NetworkEventRecord[]; total: number } {
    const rules = this.listRules();
    const clauses: string[] = [];
    const params: unknown[] = [];

    if (filter.search && filter.search.trim()) {
      const like = `%${filter.search.trim()}%`;
      clauses.push(
        "(COALESCE(process_name, '') LIKE ? OR remote_ip LIKE ? OR CAST(remote_port AS TEXT) LIKE ? OR COALESCE(executable_path, '') LIKE ?)"
      );
      params.push(like, like, like, like);
    }
    if (filter.protocol && filter.protocol !== "all") {
      clauses.push("protocol = ?");
      params.push(filter.protocol);
    }
    if (filter.severity && filter.severity !== "all") {
      clauses.push("severity = ?");
      params.push(filter.severity);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const limit = Math.max(1, Math.min(500, Math.floor(filter.limit ?? 150)));
    const rawRows = this.db
      .prepare(`SELECT * FROM NetworkEvents ${where} ORDER BY last_seen DESC, id DESC LIMIT ?`)
      .all(...params, limit) as RawNetworkEventRow[];

    let mapped: NetworkEventRecord[] = rawRows.map((r) => {
      const key = `${r.pid ?? -1}|${r.remote_ip}|${r.remote_port}|${r.protocol}`;
      return {
        id: r.id,
        processName: r.process_name,
        pid: r.pid,
        executablePath: r.executable_path,
        remoteIp: r.remote_ip,
        remotePort: r.remote_port,
        protocol: r.protocol,
        connectionState: r.connection_state,
        firstSeen: r.first_seen,
        lastSeen: r.last_seen,
        durationMs: r.duration_ms ?? 0,
        ipScope: classifyIpScope(r.remote_ip),
        serviceLabel: getServiceLabel(r.remote_port),
        ruleStatus: this.evaluateRuleStatus(rules, r.process_name, r.remote_ip, r.remote_port),
        severity: r.severity,
        evidenceLabel: r.evidence_label,
        evidenceSource: r.evidence_source,
        isLive: liveKeys.has(key),
      };
    });

    if (filter.ipScope && filter.ipScope !== "all") {
      mapped = mapped.filter((m) => m.ipScope === filter.ipScope);
    }
    if (filter.liveOnly) {
      mapped = mapped.filter((m) => m.isLive);
    }

    return { rows: mapped, total: mapped.length };
  }

  public listDestinations(limit = 100): DestinationIntelRecord[] {
    const rules = this.listRules();
    const rows = this.db
      .prepare("SELECT * FROM DestinationIntel ORDER BY flagged DESC, last_seen DESC LIMIT ?")
      .all(Math.max(1, Math.min(500, Math.floor(limit)))) as RawDestRow[];

    return rows.map((r) => ({
      id: r.id,
      remoteIp: r.remote_ip,
      remotePort: r.remote_port,
      protocol: r.protocol,
      ipScope: r.ip_scope,
      serviceLabel: r.service_label,
      firstSeen: r.first_seen,
      lastSeen: r.last_seen,
      hitCount: r.hit_count,
      distinctProcesses: r.distinct_processes,
      flagged: Boolean(r.flagged),
      flagReason: r.flag_reason,
      ruleStatus: this.evaluateRuleStatus(rules, null, r.remote_ip, r.remote_port),
    }));
  }

  public countDestinations(): number {
    const row = this.db.prepare("SELECT COUNT(*) AS count FROM DestinationIntel").get() as { count: number };
    return row?.count ?? 0;
  }

  public getDestinationDetail(remoteIp: string, remotePort: number, protocol: "TCP" | "UDP"): DestinationIntelRecord | null {
    const rules = this.listRules();
    const row = this.db
      .prepare("SELECT * FROM DestinationIntel WHERE remote_ip = ? AND remote_port = ? AND protocol = ?")
      .get(remoteIp, remotePort, protocol) as RawDestRow | undefined;
    if (!row) return null;
    return {
      id: row.id,
      remoteIp: row.remote_ip,
      remotePort: row.remote_port,
      protocol: row.protocol,
      ipScope: row.ip_scope,
      serviceLabel: row.service_label,
      firstSeen: row.first_seen,
      lastSeen: row.last_seen,
      hitCount: row.hit_count,
      distinctProcesses: row.distinct_processes,
      flagged: Boolean(row.flagged),
      flagReason: row.flag_reason,
      ruleStatus: this.evaluateRuleStatus(rules, null, row.remote_ip, row.remote_port),
    };
  }

  public listRules(): NetworkRule[] {
    const rows = this.db
      .prepare("SELECT * FROM NetworkRules ORDER BY rule_type DESC, id DESC")
      .all() as RawRuleRow[];
    return rows.map((r) => ({
      id: r.id,
      ruleType: r.rule_type,
      targetType: r.target_type,
      targetValue: r.target_value,
      reason: r.reason,
      createdAt: r.created_at,
    }));
  }

  public addRule(input: {
    ruleType: NetworkRuleType;
    targetType: NetworkRuleTargetType;
    targetValue: string;
    reason?: string;
  }): NetworkRule {
    const value = input.targetValue.trim();
    const reason = input.reason?.trim() || null;
    const createdAt = new Date().toISOString();
    const info = this.db
      .prepare(
        `INSERT INTO NetworkRules (rule_type, target_type, target_value, reason, created_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(input.ruleType, input.targetType, value, reason, createdAt);
    return {
      id: Number(info.lastInsertRowid),
      ruleType: input.ruleType,
      targetType: input.targetType,
      targetValue: value,
      reason,
      createdAt,
    };
  }

  public removeRule(id: number): boolean {
    const info = this.db.prepare("DELETE FROM NetworkRules WHERE id = ?").run(id);
    return info.changes > 0;
  }

  public recordThreatAlert(input: {
    title: string;
    reason: string;
    severity: Severity;
    relatedProcess?: string | null;
    relatedDestination?: string | null;
  }): void {
    this.db
      .prepare(
        `INSERT INTO ThreatAlerts (
           title, reason, severity, evidence_label, related_file,
           related_process, related_destination, status, created_at
         ) VALUES (?, ?, ?, 'suspicious', NULL, ?, ?, 'pending', ?)`
      )
      .run(
        input.title.slice(0, 200),
        input.reason.slice(0, 500),
        input.severity,
        input.relatedProcess ?? null,
        input.relatedDestination ?? null,
        new Date().toISOString()
      );
  }
}
