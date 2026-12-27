import os from "os";
import type { ProcessRepository } from "../database/repositories/processRepo";
import type { SettingsRepository } from "../database/repositories/settingsRepo";
import type { WindowsNetworkService } from "../windows/networkService";
import type {
  MonitorStatus,
  ProcessFilter,
  ProcessMonitorState,
  ProcessRecord,
  TrustAssessment,
} from "../types/shared";

function assessTrust(input: {
  pid: number;
  executablePath: string | null;
  isSigned: boolean | null;
  signatureStatus: string | null;
}): TrustAssessment {
  if (input.pid === 0 || input.pid === 4) {
    return "system_core";
  }
  const p = (input.executablePath ?? "").replace(/\//g, "\\").toLowerCase();
  if (
    input.isSigned === true &&
    (p.startsWith("c:\\windows\\system32\\") ||
      p.startsWith("c:\\windows\\syswow64\\") ||
      p === "c:\\windows\\explorer.exe")
  ) {
    return "system_core";
  }
  if (input.isSigned === true) {
    return "signed_verified";
  }
  if (input.isSigned === false || input.signatureStatus === "NotSigned") {
    return "unsigned_observed";
  }
  if (input.signatureStatus && input.signatureStatus !== "Unknown" && input.signatureStatus !== "Error") {
    return "unverified";
  }
  return "unknown";
}

/**
 * Application / Process Monitor (Phase 4).
 *
 * Tracks running processes, CPU/memory deltas, executable paths, cached Authenticode signatures
 * (on Windows), and live connection counts. Never classifies unsigned executables as malware
 * and never terminates processes automatically.
 */
export class ProcessMonitor {
  private status: MonitorStatus = "stopped";
  private timer: NodeJS.Timeout | null = null;
  private polling = false;
  private lastPollAt: string | null = null;
  private lastError: string | null = null;
  private snapshot = new Map<number, ProcessRecord>();
  private prevCpu = new Map<number, { cpuSeconds: number; tsMs: number }>();
  private connectionCountProvider: (() => Map<number, number>) | null = null;
  private readonly firstSeenCache = new Map<string, string>();
  private readonly cpuCount = Math.max(1, os.cpus().length);

  constructor(
    private readonly networkService: WindowsNetworkService,
    private readonly processRepo: ProcessRepository,
    private readonly settingsRepo: SettingsRepository
  ) {
    const existing = this.processRepo.getFirstSeenMap();
    for (const [k, v] of existing.entries()) {
      this.firstSeenCache.set(k, v);
    }
  }

  public setConnectionCountProvider(fn: () => Map<number, number>): void {
    this.connectionCountProvider = fn;
  }

  public getStatus(): { phase: number; status: "active"; limitations: string[] } {
    return {
      phase: 4,
      status: "active",
      limitations: [
        "Unsigned executables are NOT automatically classified as malware.",
        "DataShield never terminates unfamiliar processes automatically.",
        "Authenticode verification runs only on Windows 10/11 and is cached per executable path.",
      ],
    };
  }

  public getState(): ProcessMonitorState {
    const rows = this.getLiveList();
    let withConnectionsCount = 0;
    let unsignedCount = 0;
    let signedCount = 0;
    for (const r of rows) {
      if (r.connectionCount > 0) withConnectionsCount += 1;
      if (r.isSigned === false || r.trustAssessment === "unsigned_observed") unsignedCount += 1;
      if (r.isSigned === true || r.trustAssessment === "signed_verified" || r.trustAssessment === "system_core") {
        signedCount += 1;
      }
    }
    return {
      status: this.status,
      runningCount: rows.length,
      withConnectionsCount,
      unsignedCount,
      signedCount,
      lastPollAt: this.lastPollAt,
      lastError: this.lastError,
      collectorSource: this.networkService.getCollectorSource(),
    };
  }

  public getProcessByPid(pid: number): ProcessRecord | null {
    return this.snapshot.get(pid) ?? null;
  }

  public getProcessMap(): Map<number, ProcessRecord> {
    return this.snapshot;
  }

  public start(): ProcessMonitorState {
    if (this.status === "running") return this.getState();
    this.status = "running";
    this.lastError = null;
    void this.pollOnce();
    this.scheduleLoop();
    return this.getState();
  }

  public pause(): ProcessMonitorState {
    this.stopLoop();
    this.status = "paused";
    return this.getState();
  }

  public stop(): ProcessMonitorState {
    this.stopLoop();
    this.status = "stopped";
    return this.getState();
  }

  public reloadConfig(): void {
    if (this.status === "running") {
      this.stopLoop();
      this.scheduleLoop();
    }
  }

  private scheduleLoop(): void {
    const cfg = this.settingsRepo.getAll();
    const intervalMs = Math.max(3000, Math.min(60_000, cfg.processPollMs || 6000));
    this.timer = setInterval(() => {
      if (this.status === "running") {
        void this.pollOnce();
      }
    }, intervalMs);
    if (typeof this.timer.unref === "function") {
      this.timer.unref();
    }
  }

  private stopLoop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  public async pollOnce(): Promise<ProcessMonitorState> {
    if (this.polling) return this.getState();
    this.polling = true;
    try {
      const nowMs = Date.now();
      const observedAt = new Date(nowMs).toISOString();
      const raw = await this.networkService.collectProcesses();
      const connCounts = this.connectionCountProvider?.() ?? new Map<number, number>();
      const nextMap = new Map<number, ProcessRecord>();
      const toPersist = [];

      for (const p of raw) {
        const key = `${p.pid}|${p.processName}`;
        let firstSeen = this.firstSeenCache.get(key);
        if (!firstSeen) {
          firstSeen = observedAt;
          this.firstSeenCache.set(key, firstSeen);
        }

        let cpuPercent: number | null = null;
        if (p.cpuSeconds !== null) {
          const prev = this.prevCpu.get(p.pid);
          if (prev && nowMs > prev.tsMs && p.cpuSeconds >= prev.cpuSeconds) {
            const elapsedSec = (nowMs - prev.tsMs) / 1000;
            const rawPct = ((p.cpuSeconds - prev.cpuSeconds) / (elapsedSec * this.cpuCount)) * 100;
            cpuPercent = Math.round(Math.min(100, Math.max(0, rawPct)) * 10) / 10;
          }
          this.prevCpu.set(p.pid, { cpuSeconds: p.cpuSeconds, tsMs: nowMs });
        }

        const trustAssessment = assessTrust(p);
        const rec: ProcessRecord = {
          pid: p.pid,
          processName: p.processName,
          executablePath: p.executablePath,
          publisher: p.publisher,
          isSigned: p.isSigned,
          cpuPercent,
          memoryBytes: p.memoryBytes,
          connectionCount: connCounts.get(p.pid) ?? 0,
          firstSeen,
          lastSeen: observedAt,
          trustAssessment,
        };
        nextMap.set(p.pid, rec);
        toPersist.push({
          processName: rec.processName,
          pid: rec.pid,
          executablePath: rec.executablePath,
          publisher: rec.publisher,
          isSigned: rec.isSigned,
          cpuPercent: rec.cpuPercent,
          memoryBytes: rec.memoryBytes,
          observedAt,
          trustAssessment: rec.trustAssessment,
        });
      }

      // Drop stale CPU entries for exited PIDs
      for (const pid of this.prevCpu.keys()) {
        if (!nextMap.has(pid)) this.prevCpu.delete(pid);
      }

      this.snapshot = nextMap;
      // Persist only networked processes or sample up to 120 to keep SQLite compact and fast
      const prioritized = toPersist
        .sort((a, b) => (connCounts.get(b.pid) ?? 0) - (connCounts.get(a.pid) ?? 0) || (b.memoryBytes ?? 0) - (a.memoryBytes ?? 0))
        .slice(0, 150);
      this.processRepo.upsertProcessesBatch(prioritized);

      this.lastPollAt = observedAt;
      this.lastError = null;
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : String(err);
    } finally {
      this.polling = false;
    }
    return this.getState();
  }

  private getLiveList(): ProcessRecord[] {
    const connCounts = this.connectionCountProvider?.() ?? new Map<number, number>();
    return [...this.snapshot.values()].map((p) => ({
      ...p,
      connectionCount: connCounts.get(p.pid) ?? 0,
    }));
  }

  public listProcesses(filter: ProcessFilter = {}): { rows: ProcessRecord[]; total: number } {
    let rows = this.getLiveList();
    if (filter.search && filter.search.trim()) {
      const q = filter.search.trim().toLowerCase();
      rows = rows.filter(
        (r) =>
          r.processName.toLowerCase().includes(q) ||
          String(r.pid).includes(q) ||
          (r.executablePath ?? "").toLowerCase().includes(q) ||
          (r.publisher ?? "").toLowerCase().includes(q)
      );
    }
    if (filter.filterMode === "networked") {
      rows = rows.filter((r) => r.connectionCount > 0);
    } else if (filter.filterMode === "unsigned") {
      rows = rows.filter((r) => r.isSigned === false || r.trustAssessment === "unsigned_observed");
    } else if (filter.filterMode === "signed") {
      rows = rows.filter(
        (r) => r.isSigned === true || r.trustAssessment === "signed_verified" || r.trustAssessment === "system_core"
      );
    }

    rows.sort(
      (a, b) =>
        b.connectionCount - a.connectionCount ||
        (b.memoryBytes ?? 0) - (a.memoryBytes ?? 0) ||
        a.processName.localeCompare(b.processName)
    );
    const limit = Math.max(1, Math.min(500, Math.floor(filter.limit ?? 200)));
    return { rows: rows.slice(0, limit), total: rows.length };
  }
}
