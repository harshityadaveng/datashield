import {
  classifyIpScope,
  getServiceLabel,
  type NetworkRepository,
  type UpsertNetworkInput,
} from "../database/repositories/networkRepo";
import type { SecurityEventsRepository } from "../database/repositories/securityEventsRepo";
import type { SettingsRepository } from "../database/repositories/settingsRepo";
import type { AuditService } from "../services/auditService";
import type { NotificationService } from "../services/notificationService";
import type { WindowsNetworkService } from "../windows/networkService";
import type { ProcessMonitor } from "./processMonitor";
import type {
  DestinationIntelRecord,
  DestinationInvestigation,
  EvidenceLabel,
  MonitorStatus,
  NetworkEventsFilter,
  NetworkMonitorState,
  Severity,
} from "../types/shared";

const UNUSUAL_OUTBOUND_PORTS = new Set([23, 445, 3389, 4444, 5900, 6667, 9001, 9050]);

/**
 * Real Phase 4 Network Guard.
 *
 * Monitors outbound TCP/UDP connections locally using Windows IP Helper (`netstat -ano`)
 * or Linux `/proc/net/*` in dev/tests. Evaluates allowlist/blocklist monitoring rules, detects
 * new applications making outbound connections, repeated connection bursts, and unusual ports.
 *
 * Honesty & privacy rules:
 * - Zero automatic external DNS / WHOIS / geolocation queries (100% local-only).
 * - Never claims a TCP connection proves data transfer/exfiltration or HTTPS payload content.
 * - Blocklist rules here are monitoring/alert rules; Windows Firewall enforcement is Phase 6.
 */
export class NetworkMonitor {
  private status: MonitorStatus = "stopped";
  private timer: NodeJS.Timeout | null = null;
  private polling = false;
  private lastPollAt: string | null = null;
  private lastError: string | null = null;
  private liveKeys = new Set<string>();
  private liveCountsByPid = new Map<number, number>();
  private knownApps: Set<string>;
  private readonly alertCooldowns = new Map<string, number>();
  private alertsGenerated = 0;

  constructor(
    private readonly networkService: WindowsNetworkService,
    private readonly networkRepo: NetworkRepository,
    private readonly securityEventsRepo: SecurityEventsRepository,
    private readonly settingsRepo: SettingsRepository,
    private readonly processMonitor: ProcessMonitor,
    private readonly auditService: AuditService,
    private readonly notificationService: NotificationService,
    private readonly hooks: {
      onStateChanged?: (state: NetworkMonitorState) => void;
    } = {}
  ) {
    this.knownApps = this.networkRepo.getKnownAppNames();
    this.processMonitor.setConnectionCountProvider(() => this.liveCountsByPid);
  }

  public getStatus(): { phase: number; status: "active"; limitations: string[] } {
    return {
      phase: 4,
      status: "active",
      limitations: [
        "A TCP connection alone does NOT prove data was transferred or exfiltrated.",
        "DataShield never decrypts or inspects encrypted HTTPS payloads.",
        "No external DNS or geolocation requests are performed (local-only privacy).",
        "Blocklist rules flag alerts in Phase 4; explicit Windows Firewall blocking arrives in Phase 6.",
      ],
    };
  }

  public getState(): NetworkMonitorState {
    return {
      status: this.status,
      activeConnections: this.liveKeys.size,
      trackedDestinations: this.networkRepo.countDestinations(),
      knownAppsCount: this.knownApps.size,
      alertsGenerated: this.alertsGenerated,
      lastPollAt: this.lastPollAt,
      lastError: this.lastError,
      collectorSource: this.networkService.getCollectorSource(),
    };
  }

  public getLiveConnectionKeys(): Set<string> {
    return this.liveKeys;
  }

  public getConnectionCountByPid(): Map<number, number> {
    return this.liveCountsByPid;
  }

  public start(): NetworkMonitorState {
    if (this.status === "running") return this.getState();
    this.status = "running";
    this.lastError = null;
    this.auditService.record({
      actor: "system",
      action: "network_guard_started",
      outcome: "ok",
    });
    void this.pollOnce();
    this.scheduleLoop();
    this.emitState();
    return this.getState();
  }

  public pause(): NetworkMonitorState {
    this.stopLoop();
    this.status = "paused";
    this.auditService.record({
      actor: "system",
      action: "network_guard_paused",
      outcome: "ok",
    });
    this.emitState();
    return this.getState();
  }

  public stop(): NetworkMonitorState {
    this.stopLoop();
    this.status = "stopped";
    this.liveKeys.clear();
    this.liveCountsByPid.clear();
    this.auditService.record({
      actor: "system",
      action: "network_guard_stopped",
      outcome: "ok",
    });
    this.emitState();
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
    const intervalMs = Math.max(2000, Math.min(60_000, cfg.networkPollMs || 4000));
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

  public async pollOnce(): Promise<NetworkMonitorState> {
    if (this.polling) return this.getState();
    this.polling = true;
    try {
      const cfg = this.settingsRepo.getAll();
      const observedAt = new Date().toISOString();
      const rawConns = await this.networkService.collectConnections();
      const procMap = this.processMonitor.getProcessMap();
      const rules = this.networkRepo.listRules();
      const evidenceSource = this.networkService.getCollectorSource();

      const nextLiveKeys = new Set<string>();
      const nextPidCounts = new Map<number, number>();
      const countByProcIp = new Map<string, number>();
      const toUpsert: UpsertNetworkInput[] = [];

      // Count repeated sockets per (processName/pid, remoteIp) in this snapshot
      for (const c of rawConns) {
        const proc = c.pid !== null ? procMap.get(c.pid) : undefined;
        const appKey = `${(proc?.processName ?? `pid-${c.pid ?? "unknown"}`).toLowerCase()}|${c.remoteIp}`;
        countByProcIp.set(appKey, (countByProcIp.get(appKey) ?? 0) + 1);
      }

      const initialBaseline = this.knownApps.size === 0;

      for (const c of rawConns) {
        const key = `${c.pid ?? -1}|${c.remoteIp}|${c.remotePort}|${c.protocol}`;
        nextLiveKeys.add(key);
        if (c.pid !== null) {
          nextPidCounts.set(c.pid, (nextPidCounts.get(c.pid) ?? 0) + 1);
        }

        const proc = c.pid !== null ? procMap.get(c.pid) : undefined;
        const processName = proc?.processName ?? null;
        const executablePath = proc?.executablePath ?? null;
        const ipScope = classifyIpScope(c.remoteIp);
        const serviceLabel = getServiceLabel(c.remotePort);
        const ruleStatus = this.networkRepo.evaluateRuleStatus(
          rules,
          processName,
          c.remoteIp,
          c.remotePort
        );

        let severity: Severity = "info";
        let evidenceLabel: EvidenceLabel = "observed";
        let flagged = false;
        let flagReason: string | null = null;

        const isNonLoopback = ipScope !== "loopback" && ipScope !== "unknown";
        const appKeyLower = (processName ?? "").toLowerCase();
        const appIpKey = `${(appKeyLower || `pid-${c.pid ?? "unknown"}`)}|${c.remoteIp}`;
        const burstCount = countByProcIp.get(appIpKey) ?? 1;

        if (ruleStatus === "block") {
          severity = "high";
          evidenceLabel = "suspicious";
          flagged = true;
          flagReason = "Matches user-configured blocklist monitoring rule";
          this.maybeEmitAlert(
            `block:${appIpKey}:${c.remotePort}`,
            `Blocklisted destination contacted`,
            `${processName ?? `PID ${c.pid ?? "unknown"}`} established ${c.protocol} socket to ${c.remoteIp}:${c.remotePort} (monitoring rule match; not blocked by Windows Firewall yet).`,
            "high",
            processName,
            `${c.remoteIp}:${c.remotePort}`,
            evidenceSource
          );
        } else if (ruleStatus !== "allow") {
          if (isNonLoopback && UNUSUAL_OUTBOUND_PORTS.has(c.remotePort)) {
            severity = "medium";
            evidenceLabel = "suspicious";
            flagged = true;
            flagReason = `Unusual outbound port ${c.remotePort}${serviceLabel ? ` (${serviceLabel})` : ""}`;
            this.maybeEmitAlert(
              `port:${appIpKey}:${c.remotePort}`,
              `Unusual outbound port observed (${c.remotePort})`,
              `${processName ?? `PID ${c.pid ?? "unknown"}`} → ${c.remoteIp}:${c.remotePort} (${serviceLabel ?? c.protocol}). Connection alone does not prove data exfiltration.`,
              "medium",
              processName,
              `${c.remoteIp}:${c.remotePort}`,
              evidenceSource
            );
          }

          if (isNonLoopback && burstCount >= Math.max(3, cfg.repeatedConnThreshold || 8)) {
            if (severity === "info") severity = "medium";
            evidenceLabel = "suspicious";
            flagged = true;
            flagReason = flagReason ?? `Repeated connections observed (${burstCount} concurrent sockets)`;
            this.maybeEmitAlert(
              `burst:${appIpKey}`,
              `Repeated outbound connections (${burstCount})`,
              `${processName ?? `PID ${c.pid ?? "unknown"}`} opened ${burstCount} concurrent sockets to ${c.remoteIp}.`,
              "medium",
              processName,
              `${c.remoteIp}:${c.remotePort}`,
              evidenceSource
            );
          }

          if (
            !initialBaseline &&
            cfg.alertOnNewAppConnection &&
            isNonLoopback &&
            appKeyLower &&
            !this.knownApps.has(appKeyLower)
          ) {
            if (severity === "info") severity = "low";
            this.maybeEmitAlert(
              `newapp:${appKeyLower}`,
              `New application making outbound connection`,
              `${processName} (PID ${c.pid ?? "unknown"}) contacted ${c.remoteIp}:${c.remotePort} for the first time.`,
              "low",
              processName,
              `${c.remoteIp}:${c.remotePort}`,
              evidenceSource
            );
          }
        }

        if (appKeyLower) {
          this.knownApps.add(appKeyLower);
        }

        toUpsert.push({
          processName,
          pid: c.pid,
          executablePath,
          remoteIp: c.remoteIp,
          remotePort: c.remotePort,
          protocol: c.protocol,
          connectionState: c.state,
          observedAt,
          severity,
          evidenceLabel,
          evidenceSource,
          ipScope,
          serviceLabel,
          flagged,
          flagReason,
        });
      }

      this.liveKeys = nextLiveKeys;
      this.liveCountsByPid = nextPidCounts;
      this.networkRepo.upsertConnectionsBatch(toUpsert);
      this.lastPollAt = observedAt;
      this.lastError = null;
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : String(err);
    } finally {
      this.polling = false;
      this.emitState();
    }
    return this.getState();
  }

  public listEvents(filter?: NetworkEventsFilter) {
    return this.networkRepo.listEvents(filter, this.liveKeys);
  }

  public listDestinations(limit = 100): DestinationIntelRecord[] {
    return this.networkRepo.listDestinations(limit);
  }

  public investigateDestination(
    remoteIp: string,
    remotePort: number,
    protocol: "TCP" | "UDP"
  ): DestinationInvestigation | null {
    const dest = this.networkRepo.getDestinationDetail(remoteIp, remotePort, protocol);
    if (!dest) return null;

    const matchingEvents = this.networkRepo
      .listEvents({ search: remoteIp, protocol, limit: 100 }, this.liveKeys)
      .rows.filter((e) => e.remoteIp === remoteIp && e.remotePort === remotePort && e.protocol === protocol);

    const procSeen = new Map<
      string,
      { processName: string; pid: number | null; executablePath: string | null; lastSeen: string }
    >();
    for (const ev of matchingEvents) {
      const k = `${ev.processName ?? "unknown"}|${ev.pid ?? -1}`;
      if (!procSeen.has(k)) {
        procSeen.set(k, {
          processName: ev.processName ?? "Unknown process",
          pid: ev.pid,
          executablePath: ev.executablePath,
          lastSeen: ev.lastSeen,
        });
      }
    }

    const factsObserved = [
      `Observed ${dest.hitCount} poll sighting(s) across ${dest.distinctProcesses} distinct process(es).`,
      `IP classification (local-only): ${dest.ipScope.replace(/_/g, " ")}.`,
      dest.serviceLabel
        ? `Port ${dest.remotePort} commonly corresponds to ${dest.serviceLabel}.`
        : `Port ${dest.remotePort} does not match a common well-known service port.`,
      `First observed: ${dest.firstSeen} · Last observed: ${dest.lastSeen}.`,
    ];
    if (dest.ruleStatus !== "none") {
      factsObserved.push(`Local monitoring rule match: ${dest.ruleStatus.toUpperCase()}.`);
    }
    if (dest.flagged && dest.flagReason) {
      factsObserved.push(`Flag reason: ${dest.flagReason}.`);
    }

    const limitations = [
      "A TCP/UDP socket does NOT prove that a file or personal data was uploaded.",
      "Encrypted HTTPS/TLS payloads cannot be inspected.",
      "No external DNS, WHOIS, or geolocation lookups were made (strict local-only privacy).",
    ];

    return {
      destination: dest,
      associatedEvents: matchingEvents,
      associatedProcesses: [...procSeen.values()],
      factsObserved,
      limitations,
    };
  }

  private maybeEmitAlert(
    dedupeKey: string,
    title: string,
    summary: string,
    severity: Severity,
    processName: string | null,
    destination: string,
    evidenceSource: string
  ): void {
    const now = Date.now();
    const last = this.alertCooldowns.get(dedupeKey);
    if (last !== undefined && now - last < 120_000) return;
    this.alertCooldowns.set(dedupeKey, now);
    if (this.alertCooldowns.size > 500) {
      for (const [k, ts] of this.alertCooldowns.entries()) {
        if (now - ts > 300_000) this.alertCooldowns.delete(k);
      }
    }

    this.alertsGenerated += 1;
    this.securityEventsRepo.recordOne({
      category: "network",
      title,
      summary,
      severity,
      evidenceLabel: severity === "low" ? "observed" : "suspicious",
      evidenceSource,
      relatedPath: destination,
      timestamp: new Date(now).toISOString(),
    });

    if (severity === "medium" || severity === "high" || severity === "critical") {
      this.networkRepo.recordThreatAlert({
        title,
        reason: summary,
        severity,
        relatedProcess: processName,
        relatedDestination: destination,
      });
      this.notificationService.notify({
        dedupeKey: `net:${dedupeKey}`,
        title: `DataShield Network Guard (${severity.toUpperCase()})`,
        body: `${processName ?? "Process"} → ${destination}`,
        urgency: severity === "high" ? "critical" : "normal",
      });
    }
  }

  private emitState(): void {
    this.hooks.onStateChanged?.(this.getState());
  }
}
