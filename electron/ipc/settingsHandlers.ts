import { ipcMain } from "electron";
import type { DataShieldDatabase } from "../database/database";
import type { DashboardRepository } from "../database/repositories/dashboardRepo";
import type { SecurityEventsRepository } from "../database/repositories/securityEventsRepo";
import type { SettingsRepository } from "../database/repositories/settingsRepo";
import type { FileMonitor } from "../security/fileMonitor";
import type { AuditService } from "../services/auditService";
import type { DashboardSummary, ModuleHealth } from "../types/shared";
import { phaseModuleSchema, updateSettingsSchema } from "./validators";
import type { NetworkMonitor } from "../security/networkMonitor";
import type { ProcessMonitor } from "../security/processMonitor";
import type { SecretScanner } from "../security/secretScanner";
import type { ProtectionService } from "../security/protectionService";

export interface SettingsHandlerDeps {
  appVersion: string;
  dataDir: string;
  database: DataShieldDatabase;
  dashboardRepo: DashboardRepository;
  securityEventsRepo: SecurityEventsRepository;
  settingsRepo: SettingsRepository;
  fileMonitor: FileMonitor;
  auditService: AuditService;
  networkMonitor: NetworkMonitor;
  processMonitor: ProcessMonitor;
  secretScanner: SecretScanner;
  protectionService: ProtectionService;
  onSettingsUpdated?: () => void;
}

export function registerSettingsHandlers(deps: SettingsHandlerDeps): void {
  ipcMain.handle("app:getInfo", () => ({
    version: deps.appVersion,
    platform: process.platform,
    dataDir: deps.dataDir,
    localOnly: true,
  }));

  ipcMain.handle("dashboard:getSummary", (): DashboardSummary => {
    const fileGuard = deps.fileMonitor.getState();
    const networkMonitor = deps.networkMonitor.getState();
    const processMonitor = deps.processMonitor.getState();
    const baseTotals = deps.dashboardRepo.getTotals();
    const totals = {
      ...baseTotals,
      activeConnections: networkMonitor.activeConnections,
      runningProcesses: processMonitor.runningCount,
    };
    const fileActivitySeries = deps.dashboardRepo.getFileActivityLast24Hours();
    const networkActivitySeries = deps.dashboardRepo.getNetworkActivityLast24Hours();
    const severitySeries = deps.dashboardRepo.getSeverityDistribution();
    const evidenceBreakdown = deps.dashboardRepo.getEvidenceBreakdown();
    const recentEvents = deps.securityEventsRepo.listRecent(15);

    let overallStatus: DashboardSummary["overallStatus"] = "unconfigured";
    let statusHeadline = "Configure File Guard or review Network Guard";
    let statusDetail =
      "Phase 4 Network Guard & Application Monitor are active locally. Add protected folders in File Guard to monitor files too.";

    if (fileGuard.status === "error" || fileGuard.lastError || networkMonitor.lastError) {
      overallStatus = "error";
      statusHeadline = "Attention needed on monitoring module";
      statusDetail = fileGuard.lastError ?? networkMonitor.lastError ?? "A monitoring module reported an error.";
    } else if (totals.pendingApprovals > 0 || totals.suspiciousEvents > 0) {
      overallStatus = "attention";
      statusHeadline = `${totals.suspiciousEvents} flagged event${totals.suspiciousEvents === 1 ? "" : "s"} observed`;
      statusDetail =
        "Review flagged items in File Guard or Network Guard. Observations are NOT confirmed data leaks without correlated evidence.";
    } else if (fileGuard.status === "running" && fileGuard.activeWatchers > 0 && networkMonitor.status === "running") {
      overallStatus = "protected";
      statusHeadline = "File Guard & Network Guard active (local-only)";
      statusDetail = `Watching ${fileGuard.activeWatchers} folder${fileGuard.activeWatchers === 1 ? "" : "s"}, ${networkMonitor.activeConnections} active socket${networkMonitor.activeConnections === 1 ? "" : "s"}, and ${processMonitor.runningCount} processes.`;
    } else if (networkMonitor.status === "running") {
      overallStatus = "protected";
      statusHeadline = "Network Guard active (local-only)";
      statusDetail = `Tracking ${networkMonitor.activeConnections} active socket${networkMonitor.activeConnections === 1 ? "" : "s"} across ${processMonitor.runningCount} running processes. Add folders in File Guard for file monitoring.`;
    } else if (fileGuard.status === "paused" && networkMonitor.status === "paused") {
      overallStatus = "paused";
      statusHeadline = "Monitoring paused by user";
      statusDetail = "Resume File Guard or Network Guard to continue observing local activity.";
    }

    const modules: ModuleHealth[] = [
      {
        id: "file-guard",
        name: "File Guard",
        phase: 1,
        status:
          fileGuard.status === "running"
            ? fileGuard.activeWatchers > 0
              ? "active"
              : "stopped"
            : fileGuard.status === "paused"
              ? "paused"
              : fileGuard.status === "error"
                ? "error"
                : "stopped",
        detail:
          fileGuard.status === "running"
            ? `${fileGuard.activeWatchers}/${fileGuard.watchedCount} folders watched via fs.watch`
            : "Basic filesystem monitoring ready",
      },
      {
        id: "win-auditing",
        name: "Windows Object Auditing",
        phase: 2,
        status: "pending",
        detail: "Phase 2 — Event Log process attribution",
      },
      {
        id: "secret-scanner",
        name: "Secret Scanner",
        phase: 3,
        status: "pending",
        detail: "Phase 3 — Local credential pattern scan",
      },
      {
        id: "network-guard",
        name: "Network Guard",
        phase: 4,
        status:
          networkMonitor.status === "running"
            ? "active"
            : networkMonitor.status === "paused"
              ? "paused"
              : networkMonitor.status === "error"
                ? "error"
                : "stopped",
        detail:
          networkMonitor.status === "running"
            ? `${networkMonitor.activeConnections} live socket(s) · ${networkMonitor.trackedDestinations} destinations`
            : "Outbound connection tracking ready",
      },
      {
        id: "app-monitor",
        name: "Application Monitor",
        phase: 4,
        status:
          processMonitor.status === "running"
            ? "active"
            : processMonitor.status === "paused"
              ? "paused"
              : processMonitor.status === "error"
                ? "error"
                : "stopped",
        detail:
          processMonitor.status === "running"
            ? `${processMonitor.runningCount} running · ${processMonitor.withConnectionsCount} networked`
            : "Process & signature inspection ready",
      },
      {
        id: "investigations",
        name: "Leak Investigation Engine",
        phase: 5,
        status: "pending",
        detail: "Phase 5 — Evidence correlation timeline",
      },
      {
        id: "protection-center",
        name: "Protection Center",
        phase: 6,
        status: "pending",
        detail: "Phase 6 — User-approved firewall rules",
      },
      {
        id: "reports",
        name: "Security Reports",
        phase: 7,
        status: "pending",
        detail: "Phase 7 — Redacted PDF/CSV/JSON exports",
      },
    ];

    return {
      overallStatus,
      statusHeadline,
      statusDetail,
      fileGuard,
      networkMonitorStatus: networkMonitor.status,
      networkMonitor,
      processMonitor,
      totals,
      monitoringSeconds: deps.fileMonitor.getMonitoringSeconds(),
      recentEvents,
      fileActivitySeries,
      networkActivitySeries,
      severitySeries,
      modules,
      evidenceBreakdown,
    };
  });

  ipcMain.handle("settings:get", () => deps.settingsRepo.getAll());

  ipcMain.handle("settings:update", (_event, rawPatch: unknown) => {
    const parsed = updateSettingsSchema.safeParse(rawPatch);
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message ?? "Invalid settings update");
    }
    const updated = deps.settingsRepo.update(parsed.data);
    deps.fileMonitor.reloadConfig();
    deps.networkMonitor.reloadConfig();
    deps.processMonitor.reloadConfig();
    deps.auditService.record({
      actor: "user",
      action: "settings_updated",
      target: Object.keys(parsed.data).join(","),
      outcome: "ok",
    });
    if (deps.onSettingsUpdated) {
      deps.onSettingsUpdated();
    }
    return updated;
  });

  ipcMain.handle("db:getInfo", () => deps.database.getInfo());

  ipcMain.handle("db:clearEventHistory", () => {
    deps.fileMonitor.flushNow();
    const clearedCount = deps.database.clearEventHistory();
    deps.auditService.record({
      actor: "user",
      action: "event_history_cleared",
      target: `${clearedCount} rows`,
      outcome: "ok",
    });
    return { ok: true, clearedCount };
  });

  ipcMain.handle("phase:getStatus", (_event, rawModule: unknown) => {
    const parsed = phaseModuleSchema.safeParse(rawModule);
    if (!parsed.success) {
      throw new Error("Invalid module name");
    }
    if (parsed.data === "network") return deps.networkMonitor.getStatus();
    if (parsed.data === "scanner") return deps.secretScanner.getStatus();
    return deps.protectionService.getStatus();
  });
}
