import { ipcMain, shell } from "electron";
import fs from "fs";
import path from "path";
import type { NetworkRepository } from "../database/repositories/networkRepo";
import type { NetworkMonitor } from "../security/networkMonitor";
import type { ProcessMonitor } from "../security/processMonitor";
import type { AuditService } from "../services/auditService";
import type { WindowsNetworkService } from "../windows/networkService";
import {
  addNetworkRuleSchema,
  investigateDestinationSchema,
  networkEventsFilterSchema,
  positiveIntSchema,
  processFilterSchema,
  safeAbsolutePathSchema,
} from "./validators";

export function registerNetworkHandlers(deps: {
  networkMonitor: NetworkMonitor;
  processMonitor: ProcessMonitor;
  networkRepo: NetworkRepository;
  windowsNetworkService: WindowsNetworkService;
  auditService: AuditService;
}): void {
  ipcMain.handle("network:getPhaseStatus", () => ({
    ...deps.networkMonitor.getStatus(),
    limitations: [
      ...deps.networkMonitor.getStatus().limitations,
      deps.windowsNetworkService.getStatus().reason,
      deps.processMonitor.getStatus().limitations[0],
    ],
  }));

  ipcMain.handle("network:getState", () => deps.networkMonitor.getState());
  ipcMain.handle("network:start", () => deps.networkMonitor.start());
  ipcMain.handle("network:pause", () => deps.networkMonitor.pause());
  ipcMain.handle("network:stop", () => deps.networkMonitor.stop());
  ipcMain.handle("network:refreshNow", () => deps.networkMonitor.pollOnce());

  ipcMain.handle("network:listEvents", (_event, rawFilter: unknown) => {
    const parsed = networkEventsFilterSchema.safeParse(rawFilter);
    if (!parsed.success) return { rows: [], total: 0 };
    return deps.networkMonitor.listEvents(parsed.data ?? {});
  });

  ipcMain.handle("network:listDestinations", (_event, rawLimit: unknown) => {
    const limit = typeof rawLimit === "number" && Number.isFinite(rawLimit) ? rawLimit : 100;
    return deps.networkMonitor.listDestinations(limit);
  });

  ipcMain.handle("network:investigateDestination", (_event, rawInput: unknown) => {
    const parsed = investigateDestinationSchema.safeParse(rawInput);
    if (!parsed.success) return null;
    return deps.networkMonitor.investigateDestination(
      parsed.data.remoteIp,
      parsed.data.remotePort,
      parsed.data.protocol
    );
  });

  ipcMain.handle("network:listRules", () => deps.networkRepo.listRules());

  ipcMain.handle("network:addRule", (_event, rawInput: unknown) => {
    const parsed = addNetworkRuleSchema.safeParse(rawInput);
    if (!parsed.success) {
      return { ok: false, error: parsed.error.issues[0]?.message ?? "Invalid rule input" };
    }
    if (parsed.data.targetType === "port") {
      const p = Number.parseInt(parsed.data.targetValue, 10);
      if (!Number.isFinite(p) || p < 1 || p > 65535) {
        return { ok: false, error: "Port must be between 1 and 65535." };
      }
    }
    try {
      const rule = deps.networkRepo.addRule(parsed.data);
      deps.auditService.record({
        actor: "user",
        action: `network_rule_${parsed.data.ruleType}_added`,
        target: `${parsed.data.targetType}:${parsed.data.targetValue}`,
        outcome: "ok",
      });
      void deps.networkMonitor.pollOnce();
      return { ok: true, rule };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/UNIQUE constraint/i.test(msg)) {
        return { ok: false, error: "A rule already exists for that target." };
      }
      return { ok: false, error: "Failed to save monitoring rule." };
    }
  });

  ipcMain.handle("network:removeRule", (_event, rawId: unknown) => {
    const parsed = positiveIntSchema.safeParse(rawId);
    if (!parsed.success) return { ok: false };
    const ok = deps.networkRepo.removeRule(parsed.data);
    if (ok) {
      deps.auditService.record({
        actor: "user",
        action: "network_rule_removed",
        target: String(parsed.data),
        outcome: "ok",
      });
      void deps.networkMonitor.pollOnce();
    }
    return { ok };
  });

  ipcMain.handle("process:getState", () => deps.processMonitor.getState());
  ipcMain.handle("process:refreshNow", () => deps.processMonitor.pollOnce());

  ipcMain.handle("process:list", (_event, rawFilter: unknown) => {
    const parsed = processFilterSchema.safeParse(rawFilter);
    if (!parsed.success) return { rows: [], total: 0 };
    return deps.processMonitor.listProcesses(parsed.data ?? {});
  });

  ipcMain.handle("process:revealExecutable", (_event, rawPath: unknown) => {
    const parsed = safeAbsolutePathSchema.safeParse(rawPath);
    if (!parsed.success) {
      return { ok: false, error: "Invalid executable path." };
    }
    const resolved = path.resolve(parsed.data);
    if (!fs.existsSync(resolved)) {
      return { ok: false, error: "Executable file no longer exists on disk." };
    }
    try {
      shell.showItemInFolder(resolved);
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : "Could not open folder." };
    }
  });
}
