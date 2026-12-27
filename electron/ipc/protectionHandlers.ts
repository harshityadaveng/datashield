import { ipcMain } from "electron";
import type { ProtectionService } from "../security/protectionService";
import type { FirewallService } from "../windows/firewallService";
import type { DefenderService } from "../windows/defenderService";

export function registerProtectionHandlers(deps: {
  protectionService: ProtectionService;
  firewallService: FirewallService;
  defenderService: DefenderService;
}): void {
  ipcMain.handle("protection:getPhaseStatus", () => ({
    ...deps.protectionService.getStatus(),
    limitations: [
      ...deps.protectionService.getStatus().limitations,
      deps.firewallService.getStatus().reason,
      deps.defenderService.getStatus().reason,
    ],
  }));
}
