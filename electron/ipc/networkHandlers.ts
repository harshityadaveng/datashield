import { ipcMain } from "electron";
import type { NetworkMonitor } from "../security/networkMonitor";
import type { ProcessMonitor } from "../security/processMonitor";
import type { WindowsNetworkService } from "../windows/networkService";

export function registerNetworkHandlers(deps: {
  networkMonitor: NetworkMonitor;
  processMonitor: ProcessMonitor;
  windowsNetworkService: WindowsNetworkService;
}): void {
  ipcMain.handle("network:getPhaseStatus", () => ({
    ...deps.networkMonitor.getStatus(),
    limitations: [
      ...deps.networkMonitor.getStatus().limitations,
      deps.windowsNetworkService.getStatus().reason,
      deps.processMonitor.getStatus().limitations[0],
    ],
  }));
}
