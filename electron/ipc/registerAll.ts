import { registerFileHandlers, type FileHandlerDeps } from "./fileHandlers";
import { registerNetworkHandlers } from "./networkHandlers";
import { registerProtectionHandlers } from "./protectionHandlers";
import { registerScannerHandlers } from "./scannerHandlers";
import { registerSettingsHandlers, type SettingsHandlerDeps } from "./settingsHandlers";
import { registerUpdateHandlers } from "./updateHandlers";
import type { NetworkMonitor } from "../security/networkMonitor";
import type { ProcessMonitor } from "../security/processMonitor";
import type { SecretScanner } from "../security/secretScanner";
import type { ProtectionService } from "../security/protectionService";
import type { UpdateService } from "../services/updateService";
import type { FirewallService } from "../windows/firewallService";
import type { DefenderService } from "../windows/defenderService";
import type { WindowsNetworkService } from "../windows/networkService";

export interface AllHandlerDeps extends FileHandlerDeps, SettingsHandlerDeps {
  networkMonitor: NetworkMonitor;
  processMonitor: ProcessMonitor;
  secretScanner: SecretScanner;
  protectionService: ProtectionService;
  updateService: UpdateService;
  firewallService: FirewallService;
  defenderService: DefenderService;
  windowsNetworkService: WindowsNetworkService;
}

export function registerAllIpcHandlers(deps: AllHandlerDeps): void {
  registerFileHandlers(deps);
  registerSettingsHandlers(deps);
  registerNetworkHandlers(deps);
  registerScannerHandlers(deps);
  registerProtectionHandlers(deps);
  registerUpdateHandlers({
    updateService: deps.updateService,
    auditService: deps.auditService,
  });
}
