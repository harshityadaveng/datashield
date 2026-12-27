import { ipcMain } from "electron";
import type { SecretScanner } from "../security/secretScanner";

export function registerScannerHandlers(deps: { secretScanner: SecretScanner }): void {
  ipcMain.handle("scanner:getPhaseStatus", () => deps.secretScanner.getStatus());
}
