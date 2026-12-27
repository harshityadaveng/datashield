import type { DataShieldApi } from "../../electron/types/shared";

export function isElectronAvailable(): boolean {
  return typeof window !== "undefined" && Boolean(window.dataShield);
}

/**
 * Returns the explicit, sandboxed Electron IPC bridge.
 * Never fabricates mock security data if opened outside Electron.
 */
export function getBridge(): DataShieldApi {
  if (!window.dataShield) {
    throw new Error(
      "DataShield Electron IPC bridge is unavailable. Launch DataShield as a desktop application via Electron."
    );
  }
  return window.dataShield;
}
