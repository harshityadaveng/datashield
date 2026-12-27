/**
 * Windows IP Helper / Network API Service — Phase 4 scaffold.
 */
export class WindowsNetworkService {
  public isSupported(): boolean {
    return process.platform === "win32";
  }

  public getStatus(): { supported: boolean; phase: number; status: "pending"; reason: string } {
    return {
      supported: this.isSupported(),
      phase: 4,
      status: "pending",
      reason: this.isSupported()
        ? "Windows IP Helper API TCP/UDP table integration will be implemented in Phase 4."
        : `Windows IP Helper APIs are only available on Windows (current platform: ${process.platform}).`,
    };
  }
}
