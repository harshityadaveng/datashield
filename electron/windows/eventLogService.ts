/**
 * Windows Event Log / Object Access Auditing Integration — Phase 2 scaffold.
 */
export class EventLogService {
  public isSupported(): boolean {
    return process.platform === "win32";
  }

  public getStatus(): { supported: boolean; phase: number; status: "pending"; reason: string } {
    return {
      supported: this.isSupported(),
      phase: 2,
      status: "pending",
      reason: this.isSupported()
        ? "Optional Windows Security Event Log auditing (Event IDs 4663/4656) will be wired in Phase 2."
        : `Windows Event Log auditing is only available on Windows (current platform: ${process.platform}).`,
    };
  }
}
