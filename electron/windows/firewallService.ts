/**
 * Windows Firewall Integration — Phase 6 scaffold.
 */
export class FirewallService {
  public isSupported(): boolean {
    return process.platform === "win32";
  }

  public getStatus(): { supported: boolean; phase: number; status: "pending"; reason: string } {
    return {
      supported: this.isSupported(),
      phase: 6,
      status: "pending",
      reason: this.isSupported()
        ? "Explicit user-approved outbound Windows Firewall rules will be implemented in Phase 6 (requires elevation)."
        : `Windows Firewall integration is only available on Windows (current platform: ${process.platform}).`,
    };
  }
}
