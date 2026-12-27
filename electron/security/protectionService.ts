/**
 * Protection Service — Phase 6 scaffold.
 * User-approved Windows Firewall rules and response workflows are scheduled for Phase 6.
 */
export class ProtectionService {
  public getStatus(): { phase: number; status: "pending"; limitations: string[] } {
    return {
      phase: 6,
      status: "pending",
      limitations: [
        "User-approved outbound firewall rule previews and enforcement are scheduled for Phase 6.",
        "DataShield will never silently modify firewall rules, disable Defender, or delete personal files.",
      ],
    };
  }
}
