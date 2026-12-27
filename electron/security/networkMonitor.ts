/**
 * Network Guard — Phase 4 scaffold.
 * Real outbound TCP/UDP monitoring via Windows IP Helper APIs is scheduled for Phase 4.
 */
export class NetworkMonitor {
  public getStatus(): { phase: number; status: "pending"; limitations: string[] } {
    return {
      phase: 4,
      status: "pending",
      limitations: [
        "Outbound connection monitoring is scheduled for Phase 4.",
        "A TCP connection alone does not prove data was transferred or identify encrypted HTTPS payloads.",
      ],
    };
  }
}
