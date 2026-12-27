/**
 * Application / Process Monitor — Phase 4 scaffold.
 * Running process inspection and Windows code-signing verification are scheduled for Phase 4.
 */
export class ProcessMonitor {
  public getStatus(): { phase: number; status: "pending"; limitations: string[] } {
    return {
      phase: 4,
      status: "pending",
      limitations: [
        "Live process listing, CPU/memory metrics, and Authenticode verification are scheduled for Phase 4.",
        "Unsigned executables are never automatically classified as malware or terminated.",
      ],
    };
  }
}
