/**
 * Local Secret Scanner — Phase 3 scaffold.
 * Pattern-based credential detection with strict redaction is scheduled for Phase 3.
 */
export class SecretScanner {
  public getStatus(): { phase: number; status: "pending"; limitations: string[] } {
    return {
      phase: 3,
      status: "pending",
      limitations: [
        "Local credential and API key scanning is scheduled for Phase 3.",
        "No scanned files or secret contents will ever be uploaded or stored in plaintext.",
      ],
    };
  }
}
