export interface NotificationRequest {
  dedupeKey: string;
  title: string;
  body: string;
  urgency?: "low" | "normal" | "critical";
}

type NotificationSender = (req: NotificationRequest) => void;

/**
 * Deduplicated desktop notification wrapper.
 * Accepts an injected sender so unit tests run cleanly without Electron GUI.
 */
export class NotificationService {
  private readonly recent = new Map<string, number>();
  private enabled = true;
  private readonly cooldownMs: number;

  constructor(
    private readonly sender: NotificationSender,
    cooldownMs = 30_000
  ) {
    this.cooldownMs = cooldownMs;
  }

  public setEnabled(enabled: boolean): void {
    this.enabled = enabled;
  }

  public notify(req: NotificationRequest): boolean {
    if (!this.enabled) return false;
    const now = Date.now();
    this.prune(now);

    const last = this.recent.get(req.dedupeKey);
    if (last !== undefined && now - last < this.cooldownMs) {
      return false;
    }

    this.recent.set(req.dedupeKey, now);
    try {
      this.sender(req);
      return true;
    } catch {
      return false;
    }
  }

  private prune(now: number): void {
    if (this.recent.size < 200) return;
    for (const [k, ts] of this.recent.entries()) {
      if (now - ts >= this.cooldownMs) {
        this.recent.delete(k);
      }
    }
  }
}
