/**
 * Bounded batching queue for high-frequency security events.
 * Flushes on size threshold or interval timer and tracks dropped items if saturated.
 */
export class BoundedEventQueue<T> {
  private buffer: T[] = [];
  private timer: NodeJS.Timeout | null = null;
  private droppedCount = 0;
  private flushing = false;

  constructor(
    private readonly onFlush: (batch: T[]) => void,
    private readonly options: {
      maxQueueSize?: number;
      batchSize?: number;
      flushIntervalMs?: number;
    } = {}
  ) {}

  private get maxQueueSize(): number {
    return this.options.maxQueueSize ?? 2000;
  }

  private get batchSize(): number {
    return this.options.batchSize ?? 50;
  }

  private get flushIntervalMs(): number {
    return this.options.flushIntervalMs ?? 500;
  }

  public start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => this.flush(), this.flushIntervalMs);
    if (typeof this.timer.unref === "function") {
      this.timer.unref();
    }
  }

  public stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.flush();
  }

  public enqueue(item: T): boolean {
    if (this.buffer.length >= this.maxQueueSize) {
      this.droppedCount += 1;
      return false;
    }
    this.buffer.push(item);
    if (this.buffer.length >= this.batchSize) {
      this.flush();
    }
    return true;
  }

  public flush(): number {
    if (this.flushing || this.buffer.length === 0) return 0;
    this.flushing = true;
    const batch = this.buffer;
    this.buffer = [];
    try {
      this.onFlush(batch);
      return batch.length;
    } finally {
      this.flushing = false;
    }
  }

  public get depth(): number {
    return this.buffer.length;
  }

  public get dropped(): number {
    return this.droppedCount;
  }
}
