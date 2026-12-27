import crypto from "crypto";
import fs from "fs";
import path from "path";
import { BoundedEventQueue } from "./eventQueue";
import type { FileEventsRepository, NewFileEvent } from "../database/repositories/fileEventsRepo";
import type { FoldersRepository } from "../database/repositories/foldersRepo";
import type { SecurityEventsRepository, NewSecurityEvent } from "../database/repositories/securityEventsRepo";
import type { SettingsRepository } from "../database/repositories/settingsRepo";
import type { AuditService } from "../services/auditService";
import type { NotificationService } from "../services/notificationService";
import type {
  ApplicationSettings,
  EvidenceLabel,
  ExcludedFolder,
  FileEventRecord,
  FileEventType,
  FileGuardState,
  MonitorStatus,
  ProtectedFolder,
  Severity,
} from "../types/shared";

interface WatcherEntry {
  folderId: number;
  folderPath: string;
  sensitivity: "standard" | "high";
  recursive: boolean;
  watchers: fs.FSWatcher[];
  status: ProtectedFolder["status"];
  lastError: string | null;
}

interface PendingRename {
  oldPath: string;
  oldExt: string;
  timestamp: number;
  timer: NodeJS.Timeout;
  folder: WatcherEntry;
}

interface CachedFileMeta {
  size: number;
  sha256: string | null;
  mtimeMs: number;
}

const SENSITIVE_NAME_PATTERNS = [
  /^\.env(\..+)?$/i,
  /\.pem$/i,
  /\.key$/i,
  /\.pfx$/i,
  /\.p12$/i,
  /\.kdbx$/i,
  /^id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$/i,
  /credentials(\.json|\.xml|\.ini|\.yaml|\.yml)?$/i,
  /secrets?(\.json|\.env|\.xml|\.yaml|\.yml|\.txt)?$/i,
  /\.npmrc$/i,
  /\.pypirc$/i,
];

const EVIDENCE_SOURCE = "fs.watch (basic filesystem watcher)";

function normalizeForMatch(p: string): string {
  return p.replace(/\\/g, "/").toLowerCase();
}

function isSensitiveFileName(fileName: string): boolean {
  return SENSITIVE_NAME_PATTERNS.some((re) => re.test(fileName));
}

function isSubPath(targetPath: string, rootPath: string): boolean {
  const rel = path.relative(rootPath, targetPath);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Real cross-platform File Guard using Node.js fs.watch.
 *
 * Limitations (documented honestly in UI and README):
 * - Detects create, modify, rename, extension change, delete, and large size changes.
 * - Does NOT capture every file read or copy operation.
 * - Does NOT expose the calling process name or PID (requires Windows Auditing / Event Log in Phase 2).
 */
export class FileMonitor {
  private status: MonitorStatus = "stopped";
  private readonly watchers = new Map<number, WatcherEntry>();
  private readonly debounceTimers = new Map<string, NodeJS.Timeout>();
  private readonly debounceRawEvents = new Map<string, string>();
  private readonly pendingRenames = new Map<string, PendingRename>();
  private readonly fileMetaCache = new Map<string, CachedFileMeta>();
  private readonly recentEventFingerprints = new Map<string, number>();
  private exclusions: ExcludedFolder[] = [];
  private settings: ApplicationSettings;
  private recoveryTimer: NodeJS.Timeout | null = null;
  private readonly queue: BoundedEventQueue<NewFileEvent>;
  private eventsProcessed = 0;
  private lastEventAt: string | null = null;
  private lastError: string | null = null;
  private startedAtMs: number | null = null;

  constructor(
    private readonly foldersRepo: FoldersRepository,
    private readonly fileEventsRepo: FileEventsRepository,
    private readonly securityEventsRepo: SecurityEventsRepository,
    private readonly settingsRepo: SettingsRepository,
    private readonly auditService: AuditService,
    private readonly notificationService: NotificationService,
    private readonly hooks: {
      onFileEvent?: (event: FileEventRecord) => void;
      onStatusChanged?: (state: FileGuardState) => void;
    } = {}
  ) {
    this.settings = this.settingsRepo.getAll();
    this.exclusions = this.foldersRepo.listExcluded();
    this.queue = new BoundedEventQueue<NewFileEvent>(
      (batch) => this.persistBatch(batch),
      { maxQueueSize: 3000, batchSize: 40, flushIntervalMs: 350 }
    );
  }

  public getState(): FileGuardState {
    let activeWatchers = 0;
    for (const entry of this.watchers.values()) {
      if (entry.status === "watching") {
        activeWatchers += 1;
      }
    }
    return {
      status: this.status,
      watchedCount: this.foldersRepo.listProtected().filter((f) => f.enabled).length,
      activeWatchers,
      queueDepth: this.queue.depth,
      droppedEvents: this.queue.dropped,
      eventsProcessed: this.eventsProcessed,
      lastEventAt: this.lastEventAt,
      lastError: this.lastError,
    };
  }

  public getMonitoringSeconds(): number {
    if (this.status !== "running" || this.startedAtMs === null) return 0;
    return Math.max(0, Math.floor((Date.now() - this.startedAtMs) / 1000));
  }

  public getProtectedFoldersWithStatus(): ProtectedFolder[] {
    const rows = this.foldersRepo.listProtected();
    return rows.map((row) => {
      const entry = this.watchers.get(row.id);
      if (!row.enabled) {
        return { ...row, status: "paused", lastError: null };
      }
      if (entry) {
        return { ...row, status: entry.status, lastError: entry.lastError };
      }
      if (this.status === "paused") {
        return { ...row, status: "paused", lastError: null };
      }
      return { ...row, status: "stopped", lastError: null };
    });
  }

  public reloadConfig(): void {
    this.settings = this.settingsRepo.getAll();
    this.exclusions = this.foldersRepo.listExcluded();
    this.notificationService.setEnabled(this.settings.notificationsEnabled);
    if (this.status === "running") {
      this.syncWatchers();
    }
    this.emitStatus();
  }

  public start(): FileGuardState {
    this.settings = this.settingsRepo.getAll();
    this.exclusions = this.foldersRepo.listExcluded();
    this.notificationService.setEnabled(this.settings.notificationsEnabled);
    this.queue.start();
    this.status = "running";
    this.lastError = null;
    if (this.startedAtMs === null) {
      this.startedAtMs = Date.now();
    }

    this.syncWatchers();
    this.startRecoveryLoop();

    this.auditService.record({
      actor: "file-guard",
      action: "file_guard_started",
      outcome: "ok",
      details: `Active watchers: ${this.getState().activeWatchers}`,
    });
    this.emitStatus();
    return this.getState();
  }

  public pause(): FileGuardState {
    this.stopRecoveryLoop();
    this.clearPendingTimers();
    this.closeAllWatchers();
    this.queue.flush();
    this.status = "paused";
    this.auditService.record({
      actor: "file-guard",
      action: "file_guard_paused",
      outcome: "ok",
    });
    this.emitStatus();
    return this.getState();
  }

  public stop(): FileGuardState {
    this.stopRecoveryLoop();
    this.clearPendingTimers();
    this.closeAllWatchers();
    this.queue.stop();
    this.status = "stopped";
    this.startedAtMs = null;
    this.auditService.record({
      actor: "file-guard",
      action: "file_guard_stopped",
      outcome: "ok",
    });
    this.emitStatus();
    return this.getState();
  }

  public flushNow(): number {
    return this.queue.flush();
  }

  private startRecoveryLoop(): void {
    if (this.recoveryTimer) return;
    this.recoveryTimer = setInterval(() => {
      if (this.status !== "running") return;
      this.attemptRecovery();
    }, 10_000);
    if (typeof this.recoveryTimer.unref === "function") {
      this.recoveryTimer.unref();
    }
  }

  private stopRecoveryLoop(): void {
    if (this.recoveryTimer) {
      clearInterval(this.recoveryTimer);
      this.recoveryTimer = null;
    }
  }

  private clearPendingTimers(): void {
    for (const timer of this.debounceTimers.values()) {
      clearTimeout(timer);
    }
    this.debounceTimers.clear();
    this.debounceRawEvents.clear();
    for (const pr of this.pendingRenames.values()) {
      clearTimeout(pr.timer);
    }
    this.pendingRenames.clear();
  }

  private closeAllWatchers(): void {
    for (const entry of this.watchers.values()) {
      for (const w of entry.watchers) {
        try {
          w.close();
        } catch {
          // ignore close errors
        }
      }
      entry.watchers = [];
      entry.status = "paused";
    }
    this.watchers.clear();
  }

  private syncWatchers(): void {
    const enabledFolders = this.foldersRepo.listProtected().filter((f) => f.enabled);
    const enabledIds = new Set(enabledFolders.map((f) => f.id));

    // Close removed or disabled watchers
    for (const [id, entry] of this.watchers.entries()) {
      if (!enabledIds.has(id)) {
        for (const w of entry.watchers) {
          try {
            w.close();
          } catch {
            // ignore
          }
        }
        this.watchers.delete(id);
      }
    }

    // Attach missing or changed folders
    for (const folder of enabledFolders) {
      const existing = this.watchers.get(folder.id);
      if (
        existing &&
        existing.folderPath === folder.path &&
        existing.recursive === folder.recursive &&
        existing.sensitivity === folder.sensitivity &&
        existing.status === "watching"
      ) {
        continue;
      }
      if (existing) {
        for (const w of existing.watchers) {
          try {
            w.close();
          } catch {
            // ignore
          }
        }
        this.watchers.delete(folder.id);
      }
      this.attachFolder(folder);
    }
  }

  private attemptRecovery(): void {
    const enabledFolders = this.foldersRepo.listProtected().filter((f) => f.enabled);
    for (const folder of enabledFolders) {
      const entry = this.watchers.get(folder.id);
      if (!entry || entry.status === "missing" || entry.status === "error") {
        const wasProblematic = entry?.status === "missing" || entry?.status === "error";
        this.attachFolder(folder, wasProblematic);
      }
    }
    this.emitStatus();
  }

  private attachFolder(folder: ProtectedFolder, isRecovery = false): void {
    const entry: WatcherEntry = {
      folderId: folder.id,
      folderPath: folder.path,
      sensitivity: folder.sensitivity,
      recursive: folder.recursive,
      watchers: [],
      status: "stopped",
      lastError: null,
    };

    try {
      const stat = fs.statSync(folder.path);
      if (!stat.isDirectory()) {
        entry.status = "error";
        entry.lastError = "Target path is not a directory";
        this.watchers.set(folder.id, entry);
        this.lastError = entry.lastError;
        this.enqueueWatcherEvent(folder.path, "watcher_error", "medium", entry.lastError);
        return;
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      entry.status = code === "ENOENT" ? "missing" : "error";
      entry.lastError =
        code === "ENOENT"
          ? "Protected directory does not exist"
          : code === "EACCES" || code === "EPERM"
            ? "Permission denied accessing directory"
            : err instanceof Error
              ? err.message
              : String(err);
      this.watchers.set(folder.id, entry);
      this.lastError = entry.lastError;
      if (!isRecovery) {
        this.enqueueWatcherEvent(folder.path, "watcher_error", "medium", entry.lastError);
      }
      return;
    }

    // Seed initial shallow metadata cache (bounded) so subsequent events detect size deltas & renames
    this.seedDirectoryCache(folder.path, folder.recursive, 0);

    try {
      const watcher = this.createWatcher(folder.path, entry, folder.recursive);
      entry.watchers.push(watcher);
      entry.status = "watching";
      entry.lastError = null;
      this.watchers.set(folder.id, entry);

      if (isRecovery) {
        this.enqueueWatcherEvent(
          folder.path,
          "watcher_recovered",
          "info",
          "Protected directory is accessible again; monitoring resumed."
        );
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      // Fallback for platforms where fs.watch recursive throws ERR_FEATURE_UNAVAILABLE_ON_PLATFORM
      if (folder.recursive && /recursive/i.test(message)) {
        try {
          this.attachManualRecursive(folder.path, entry);
          entry.status = "watching";
          entry.lastError = null;
          this.watchers.set(folder.id, entry);
          return;
        } catch (fallbackErr) {
          entry.status = "error";
          entry.lastError = fallbackErr instanceof Error ? fallbackErr.message : String(fallbackErr);
        }
      } else {
        entry.status = "error";
        entry.lastError = message;
      }
      this.watchers.set(folder.id, entry);
      this.lastError = entry.lastError;
      this.enqueueWatcherEvent(folder.path, "watcher_error", "high", entry.lastError);
    }
  }

  private createWatcher(dirPath: string, entry: WatcherEntry, recursive: boolean): fs.FSWatcher {
    const watcher = fs.watch(dirPath, { recursive, persistent: false }, (rawEvent, filename) => {
      if (this.status !== "running") return;
      if (!filename) return;
      const rel = String(filename);
      const fullPath = path.resolve(dirPath, rel);
      if (this.isExcluded(fullPath)) return;
      this.scheduleEvent(entry, fullPath, rawEvent);
    });

    watcher.on("error", (err) => {
      const code = (err as NodeJS.ErrnoException)?.code;
      const msg =
        code === "ENOENT"
          ? "Protected directory became unavailable"
          : code === "ENOSPC"
            ? "OS file watcher limit reached (buffer/watch overflow)"
            : err.message || "Filesystem watcher error";
      entry.status = code === "ENOENT" ? "missing" : "error";
      entry.lastError = msg;
      this.lastError = msg;
      this.enqueueWatcherEvent(entry.folderPath, "watcher_error", "high", msg);
      this.emitStatus();
    });

    return watcher;
  }

  private attachManualRecursive(rootDir: string, entry: WatcherEntry, depth = 0): void {
    if (depth > 8 || entry.watchers.length >= 250) return;
    if (this.isExcluded(rootDir)) return;
    entry.watchers.push(this.createWatcher(rootDir, entry, false));
    let items: fs.Dirent[];
    try {
      items = fs.readdirSync(rootDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const item of items) {
      if (!item.isDirectory()) continue;
      const child = path.join(rootDir, item.name);
      if (!this.isExcluded(child)) {
        this.attachManualRecursive(child, entry, depth + 1);
      }
    }
  }

  private seedDirectoryCache(dirPath: string, recursive: boolean, depth: number): void {
    if (depth > 4 || this.fileMetaCache.size > 2000) return;
    let items: fs.Dirent[];
    try {
      items = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch {
      return;
    }
    for (const item of items) {
      const full = path.join(dirPath, item.name);
      if (this.isExcluded(full)) continue;
      if (item.isDirectory()) {
        if (recursive) {
          this.seedDirectoryCache(full, recursive, depth + 1);
        }
      } else if (item.isFile()) {
        try {
          const st = fs.statSync(full);
          this.fileMetaCache.set(full, { size: st.size, sha256: null, mtimeMs: st.mtimeMs });
        } catch {
          // skip unreadable file
        }
      }
    }
  }

  private isExcluded(fullPath: string): boolean {
    const normalized = normalizeForMatch(fullPath);
    const segments = normalized.split("/");
    for (const ex of this.exclusions) {
      const pat = normalizeForMatch(ex.pattern).replace(/\/+$/, "");
      if (!pat) continue;
      if (pat.includes("/")) {
        if (normalized.includes(`/${pat}/`) || normalized.endsWith(`/${pat}`) || normalized === pat) {
          return true;
        }
      } else if (segments.includes(pat)) {
        return true;
      }
    }
    return false;
  }

  private matchesExtensionFilter(fullPath: string): boolean {
    const exts = this.settings.watchedExtensions;
    if (!exts || exts.length === 0) return true;
    const ext = path.extname(fullPath).toLowerCase();
    return exts.some((allowed) => {
      const normalized = allowed.startsWith(".") ? allowed.toLowerCase() : `.${allowed.toLowerCase()}`;
      return ext === normalized;
    });
  }

  private scheduleEvent(entry: WatcherEntry, fullPath: string, rawEvent: string): void {
    // Capture rename-source candidates immediately (synchronously) before any async debounce/hash
    // so destination paths arriving in the same millisecond pair cleanly as renamed / extension_changed.
    if (rawEvent === "rename" && !fs.existsSync(fullPath) && !this.pendingRenames.has(fullPath)) {
      const prevTimer = this.debounceTimers.get(fullPath);
      if (prevTimer) {
        clearTimeout(prevTimer);
        this.debounceTimers.delete(fullPath);
        this.debounceRawEvents.delete(fullPath);
      }
      if (this.matchesExtensionFilter(fullPath)) {
        const ext = path.extname(fullPath).toLowerCase();
        const timer = setTimeout(() => {
          const pending = this.pendingRenames.get(fullPath);
          if (!pending) return;
          this.pendingRenames.delete(fullPath);
          const wasCached = this.fileMetaCache.delete(fullPath);
          // Always emit deleted for a missing file inside a watched folder, even if it was
          // outside the shallow startup metadata cache (>2000 files or >4 subfolders deep).
          if (this.matchesExtensionFilter(fullPath) && !this.isExcluded(fullPath)) {
            this.emitFileEvent(
              entry,
              fullPath,
              "deleted",
              null,
              null,
              null,
              null,
              wasCached
                ? "File removed or moved outside watched folder"
                : "File removed or moved outside watched folder (not pre-cached at startup)"
            );
          }
        }, Math.max(250, this.settings.debounceMs + 200));
        if (typeof timer.unref === "function") {
          timer.unref();
        }
        this.pendingRenames.set(fullPath, {
          oldPath: fullPath,
          oldExt: ext,
          timestamp: Date.now(),
          timer,
          folder: entry,
        });
      }
      return;
    }

    const existing = this.debounceTimers.get(fullPath);
    if (existing) {
      clearTimeout(existing);
    }
    const prevRaw = this.debounceRawEvents.get(fullPath);
    const effectiveEvent = prevRaw === "rename" || rawEvent === "rename" ? "rename" : rawEvent;
    this.debounceRawEvents.set(fullPath, effectiveEvent);

    const waitMs = Math.max(80, Math.min(2000, this.settings.debounceMs));
    const timer = setTimeout(() => {
      this.debounceTimers.delete(fullPath);
      const evt = this.debounceRawEvents.get(fullPath) ?? effectiveEvent;
      this.debounceRawEvents.delete(fullPath);
      this.processFileEvent(entry, fullPath, evt).catch(() => {
        // Guard against unhandled promise rejections in background watcher
      });
    }, waitMs);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
    this.debounceTimers.set(fullPath, timer);
  }

  private async processFileEvent(
    entry: WatcherEntry,
    fullPath: string,
    rawEvent: string
  ): Promise<void> {
    if (this.status !== "running") return;
    if (!this.matchesExtensionFilter(fullPath)) return;

    const fileName = path.basename(fullPath);
    const ext = path.extname(fullPath).toLowerCase();
    const hadCache = this.fileMetaCache.has(fullPath);
    const prevMeta = this.fileMetaCache.get(fullPath) ?? null;

    let exists = false;
    let stat: fs.Stats | null = null;
    try {
      stat = fs.lstatSync(fullPath);
      exists = true;
    } catch {
      exists = false;
    }

    // Ignore pure directory noise when possible
    if (exists && stat?.isDirectory()) return;

    if (!exists) {
      // Could be a delete OR the source side of a rename. Wait briefly to pair with destination rename.
      if (rawEvent === "rename" && !this.pendingRenames.has(fullPath)) {
        const dirKey = path.dirname(fullPath);
        const timer = setTimeout(() => {
          const pending = this.pendingRenames.get(fullPath);
          if (!pending) return;
          this.pendingRenames.delete(fullPath);
          this.fileMetaCache.delete(fullPath);
          this.emitFileEvent(entry, fullPath, "deleted", null, null, null, null, "File removed or moved outside watched folder");
        }, Math.max(250, this.settings.debounceMs + 150));
        if (typeof timer.unref === "function") {
          timer.unref();
        }
        this.pendingRenames.set(fullPath, {
          oldPath: fullPath,
          oldExt: ext,
          timestamp: Date.now(),
          timer,
          folder: entry,
        });
        // Keep folder scope checked cleanly
        void dirKey;
        return;
      }

      if (hadCache || rawEvent === "rename") {
        this.fileMetaCache.delete(fullPath);
        this.emitFileEvent(entry, fullPath, "deleted", null, null, null, null, "File no longer present on disk");
      }
      return;
    }

    // File exists right now
    const fileSize = stat ? stat.size : null;
    const sha256 = await this.computeHashIfAllowed(fullPath, fileSize);

    // Check if this appearance pairs with a pending rename in the same watched folder
    if (!hadCache && rawEvent === "rename") {
      const matched = this.findMatchingPendingRename(entry, fullPath);
      if (matched) {
        clearTimeout(matched.timer);
        this.pendingRenames.delete(matched.oldPath);
        this.fileMetaCache.delete(matched.oldPath);
        this.fileMetaCache.set(fullPath, { size: fileSize ?? 0, sha256, mtimeMs: stat?.mtimeMs ?? 0 });

        const extChanged = matched.oldExt !== ext && (matched.oldExt !== "" || ext !== "");
        const eventType: FileEventType = extChanged ? "extension_changed" : "renamed";
        const detail = extChanged
          ? `Extension changed from ${matched.oldExt || "(none)"} to ${ext || "(none)"}`
          : `Renamed from ${path.basename(matched.oldPath)} to ${fileName}`;
        this.emitFileEvent(entry, fullPath, eventType, fileSize, matched.oldPath, sha256, prevMeta, detail);
        return;
      }
    }

    this.fileMetaCache.set(fullPath, { size: fileSize ?? 0, sha256, mtimeMs: stat?.mtimeMs ?? 0 });

    const largeThresholdBytes = this.settings.largeChangeMb * 1024 * 1024;
    const sizeDelta = prevMeta && fileSize !== null ? Math.abs(fileSize - prevMeta.size) : fileSize ?? 0;

    let eventType: FileEventType;
    let detail: string | null = null;

    if (!hadCache && rawEvent === "rename") {
      eventType = "created";
      detail = fileSize !== null ? `New file observed (${fileSize} bytes)` : "New file observed";
    } else if (
      fileSize !== null &&
      largeThresholdBytes > 0 &&
      (sizeDelta >= largeThresholdBytes || (!hadCache && fileSize >= largeThresholdBytes))
    ) {
      eventType = "large_change";
      detail = `Large file change (${(sizeDelta / (1024 * 1024)).toFixed(2)} MB delta)`;
    } else {
      eventType = "modified";
      if (prevMeta && sha256 && prevMeta.sha256 && sha256 === prevMeta.sha256 && fileSize === prevMeta.size) {
        // Metadata-only touch with identical content hash — suppress duplicate noise
        return;
      }
      detail = prevMeta && fileSize !== null ? `Size: ${prevMeta.size} → ${fileSize} bytes` : "Content modified";
    }

    this.emitFileEvent(entry, fullPath, eventType, fileSize, null, sha256, prevMeta, detail);
  }

  private findMatchingPendingRename(entry: WatcherEntry, newPath: string): PendingRename | null {
    const newDir = path.dirname(newPath);
    let best: PendingRename | null = null;
    for (const pr of this.pendingRenames.values()) {
      if (pr.folder.folderId !== entry.folderId) continue;
      if (!isSubPath(newPath, entry.folderPath)) continue;
      if (path.dirname(pr.oldPath) === newDir) {
        return pr;
      }
      if (!best || pr.timestamp > best.timestamp) {
        best = pr;
      }
    }
    return best;
  }

  private emitFileEvent(
    entry: WatcherEntry,
    fullPath: string,
    eventType: FileEventType,
    fileSize: number | null,
    previousPath: string | null,
    sha256: string | null,
    _prevMeta: CachedFileMeta | null,
    details: string | null
  ): void {
    // Suppress identical rapid duplicate events
    const fp = `${eventType}|${fullPath}|${sha256 ?? fileSize ?? "none"}`;
    const now = Date.now();
    const lastFp = this.recentEventFingerprints.get(fp);
    if (lastFp !== undefined && now - lastFp < Math.max(250, this.settings.debounceMs)) {
      return;
    }
    this.recentEventFingerprints.set(fp, now);
    if (this.recentEventFingerprints.size > 1500) {
      for (const [k, ts] of this.recentEventFingerprints.entries()) {
        if (now - ts > 5000) this.recentEventFingerprints.delete(k);
      }
    }

    const fileName = path.basename(fullPath);
    const sensitive = isSensitiveFileName(fileName);
    const { severity, evidenceLabel } = this.classify(entry.sensitivity, sensitive, eventType);

    const record: NewFileEvent = {
      filePath: fullPath,
      fileName,
      eventType,
      timestamp: new Date().toISOString(),
      processName: null,
      pid: null,
      fileSize,
      previousPath,
      sha256,
      severity,
      evidenceLabel,
      evidenceSource: EVIDENCE_SOURCE,
      details,
    };

    this.queue.enqueue(record);

    if (severity === "high" || severity === "medium") {
      this.notificationService.notify({
        dedupeKey: `file:${fullPath}:${eventType}`,
        title: `DataShield File Guard (${severity.toUpperCase()})`,
        body: `${eventType.replace(/_/g, " ")}: ${fileName}`,
        urgency: severity === "high" ? "critical" : "normal",
      });
    }
  }

  private enqueueWatcherEvent(
    folderPath: string,
    eventType: "watcher_error" | "watcher_recovered",
    severity: Severity,
    message: string
  ): void {
    this.queue.enqueue({
      filePath: folderPath,
      fileName: path.basename(folderPath) || folderPath,
      eventType,
      timestamp: new Date().toISOString(),
      processName: null,
      pid: null,
      fileSize: null,
      previousPath: null,
      sha256: null,
      severity,
      evidenceLabel: "observed",
      evidenceSource: EVIDENCE_SOURCE,
      details: message,
    });
  }

  private classify(
    folderSensitivity: "standard" | "high",
    sensitiveName: boolean,
    eventType: FileEventType
  ): { severity: Severity; evidenceLabel: EvidenceLabel } {
    if (eventType === "extension_changed" && (sensitiveName || folderSensitivity === "high")) {
      return { severity: "high", evidenceLabel: "suspicious" };
    }
    if (sensitiveName && (eventType === "modified" || eventType === "deleted" || eventType === "renamed")) {
      return { severity: "high", evidenceLabel: "suspicious" };
    }
    if (eventType === "extension_changed" || eventType === "large_change") {
      return { severity: "medium", evidenceLabel: "suspicious" };
    }
    if (folderSensitivity === "high" && eventType !== "created") {
      return { severity: "medium", evidenceLabel: "observed" };
    }
    if (sensitiveName) {
      return { severity: "low", evidenceLabel: "observed" };
    }
    return { severity: "info", evidenceLabel: "observed" };
  }

  private async computeHashIfAllowed(filePath: string, fileSize: number | null): Promise<string | null> {
    if (!this.settings.hashEnabled) return null;
    if (fileSize === null || fileSize === 0) return null;
    const maxBytes = this.settings.maxHashSizeMb * 1024 * 1024;
    if (fileSize > maxBytes) return null;

    return new Promise((resolve) => {
      try {
        const hash = crypto.createHash("sha256");
        const stream = fs.createReadStream(filePath);
        stream.on("data", (chunk) => hash.update(chunk));
        stream.on("end", () => resolve(hash.digest("hex")));
        stream.on("error", () => resolve(null));
      } catch {
        resolve(null);
      }
    });
  }

  private persistBatch(batch: NewFileEvent[]): void {
    if (batch.length === 0) return;
    const inserted = this.fileEventsRepo.insertBatch(batch);

    const securityBatch: NewSecurityEvent[] = inserted.map((ev) => ({
      category: "file",
      title: `File ${ev.eventType.replace(/_/g, " ")}: ${ev.fileName}`,
      summary: ev.details ?? ev.filePath,
      severity: ev.severity,
      evidenceLabel: ev.evidenceLabel,
      evidenceSource: ev.evidenceSource,
      relatedPath: ev.filePath,
      timestamp: ev.timestamp,
    }));
    this.securityEventsRepo.insertBatch(securityBatch);

    this.eventsProcessed += inserted.length;
    this.lastEventAt = inserted[inserted.length - 1].timestamp;

    if (this.hooks.onFileEvent) {
      for (const ev of inserted) {
        this.hooks.onFileEvent(ev);
      }
    }
    this.emitStatus();
  }

  private emitStatus(): void {
    if (this.hooks.onStatusChanged) {
      this.hooks.onStatusChanged(this.getState());
    }
  }
}
