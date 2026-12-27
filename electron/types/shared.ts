export type NavPage =
  | "dashboard"
  | "file-guard"
  | "network-guard"
  | "app-monitor"
  | "secret-scanner"
  | "investigations"
  | "protection-center"
  | "reports"
  | "settings";

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type EvidenceLabel =
  | "observed"
  | "suspicious"
  | "potential_exposure"
  | "confirmed_exposure"
  | "resolved";

export type FileEventType =
  | "created"
  | "modified"
  | "deleted"
  | "renamed"
  | "extension_changed"
  | "large_change"
  | "watcher_error"
  | "watcher_recovered";

export type MonitorStatus = "stopped" | "running" | "paused" | "error";

export interface ProtectedFolder {
  id: number;
  path: string;
  label: string;
  recursive: boolean;
  enabled: boolean;
  sensitivity: "standard" | "high";
  status: "watching" | "paused" | "missing" | "error" | "stopped";
  lastError: string | null;
  addedAt: string;
}

export interface ExcludedFolder {
  id: number;
  pattern: string;
  reason: string | null;
  addedAt: string;
}

export interface FileEventRecord {
  id: number;
  filePath: string;
  fileName: string;
  eventType: FileEventType;
  timestamp: string;
  processName: string | null;
  pid: number | null;
  fileSize: number | null;
  previousPath: string | null;
  sha256: string | null;
  severity: Severity;
  evidenceLabel: EvidenceLabel;
  evidenceSource: string;
  details: string | null;
}

export interface SecurityEventRecord {
  id: number;
  category: "file" | "network" | "process" | "scanner" | "protection" | "system";
  title: string;
  summary: string;
  severity: Severity;
  evidenceLabel: EvidenceLabel;
  evidenceSource: string;
  relatedPath: string | null;
  timestamp: string;
}

export interface FileGuardState {
  status: MonitorStatus;
  watchedCount: number;
  activeWatchers: number;
  queueDepth: number;
  droppedEvents: number;
  eventsProcessed: number;
  lastEventAt: string | null;
  lastError: string | null;
}

export interface ApplicationSettings {
  minimizeToTray: boolean;
  startMinimized: boolean;
  launchAtStartup: boolean;
  notificationsEnabled: boolean;
  fileMonitorEnabled: boolean;
  hashEnabled: boolean;
  maxHashSizeMb: number;
  largeChangeMb: number;
  debounceMs: number;
  watchedExtensions: string[];
  retentionDays: number;
  localOnlyMode: boolean;
}

export interface ModuleHealth {
  id: string;
  name: string;
  phase: number;
  status: "active" | "paused" | "stopped" | "pending" | "error";
  detail: string;
}

export interface TimeBucketPoint {
  bucket: string;
  label: string;
  count: number;
  suspicious: number;
}

export interface SeverityCountPoint {
  severity: Severity;
  count: number;
}

export interface DashboardSummary {
  overallStatus: "protected" | "attention" | "paused" | "unconfigured" | "error";
  statusHeadline: string;
  statusDetail: string;
  fileGuard: FileGuardState;
  networkMonitorStatus: "pending";
  totals: {
    protectedFolders: number;
    fileEvents: number;
    networkEvents: number;
    suspiciousEvents: number;
    pendingApprovals: number;
    secretFindings: number;
    openInvestigations: number;
  };
  monitoringSeconds: number;
  recentEvents: SecurityEventRecord[];
  fileActivitySeries: TimeBucketPoint[];
  severitySeries: SeverityCountPoint[];
  modules: ModuleHealth[];
  evidenceBreakdown: Record<EvidenceLabel, number>;
}

export interface DatabaseInfo {
  dbPath: string;
  sizeBytes: number;
  integrity: string;
  schemaVersion: number;
  tableCounts: Record<string, number>;
}

export interface FolderActionResult {
  ok: boolean;
  folder?: ProtectedFolder;
  error?: string;
}

export interface FileEventsFilter {
  search?: string;
  eventType?: FileEventType | "all";
  severity?: Severity | "all";
  limit?: number;
  offset?: number;
}

export interface DataShieldApi {
  getAppInfo: () => Promise<{ version: string; platform: string; dataDir: string; localOnly: boolean }>;
  getDashboardSummary: () => Promise<DashboardSummary>;
  getFileGuardState: () => Promise<FileGuardState>;
  listProtectedFolders: () => Promise<ProtectedFolder[]>;
  pickFolder: () => Promise<string | null>;
  addProtectedFolder: (input: {
    path: string;
    label?: string;
    recursive?: boolean;
    sensitivity?: "standard" | "high";
  }) => Promise<FolderActionResult>;
  removeProtectedFolder: (id: number) => Promise<{ ok: boolean }>;
  toggleProtectedFolder: (id: number, enabled: boolean) => Promise<{ ok: boolean }>;
  listExcludedFolders: () => Promise<ExcludedFolder[]>;
  addExcludedFolder: (input: { pattern: string; reason?: string }) => Promise<{ ok: boolean; exclusion?: ExcludedFolder; error?: string }>;
  removeExcludedFolder: (id: number) => Promise<{ ok: boolean }>;
  startFileGuard: () => Promise<FileGuardState>;
  pauseFileGuard: () => Promise<FileGuardState>;
  stopFileGuard: () => Promise<FileGuardState>;
  listFileEvents: (filter?: FileEventsFilter) => Promise<{ rows: FileEventRecord[]; total: number }>;
  getSettings: () => Promise<ApplicationSettings>;
  updateSettings: (patch: Partial<ApplicationSettings>) => Promise<ApplicationSettings>;
  getDatabaseInfo: () => Promise<DatabaseInfo>;
  clearEventHistory: () => Promise<{ ok: boolean; clearedCount: number }>;
  onFileEvent: (cb: (event: FileEventRecord) => void) => () => void;
  onStatusChanged: (cb: (state: FileGuardState) => void) => () => void;
  getPhaseStatus: (module: "network" | "scanner" | "protection") => Promise<{ phase: number; status: "pending"; limitations: string[] }>;
}
