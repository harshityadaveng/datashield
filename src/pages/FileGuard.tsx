import React, { useCallback, useEffect, useState } from "react";
import {
  FolderPlus,
  Info,
  PauseCircle,
  PlayCircle,
  RefreshCw,
  Square,
  Trash2,
  X,
} from "lucide-react";
import type {
  ExcludedFolder,
  FileEventRecord,
  FileEventType,
  FileGuardState,
  ProtectedFolder,
  Severity,
} from "../../electron/types/shared";
import { getBridge } from "../services/ipcClient";
import { formatBytes, formatTimestamp, humanizeLabel, truncateHash } from "../utils/format";
import { Badge, EvidenceBadge, SeverityBadge } from "../components/common/Badge";
import { EmptyState } from "../components/common/EmptyState";

interface FileGuardProps {
  folders: ProtectedFolder[];
  exclusions: ExcludedFolder[];
  state: FileGuardState;
  liveEvents: FileEventRecord[];
  globalSearch: string;
  onRefresh: () => void;
}

export const FileGuard: React.FC<FileGuardProps> = ({
  folders,
  exclusions,
  state,
  liveEvents,
  globalSearch,
  onRefresh,
}) => {
  const [manualPath, setManualPath] = useState("");
  const [label, setLabel] = useState("");
  const [sensitivity, setSensitivity] = useState<"standard" | "high">("standard");
  const [recursive, setRecursive] = useState(true);
  const [folderMsg, setFolderMsg] = useState<{ tone: "ok" | "err"; text: string } | null>(null);

  const [newExclusion, setNewExclusion] = useState("");
  const [newExclusionReason, setNewExclusionReason] = useState("");
  const [exclusionMsg, setExclusionMsg] = useState<string | null>(null);

  const [events, setEvents] = useState<FileEventRecord[]>([]);
  const [totalEvents, setTotalEvents] = useState(0);
  const [search, setSearch] = useState(globalSearch);
  const [eventTypeFilter, setEventTypeFilter] = useState<FileEventType | "all">("all");
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");

  useEffect(() => {
    setSearch(globalSearch);
  }, [globalSearch]);

  const loadEvents = useCallback(async () => {
    const res = await getBridge().listFileEvents({
      search: search.trim() || undefined,
      eventType: eventTypeFilter,
      severity: severityFilter,
      limit: 120,
      offset: 0,
    });
    setEvents(res.rows);
    setTotalEvents(res.total);
  }, [search, eventTypeFilter, severityFilter]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents, liveEvents.length]);

  const handlePickFolder = async () => {
    const picked = await getBridge().pickFolder();
    if (picked) {
      setManualPath(picked);
      setFolderMsg(null);
    }
  };

  const handleAddFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!manualPath.trim()) {
      setFolderMsg({ tone: "err", text: "Choose or enter an absolute directory path." });
      return;
    }
    const res = await getBridge().addProtectedFolder({
      path: manualPath.trim(),
      label: label.trim() || undefined,
      recursive,
      sensitivity,
    });
    if (!res.ok) {
      setFolderMsg({ tone: "err", text: res.error ?? "Could not add folder." });
      return;
    }
    setManualPath("");
    setLabel("");
    setFolderMsg({ tone: "ok", text: `Added ${res.folder?.label ?? "folder"} to File Guard.` });
    onRefresh();
    void loadEvents();
  };

  const handleAddExclusion = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newExclusion.trim()) return;
    const res = await getBridge().addExcludedFolder({
      pattern: newExclusion.trim(),
      reason: newExclusionReason.trim() || undefined,
    });
    if (!res.ok) {
      setExclusionMsg(res.error ?? "Failed to add exclusion.");
      return;
    }
    setNewExclusion("");
    setNewExclusionReason("");
    setExclusionMsg(null);
    onRefresh();
  };

  const handleControl = async (action: "start" | "pause" | "stop") => {
    const bridge = getBridge();
    if (action === "start") await bridge.startFileGuard();
    else if (action === "pause") await bridge.pauseFileGuard();
    else await bridge.stopFileGuard();
    onRefresh();
  };

  return (
    <div className="space-y-5">
      {/* Honest monitoring limitation notice */}
      <div className="flex items-start gap-3 rounded-xl border border-ds-primary/25 bg-ds-primary/10 px-4 py-3 text-xs text-[#C7D7FF]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-ds-primary" />
        <div>
          <strong className="font-semibold text-white">Basic Filesystem Monitoring (Phase 1):</strong>{" "}
          File Guard uses native <code className="font-mono text-[11px]">fs.watch</code> to detect
          creations, modifications, renames, extension changes, deletions, and large changes. It
          does <strong>not</strong> detect every file read/copy operation or identify the calling
          process PID — optional Windows Security Event Log auditing (Event ID 4663) is scheduled
          for Phase 2.
        </div>
      </div>

      {/* Controls bar */}
      <div className="ds-card flex flex-wrap items-center justify-between gap-4 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <Badge
            tone={
              state.status === "running"
                ? "success"
                : state.status === "paused"
                  ? "warning"
                  : state.status === "error"
                    ? "danger"
                    : "neutral"
            }
          >
            {humanizeLabel(state.status)}
          </Badge>
          <span className="text-xs text-ds-muted">
            Active watchers: <strong className="text-white">{state.activeWatchers}</strong> /{" "}
            {state.watchedCount}
          </span>
          <span className="text-xs text-ds-muted">
            Processed: <strong className="text-white">{state.eventsProcessed}</strong>
          </span>
          <span className="text-xs text-ds-muted">
            Queue: <strong className="text-white">{state.queueDepth}</strong> · Dropped:{" "}
            <strong className="text-white">{state.droppedEvents}</strong>
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => handleControl("start")}
            disabled={state.status === "running"}
            className="inline-flex items-center gap-1.5 rounded-lg bg-ds-primary px-3 py-1.5 text-xs font-medium text-white hover:bg-[#355cd1] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <PlayCircle className="h-3.5 w-3.5" />
            Start
          </button>
          <button
            type="button"
            onClick={() => handleControl("pause")}
            disabled={state.status !== "running"}
            className="inline-flex items-center gap-1.5 rounded-lg border border-ds-border bg-ds-surface px-3 py-1.5 text-xs font-medium text-white hover:bg-[#232d3d] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <PauseCircle className="h-3.5 w-3.5 text-ds-warning" />
            Pause
          </button>
          <button
            type="button"
            onClick={() => handleControl("stop")}
            disabled={state.status === "stopped"}
            className="inline-flex items-center gap-1.5 rounded-lg border border-ds-border bg-ds-surface px-3 py-1.5 text-xs font-medium text-white hover:bg-[#232d3d] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <Square className="h-3 w-3 text-ds-danger" />
            Stop
          </button>
        </div>
      </div>

      {/* Add & list protected folders + exclusions */}
      <div className="grid gap-5 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <div className="ds-card p-5">
            <h2 className="text-sm font-semibold text-white">Protected Folders</h2>
            <p className="mt-0.5 text-xs text-ds-muted">
              Select local directories to watch. Exclusions and sensitivity levels are stored in SQLite.
            </p>

            <form onSubmit={handleAddFolder} className="mt-4 space-y-3">
              <div className="flex flex-wrap gap-2">
                <input
                  type="text"
                  value={manualPath}
                  onChange={(e) => setManualPath(e.target.value)}
                  placeholder="C:\Users\You\Documents or /home/user/folder"
                  className="ds-input h-9 min-w-[240px] flex-1 px-3 font-mono text-xs"
                />
                <button
                  type="button"
                  onClick={handlePickFolder}
                  className="rounded-lg border border-ds-border bg-ds-surface px-3 py-2 text-xs font-medium text-white hover:bg-[#232d3d]"
                >
                  Browse…
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <input
                  type="text"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="Label (optional)"
                  className="ds-input h-8 w-44 px-2.5 text-xs"
                />
                <select
                  value={sensitivity}
                  onChange={(e) => setSensitivity(e.target.value as "standard" | "high")}
                  className="ds-input h-8 px-2.5 text-xs"
                >
                  <option value="standard">Standard sensitivity</option>
                  <option value="high">High sensitivity</option>
                </select>
                <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-ds-muted">
                  <input
                    type="checkbox"
                    checked={recursive}
                    onChange={(e) => setRecursive(e.target.checked)}
                    className="rounded border-ds-border bg-ds-input accent-ds-primary"
                  />
                  Recursive
                </label>
                <button
                  type="submit"
                  className="ml-auto inline-flex items-center gap-1.5 rounded-lg bg-ds-primary px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#355cd1]"
                >
                  <FolderPlus className="h-3.5 w-3.5" />
                  Add Folder
                </button>
              </div>
              {folderMsg ? (
                <p
                  className={`text-xs ${
                    folderMsg.tone === "ok" ? "text-ds-success" : "text-ds-danger"
                  }`}
                >
                  {folderMsg.text}
                </p>
              ) : null}
            </form>

            <div className="mt-4 space-y-2">
              {folders.length === 0 ? (
                <EmptyState
                  icon={FolderPlus}
                  title="No protected folders configured"
                  description="Add a Documents, Desktop, or project folder above to start observing real file changes."
                />
              ) : (
                folders.map((folder) => (
                  <div
                    key={folder.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-ds-border bg-ds-surface/40 px-3.5 py-2.5"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-white">{folder.label}</span>
                        <Badge
                          tone={
                            folder.status === "watching"
                              ? "success"
                              : folder.status === "missing" || folder.status === "error"
                                ? "danger"
                                : "neutral"
                          }
                        >
                          {humanizeLabel(folder.status)}
                        </Badge>
                        {folder.sensitivity === "high" ? (
                          <Badge tone="warning">High Sensitivity</Badge>
                        ) : null}
                        {folder.recursive ? <Badge>Recursive</Badge> : null}
                      </div>
                      <p className="mt-1 truncate font-mono text-[11px] text-ds-muted">
                        {folder.path}
                      </p>
                      {folder.lastError ? (
                        <p className="mt-1 text-[11px] text-ds-danger">{folder.lastError}</p>
                      ) : null}
                    </div>

                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={async () => {
                          await getBridge().toggleProtectedFolder(folder.id, !folder.enabled);
                          onRefresh();
                        }}
                        className="rounded-lg border border-ds-border bg-ds-input px-2.5 py-1 text-[11px] text-white hover:bg-ds-surface"
                      >
                        {folder.enabled ? "Disable" : "Enable"}
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          await getBridge().removeProtectedFolder(folder.id);
                          onRefresh();
                        }}
                        title="Remove folder"
                        className="flex h-7 w-7 items-center justify-center rounded-lg border border-ds-border text-ds-muted hover:border-ds-danger/50 hover:text-ds-danger"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Excluded directories */}
        <div className="ds-card p-5">
          <h2 className="text-sm font-semibold text-white">Excluded Patterns</h2>
          <p className="mt-0.5 text-xs text-ds-muted">
            Ignore noisy cache or build directories across watched paths.
          </p>

          <form onSubmit={handleAddExclusion} className="mt-4 space-y-2">
            <input
              type="text"
              value={newExclusion}
              onChange={(e) => setNewExclusion(e.target.value)}
              placeholder="e.g. dist, .cache, temp"
              className="ds-input h-8 w-full px-2.5 font-mono text-xs"
            />
            <div className="flex gap-2">
              <input
                type="text"
                value={newExclusionReason}
                onChange={(e) => setNewExclusionReason(e.target.value)}
                placeholder="Reason (optional)"
                className="ds-input h-8 flex-1 px-2.5 text-xs"
              />
              <button
                type="submit"
                className="rounded-lg border border-ds-border bg-ds-surface px-3 py-1 text-xs font-medium text-white hover:bg-[#232d3d]"
              >
                Add
              </button>
            </div>
            {exclusionMsg ? <p className="text-xs text-ds-danger">{exclusionMsg}</p> : null}
          </form>

          <div className="mt-4 space-y-2">
            {exclusions.map((ex) => (
              <div
                key={ex.id}
                className="flex items-center justify-between gap-2 rounded-lg border border-ds-border/70 bg-ds-surface/35 px-3 py-2"
              >
                <div className="min-w-0">
                  <div className="truncate font-mono text-xs text-white">{ex.pattern}</div>
                  {ex.reason ? (
                    <div className="truncate text-[10px] text-ds-muted">{ex.reason}</div>
                  ) : null}
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    await getBridge().removeExcludedFolder(ex.id);
                    onRefresh();
                  }}
                  className="text-ds-muted hover:text-ds-danger"
                  title="Remove exclusion"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Live Event Table */}
      <div className="ds-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">File Event History</h2>
            <p className="text-xs text-ds-muted">
              Showing {events.length} of {totalEvents} locally recorded events
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter path or detail…"
              className="ds-input h-8 w-44 px-2.5 text-xs"
            />
            <select
              value={eventTypeFilter}
              onChange={(e) => setEventTypeFilter(e.target.value as FileEventType | "all")}
              className="ds-input h-8 px-2 text-xs"
            >
              <option value="all">All types</option>
              <option value="created">Created</option>
              <option value="modified">Modified</option>
              <option value="deleted">Deleted</option>
              <option value="renamed">Renamed</option>
              <option value="extension_changed">Extension Changed</option>
              <option value="large_change">Large Change</option>
              <option value="watcher_error">Watcher Error</option>
              <option value="watcher_recovered">Watcher Recovered</option>
            </select>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as Severity | "all")}
              className="ds-input h-8 px-2 text-xs"
            >
              <option value="all">All severities</option>
              <option value="info">Info</option>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
            <button
              type="button"
              onClick={() => void loadEvents()}
              className="flex h-8 w-8 items-center justify-center rounded-lg border border-ds-border bg-ds-surface text-ds-muted hover:text-white"
              title="Refresh events"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <div className="mt-4 overflow-x-auto">
          {events.length === 0 ? (
            <EmptyState
              icon={Info}
              title="No matching file events"
              description="Once File Guard is running with a protected folder, real creates, edits, renames, extension changes, and deletes appear here immediately."
            />
          ) : (
            <table className="w-full min-w-[820px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-ds-border text-[11px] uppercase tracking-wider text-ds-muted">
                  <th className="py-2 pr-3 font-medium">Time</th>
                  <th className="py-2 pr-3 font-medium">Type</th>
                  <th className="py-2 pr-3 font-medium">File</th>
                  <th className="py-2 pr-3 font-medium">Size</th>
                  <th className="py-2 pr-3 font-medium">SHA-256</th>
                  <th className="py-2 pr-3 font-medium">Severity</th>
                  <th className="py-2 font-medium">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-ds-border/60">
                {events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-ds-surface/35">
                    <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-[11px] text-ds-muted">
                      {formatTimestamp(ev.timestamp)}
                    </td>
                    <td className="whitespace-nowrap py-2.5 pr-3">
                      <Badge>{humanizeLabel(ev.eventType)}</Badge>
                    </td>
                    <td className="max-w-[300px] py-2.5 pr-3">
                      <div className="truncate font-medium text-white" title={ev.filePath}>
                        {ev.fileName}
                      </div>
                      <div className="truncate text-[10px] text-ds-muted" title={ev.details ?? ev.filePath}>
                        {ev.details ?? ev.filePath}
                      </div>
                    </td>
                    <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-[11px] text-ds-muted">
                      {formatBytes(ev.fileSize)}
                    </td>
                    <td
                      className="whitespace-nowrap py-2.5 pr-3 font-mono text-[11px] text-ds-muted"
                      title={ev.sha256 ?? "Hashing skipped or unavailable"}
                    >
                      {truncateHash(ev.sha256)}
                    </td>
                    <td className="whitespace-nowrap py-2.5 pr-3">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="whitespace-nowrap py-2.5">
                      <EvidenceBadge label={ev.evidenceLabel} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
};
