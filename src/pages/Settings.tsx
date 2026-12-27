import React, { useEffect, useState } from "react";
import { Database, Lock, Save, Trash2 } from "lucide-react";
import type { ApplicationSettings, DatabaseInfo } from "../../electron/types/shared";
import { getBridge } from "../services/ipcClient";
import { formatBytes } from "../utils/format";
import { Badge } from "../components/common/Badge";
import { SoftwareUpdateCard } from "../components/settings/SoftwareUpdateCard";

interface SettingsProps {
  settings: ApplicationSettings;
  dbInfo: DatabaseInfo | null;
  appVersion: string;
  onRefresh: () => void;
}

export const Settings: React.FC<SettingsProps> = ({
  settings,
  dbInfo,
  appVersion,
  onRefresh,
}) => {
  const [form, setForm] = useState<ApplicationSettings>(settings);
  const [extText, setExtText] = useState(settings.watchedExtensions.join(", "));
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [clearing, setClearing] = useState(false);

  useEffect(() => {
    setForm(settings);
    setExtText(settings.watchedExtensions.join(", "));
  }, [settings]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsedExts = extText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    await getBridge().updateSettings({
      minimizeToTray: form.minimizeToTray,
      startMinimized: form.startMinimized,
      launchAtStartup: form.launchAtStartup,
      notificationsEnabled: form.notificationsEnabled,
      fileMonitorEnabled: form.fileMonitorEnabled,
      hashEnabled: form.hashEnabled,
      maxHashSizeMb: Number(form.maxHashSizeMb),
      largeChangeMb: Number(form.largeChangeMb),
      debounceMs: Number(form.debounceMs),
      watchedExtensions: parsedExts,
      retentionDays: Number(form.retentionDays),
      localOnlyMode: true,
      networkMonitorEnabled: form.networkMonitorEnabled,
      networkPollMs: Number(form.networkPollMs),
      processMonitorEnabled: form.processMonitorEnabled,
      processPollMs: Number(form.processPollMs),
      alertOnNewAppConnection: form.alertOnNewAppConnection,
      repeatedConnThreshold: Number(form.repeatedConnThreshold),
    });
    setStatusMsg("Settings saved locally to SQLite.");
    onRefresh();
  };

  const handleClearHistory = async () => {
    setClearing(true);
    try {
      const res = await getBridge().clearEventHistory();
      setStatusMsg(`Cleared ${res.clearedCount} event record(s). Protected folders were preserved.`);
      onRefresh();
    } finally {
      setClearing(false);
    }
  };

  return (
    <div className="space-y-5">
      <SoftwareUpdateCard appVersion={appVersion} />

      <form onSubmit={handleSave} className="grid gap-5 xl:grid-cols-2">
        {/* General & Monitoring */}
        <div className="ds-card space-y-4 p-5">
          <h2 className="text-sm font-semibold text-white">General &amp; File Monitoring</h2>

          <label className="flex items-center justify-between gap-4 text-xs">
            <div>
              <div className="font-medium text-white">Auto-start File Guard on launch</div>
              <div className="text-ds-muted">Begin watching configured folders at startup</div>
            </div>
            <input
              type="checkbox"
              checked={form.fileMonitorEnabled}
              onChange={(e) => setForm({ ...form, fileMonitorEnabled: e.target.checked })}
              className="h-4 w-4 accent-ds-primary"
            />
          </label>

          <label className="flex items-center justify-between gap-4 text-xs">
            <div>
              <div className="font-medium text-white">Minimize to system tray</div>
              <div className="text-ds-muted">Keep monitoring active when window is closed</div>
            </div>
            <input
              type="checkbox"
              checked={form.minimizeToTray}
              onChange={(e) => setForm({ ...form, minimizeToTray: e.target.checked })}
              className="h-4 w-4 accent-ds-primary"
            />
          </label>

          <label className="flex items-center justify-between gap-4 text-xs">
            <div>
              <div className="font-medium text-white">Desktop notifications</div>
              <div className="text-ds-muted">Deduplicated alerts for medium/high file events</div>
            </div>
            <input
              type="checkbox"
              checked={form.notificationsEnabled}
              onChange={(e) => setForm({ ...form, notificationsEnabled: e.target.checked })}
              className="h-4 w-4 accent-ds-primary"
            />
          </label>

          <label className="flex items-center justify-between gap-4 text-xs">
            <div>
              <div className="font-medium text-white">Selective SHA-256 hashing</div>
              <div className="text-ds-muted">Compute hashes only for files under the size limit</div>
            </div>
            <input
              type="checkbox"
              checked={form.hashEnabled}
              onChange={(e) => setForm({ ...form, hashEnabled: e.target.checked })}
              className="h-4 w-4 accent-ds-primary"
            />
          </label>

          <div className="grid grid-cols-3 gap-3 pt-1">
            <div>
              <label className="mb-1 block text-[11px] text-ds-muted">Max hash (MB)</label>
              <input
                type="number"
                min={1}
                max={500}
                value={form.maxHashSizeMb}
                onChange={(e) => setForm({ ...form, maxHashSizeMb: Number(e.target.value) })}
                className="ds-input h-8 w-full px-2.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-ds-muted">Large delta (MB)</label>
              <input
                type="number"
                min={1}
                max={2048}
                value={form.largeChangeMb}
                onChange={(e) => setForm({ ...form, largeChangeMb: Number(e.target.value) })}
                className="ds-input h-8 w-full px-2.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-ds-muted">Debounce (ms)</label>
              <input
                type="number"
                min={80}
                max={2000}
                value={form.debounceMs}
                onChange={(e) => setForm({ ...form, debounceMs: Number(e.target.value) })}
                className="ds-input h-8 w-full px-2.5 text-xs"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-[11px] text-ds-muted">
              Watched extensions filter (comma-separated, leave blank for all files)
            </label>
            <input
              type="text"
              value={extText}
              onChange={(e) => setExtText(e.target.value)}
              placeholder=".env, .json, .docx, .pdf"
              className="ds-input h-8 w-full px-2.5 font-mono text-xs"
            />
          </div>

          <div className="border-t border-ds-border/70 pt-3">
            <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-ds-muted">
              Network Guard &amp; Application Monitor
            </h3>
            <div className="space-y-3">
              <label className="flex items-center justify-between gap-4 text-xs">
                <div>
                  <div className="font-medium text-white">Auto-start Network Guard</div>
                  <div className="text-ds-muted">Monitor outbound TCP/UDP sockets on launch</div>
                </div>
                <input
                  type="checkbox"
                  checked={form.networkMonitorEnabled}
                  onChange={(e) => setForm({ ...form, networkMonitorEnabled: e.target.checked })}
                  className="h-4 w-4 accent-ds-primary"
                />
              </label>

              <label className="flex items-center justify-between gap-4 text-xs">
                <div>
                  <div className="font-medium text-white">Auto-start Application Monitor</div>
                  <div className="text-ds-muted">Inspect running processes and cached signatures</div>
                </div>
                <input
                  type="checkbox"
                  checked={form.processMonitorEnabled}
                  onChange={(e) => setForm({ ...form, processMonitorEnabled: e.target.checked })}
                  className="h-4 w-4 accent-ds-primary"
                />
              </label>

              <label className="flex items-center justify-between gap-4 text-xs">
                <div>
                  <div className="font-medium text-white">Alert on new outbound app</div>
                  <div className="text-ds-muted">Log first-seen external connection per process</div>
                </div>
                <input
                  type="checkbox"
                  checked={form.alertOnNewAppConnection}
                  onChange={(e) => setForm({ ...form, alertOnNewAppConnection: e.target.checked })}
                  className="h-4 w-4 accent-ds-primary"
                />
              </label>

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="mb-1 block text-[11px] text-ds-muted">Net poll (ms)</label>
                  <input
                    type="number"
                    min={2000}
                    max={60000}
                    value={form.networkPollMs}
                    onChange={(e) => setForm({ ...form, networkPollMs: Number(e.target.value) })}
                    className="ds-input h-8 w-full px-2.5 text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-ds-muted">Proc poll (ms)</label>
                  <input
                    type="number"
                    min={3000}
                    max={60000}
                    value={form.processPollMs}
                    onChange={(e) => setForm({ ...form, processPollMs: Number(e.target.value) })}
                    className="ds-input h-8 w-full px-2.5 text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-ds-muted">Burst threshold</label>
                  <input
                    type="number"
                    min={3}
                    max={200}
                    value={form.repeatedConnThreshold}
                    onChange={(e) => setForm({ ...form, repeatedConnThreshold: Number(e.target.value) })}
                    className="ds-input h-8 w-full px-2.5 text-xs"
                  />
                </div>
              </div>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-[11px] text-ds-muted">Event retention (days)</label>
            <input
              type="number"
              min={1}
              max={3650}
              value={form.retentionDays}
              onChange={(e) => setForm({ ...form, retentionDays: Number(e.target.value) })}
              className="ds-input h-8 w-36 px-2.5 text-xs"
            />
          </div>

          <div className="flex items-center justify-between pt-2">
            {statusMsg ? <span className="text-xs text-ds-success">{statusMsg}</span> : <span />}
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 rounded-lg bg-ds-primary px-4 py-2 text-xs font-medium text-white hover:bg-[#355cd1]"
            >
              <Save className="h-3.5 w-3.5" />
              Save Settings
            </button>
          </div>
        </div>

        {/* Privacy & SQLite Status */}
        <div className="space-y-5">
          <div className="ds-card p-5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Lock className="h-4 w-4 text-ds-success" />
                <h2 className="text-sm font-semibold text-white">Local Privacy Guarantee</h2>
              </div>
              <Badge tone="success">LOCAL ONLY — ENABLED</Badge>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-ds-muted">
              DataShield runs with a strict <code className="font-mono">connect-src &apos;none&apos;</code>{" "}
              Content Security Policy in production. No telemetry, analytics, breach lookups, or
              file uploads ever occur.
            </p>
            <p className="mt-2 text-[11px] text-ds-muted">
              Stored locally: protected folder paths, exclusion patterns, settings, file event
              metadata (name, path, timestamp, size, optional SHA-256), and audit records.
            </p>
          </div>

          <div className="ds-card p-5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Database className="h-4 w-4 text-ds-primary" />
                <h2 className="text-sm font-semibold text-white">Local SQLite Database</h2>
              </div>
              <Badge tone={dbInfo?.integrity === "ok" ? "success" : "warning"}>
                Integrity: {dbInfo?.integrity ?? "—"}
              </Badge>
            </div>

            {dbInfo ? (
              <div className="mt-3 space-y-2 text-xs">
                <div className="rounded-lg border border-ds-border bg-ds-surface/40 px-3 py-2 font-mono text-[11px] text-ds-muted">
                  {dbInfo.dbPath}
                </div>
                <div className="flex justify-between text-ds-muted">
                  <span>Database size</span>
                  <span className="font-mono text-white">{formatBytes(dbInfo.sizeBytes)}</span>
                </div>
                <div className="flex justify-between text-ds-muted">
                  <span>Schema version</span>
                  <span className="font-mono text-white">v{dbInfo.schemaVersion}</span>
                </div>
                <div className="flex justify-between text-ds-muted">
                  <span>App version</span>
                  <span className="font-mono text-white">v{appVersion}</span>
                </div>

                <div className="grid grid-cols-2 gap-1.5 pt-2">
                  {Object.entries(dbInfo.tableCounts).map(([table, count]) => (
                    <div
                      key={table}
                      className="flex items-center justify-between rounded border border-ds-border/60 bg-ds-input/60 px-2.5 py-1 text-[11px]"
                    >
                      <span className="truncate text-ds-muted">{table}</span>
                      <span className="font-mono text-white">{count}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            <div className="mt-4 flex justify-end">
              <button
                type="button"
                onClick={handleClearHistory}
                disabled={clearing}
                className="inline-flex items-center gap-1.5 rounded-lg border border-ds-danger/40 bg-ds-danger/10 px-3 py-1.5 text-xs font-medium text-ds-danger hover:bg-ds-danger/20 disabled:opacity-50"
              >
                <Trash2 className="h-3.5 w-3.5" />
                {clearing ? "Clearing…" : "Clear Event History"}
              </button>
            </div>
          </div>
        </div>
      </form>
    </div>
  );
};
