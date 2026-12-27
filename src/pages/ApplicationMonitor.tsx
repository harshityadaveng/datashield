import React, { useCallback, useEffect, useState } from "react";
import {
  Cpu,
  FolderOpen,
  Info,
  Network,
  RefreshCw,
  ShieldCheck,
  X,
} from "lucide-react";
import type {
  NetworkEventRecord,
  ProcessMonitorState,
  ProcessRecord,
} from "../../electron/types/shared";
import { getBridge } from "../services/ipcClient";
import { formatBytes, formatTimestamp, humanizeLabel } from "../utils/format";
import { Badge } from "../components/common/Badge";
import { EmptyState } from "../components/common/EmptyState";

interface ApplicationMonitorProps {
  globalSearch: string;
  onInvestigateProcess: (processName: string) => void;
}

export const ApplicationMonitor: React.FC<ApplicationMonitorProps> = ({
  globalSearch,
  onInvestigateProcess,
}) => {
  const [state, setState] = useState<ProcessMonitorState | null>(null);
  const [processes, setProcesses] = useState<ProcessRecord[]>([]);
  const [search, setSearch] = useState(globalSearch);
  const [filterMode, setFilterMode] = useState<"all" | "networked" | "unsigned" | "signed">("all");
  const [selected, setSelected] = useState<ProcessRecord | null>(null);
  const [selectedConns, setSelectedConns] = useState<NetworkEventRecord[]>([]);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  useEffect(() => {
    setSearch(globalSearch);
  }, [globalSearch]);

  const load = useCallback(async () => {
    const bridge = getBridge();
    const [st, res] = await Promise.all([
      bridge.getProcessMonitorState(),
      bridge.listProcesses({
        search: search.trim() || undefined,
        filterMode,
        limit: 250,
      }),
    ]);
    setState(st);
    setProcesses(res.rows);
  }, [search, filterMode]);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 6000);
    return () => window.clearInterval(id);
  }, [load]);

  const inspectProcess = async (proc: ProcessRecord) => {
    setSelected(proc);
    setActionMsg(null);
    const res = await getBridge().listNetworkEvents({
      search: proc.processName,
      limit: 50,
    });
    setSelectedConns(
      res.rows.filter((e) => e.pid === proc.pid || e.processName === proc.processName)
    );
  };

  const revealExecutable = async (exePath: string) => {
    const res = await getBridge().revealExecutableInFolder(exePath);
    if (!res.ok) {
      setActionMsg(res.error ?? "Could not open file location.");
    }
  };

  const trustBadge = (trust: ProcessRecord["trustAssessment"]) => {
    switch (trust) {
      case "system_core":
        return <Badge tone="primary">System Core</Badge>;
      case "signed_verified":
        return <Badge tone="success">Signed</Badge>;
      case "unsigned_observed":
        return <Badge tone="warning">Unsigned</Badge>;
      case "unverified":
        return <Badge tone="danger">Unverified</Badge>;
      default:
        return <Badge>Unknown</Badge>;
    }
  };

  return (
    <div className="space-y-5">
      {/* Honest notice */}
      <div className="flex items-start gap-3 rounded-xl border border-ds-primary/25 bg-ds-primary/10 px-4 py-3 text-xs text-[#C7D7FF]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-ds-primary" />
        <div>
          <strong className="font-semibold text-white">Application Monitor (Phase 4):</strong>{" "}
          Unsigned executables are <strong>not</strong> automatically classified as malware, and
          DataShield never terminates unfamiliar processes. Windows Authenticode publisher checks
          are cached per executable path on Windows 10/11.
        </div>
      </div>

      {/* Summary bar */}
      <div className="ds-card flex flex-wrap items-center justify-between gap-4 p-4">
        <div className="flex flex-wrap items-center gap-4 text-xs text-ds-muted">
          <Badge tone={state?.status === "running" ? "success" : "neutral"}>
            {humanizeLabel(state?.status ?? "stopped")}
          </Badge>
          <span>
            Running: <strong className="text-white">{state?.runningCount ?? 0}</strong>
          </span>
          <span>
            With sockets: <strong className="text-white">{state?.withConnectionsCount ?? 0}</strong>
          </span>
          <span>
            Signed: <strong className="text-white">{state?.signedCount ?? 0}</strong>
          </span>
          <span>
            Unsigned: <strong className="text-white">{state?.unsignedCount ?? 0}</strong>
          </span>
        </div>

        <button
          type="button"
          onClick={async () => {
            await getBridge().refreshProcessesNow();
            await load();
          }}
          className="inline-flex items-center gap-1.5 rounded-lg border border-ds-border bg-ds-surface px-3 py-1.5 text-xs font-medium text-white hover:bg-[#232d3d]"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh Now
        </button>
      </div>

      {/* Process details panel */}
      {selected ? (
        <div className="ds-card border-ds-primary/40 p-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <Cpu className="h-4 w-4 text-ds-primary" />
                <h3 className="text-sm font-semibold text-white">
                  {selected.processName}
                  <span className="ml-2 font-mono text-xs text-ds-muted">PID {selected.pid}</span>
                </h3>
                {trustBadge(selected.trustAssessment)}
              </div>
              <p className="mt-1 font-mono text-[11px] text-ds-muted">
                {selected.executablePath ?? "Executable path unavailable (insufficient OS permissions)"}
              </p>
              {actionMsg ? <p className="mt-1 text-xs text-ds-danger">{actionMsg}</p> : null}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {selected.executablePath ? (
                <button
                  type="button"
                  onClick={() => void revealExecutable(selected.executablePath!)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-ds-border bg-ds-surface px-2.5 py-1.5 text-[11px] font-medium text-white hover:bg-[#232d3d]"
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  Open Location
                </button>
              ) : null}
              <button
                type="button"
                onClick={() => onInvestigateProcess(selected.processName)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-ds-primary px-2.5 py-1.5 text-[11px] font-medium text-white hover:bg-[#355cd1]"
              >
                <Network className="h-3.5 w-3.5" />
                View in Network Guard
              </button>
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="flex h-7 w-7 items-center justify-center rounded-lg border border-ds-border text-ds-muted hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <div className="ds-surface space-y-1.5 p-3.5 text-xs">
              <div className="flex justify-between">
                <span className="text-ds-muted">Publisher</span>
                <span className="text-white">{selected.publisher ?? "Unavailable / Unsigned"}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-ds-muted">Memory (RSS)</span>
                <span className="font-mono text-white">{formatBytes(selected.memoryBytes)}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-ds-muted">CPU</span>
                <span className="font-mono text-white">
                  {selected.cpuPercent !== null ? `${selected.cpuPercent.toFixed(1)}%` : "Sampling…"}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-ds-muted">First observed</span>
                <span className="font-mono text-[11px] text-white">
                  {formatTimestamp(selected.firstSeen)}
                </span>
              </div>
            </div>

            <div className="ds-surface p-3.5 text-xs">
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-ds-muted">
                Associated Outbound Connections ({selectedConns.length})
              </h4>
              {selectedConns.length === 0 ? (
                <p className="mt-2 text-ds-muted">No outbound sockets recorded for this process.</p>
              ) : (
                <div className="mt-2 max-h-32 space-y-1 overflow-y-auto">
                  {selectedConns.map((c) => (
                    <div
                      key={c.id}
                      className="flex items-center justify-between rounded border border-ds-border/60 bg-ds-input/60 px-2.5 py-1 font-mono text-[11px]"
                    >
                      <span className="text-white">
                        {c.remoteIp}:{c.remotePort}
                      </span>
                      <span className="text-ds-muted">
                        {c.protocol} · {c.isLive ? "Live" : "Seen"}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      ) : null}

      {/* Process inventory table */}
      <div className="ds-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-white">Running Applications &amp; Processes</h2>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search name, PID, path…"
              className="ds-input h-8 w-48 px-2.5 text-xs"
            />
            <select
              value={filterMode}
              onChange={(e) =>
                setFilterMode(e.target.value as "all" | "networked" | "unsigned" | "signed")
              }
              className="ds-input h-8 px-2 text-xs"
            >
              <option value="all">All processes</option>
              <option value="networked">With network sockets</option>
              <option value="signed">Signed / System</option>
              <option value="unsigned">Unsigned observed</option>
            </select>
          </div>
        </div>

        <div className="mt-4 overflow-x-auto">
          {processes.length === 0 ? (
            <EmptyState
              icon={ShieldCheck}
              title="No matching running processes"
              description="Refresh or clear filters to inspect currently running applications."
            />
          ) : (
            <table className="w-full min-w-[860px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-ds-border text-[11px] uppercase tracking-wider text-ds-muted">
                  <th className="py-2 pr-3 font-medium">Process</th>
                  <th className="py-2 pr-3 font-medium">PID</th>
                  <th className="py-2 pr-3 font-medium">Publisher</th>
                  <th className="py-2 pr-3 font-medium">CPU</th>
                  <th className="py-2 pr-3 font-medium">Memory</th>
                  <th className="py-2 pr-3 font-medium">Sockets</th>
                  <th className="py-2 pr-3 font-medium">Trust</th>
                  <th className="py-2 font-medium">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-ds-border/60">
                {processes.map((p) => (
                  <tr key={p.pid} className="hover:bg-ds-surface/35">
                    <td className="max-w-[260px] py-2.5 pr-3">
                      <div className="truncate font-medium text-white">{p.processName}</div>
                      <div
                        className="truncate font-mono text-[10px] text-ds-muted"
                        title={p.executablePath ?? "Path unavailable"}
                      >
                        {p.executablePath ?? "Path unavailable"}
                      </div>
                    </td>
                    <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-ds-muted">
                      {p.pid}
                    </td>
                    <td className="max-w-[160px] truncate py-2.5 pr-3 text-ds-muted">
                      {p.publisher ?? "—"}
                    </td>
                    <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-ds-muted">
                      {p.cpuPercent !== null ? `${p.cpuPercent.toFixed(1)}%` : "—"}
                    </td>
                    <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-ds-muted">
                      {formatBytes(p.memoryBytes)}
                    </td>
                    <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-white">
                      {p.connectionCount > 0 ? (
                        <Badge tone="primary">{p.connectionCount}</Badge>
                      ) : (
                        <span className="text-ds-muted">0</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap py-2.5 pr-3">{trustBadge(p.trustAssessment)}</td>
                    <td className="whitespace-nowrap py-2.5">
                      <button
                        type="button"
                        onClick={() => void inspectProcess(p)}
                        className="rounded-lg border border-ds-border bg-ds-surface px-2.5 py-1 text-[11px] font-medium text-white hover:border-ds-primary/60"
                      >
                        Details
                      </button>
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
