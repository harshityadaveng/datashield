import React, { useCallback, useEffect, useState } from "react";
import {
  Info,
  Network,
  PauseCircle,
  PlayCircle,
  Plus,
  RefreshCw,
  Search,
  Shield,
  Square,
  Trash2,
  X,
} from "lucide-react";
import type {
  DestinationIntelRecord,
  DestinationInvestigation,
  IpScope,
  NetworkEventRecord,
  NetworkMonitorState,
  NetworkRule,
  NetworkRuleTargetType,
  NetworkRuleType,
  Severity,
} from "../../electron/types/shared";
import { getBridge } from "../services/ipcClient";
import { formatDuration, formatTimestamp, humanizeLabel } from "../utils/format";
import { Badge, EvidenceBadge, SeverityBadge } from "../components/common/Badge";
import { EmptyState } from "../components/common/EmptyState";

interface NetworkGuardProps {
  globalSearch: string;
  initialFilter?: string;
  onRefreshDashboard: () => void;
}

export const NetworkGuard: React.FC<NetworkGuardProps> = ({
  globalSearch,
  initialFilter,
  onRefreshDashboard,
}) => {
  const [tab, setTab] = useState<"connections" | "destinations" | "rules">("connections");
  const [state, setState] = useState<NetworkMonitorState | null>(null);
  const [events, setEvents] = useState<NetworkEventRecord[]>([]);
  const [destinations, setDestinations] = useState<DestinationIntelRecord[]>([]);
  const [rules, setRules] = useState<NetworkRule[]>([]);
  const [investigation, setInvestigation] = useState<DestinationInvestigation | null>(null);

  const [search, setSearch] = useState(initialFilter || globalSearch);
  const [protocol, setProtocol] = useState<"all" | "TCP" | "UDP">("all");
  const [ipScope, setIpScope] = useState<"all" | IpScope>("all");
  const [severity, setSeverity] = useState<"all" | Severity>("all");
  const [liveOnly, setLiveOnly] = useState(false);

  const [ruleType, setRuleType] = useState<NetworkRuleType>("allow");
  const [targetType, setTargetType] = useState<NetworkRuleTargetType>("ip");
  const [targetValue, setTargetValue] = useState("");
  const [ruleReason, setRuleReason] = useState("");
  const [ruleMsg, setRuleMsg] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    if (initialFilter) setSearch(initialFilter);
  }, [initialFilter]);

  useEffect(() => {
    if (!initialFilter) setSearch(globalSearch);
  }, [globalSearch, initialFilter]);

  const loadAll = useCallback(async () => {
    const bridge = getBridge();
    const [st, evRes, dests, rlist] = await Promise.all([
      bridge.getNetworkMonitorState(),
      bridge.listNetworkEvents({
        search: search.trim() || undefined,
        protocol,
        ipScope,
        severity,
        liveOnly,
        limit: 200,
      }),
      bridge.listDestinations(150),
      bridge.listNetworkRules(),
    ]);
    setState(st);
    setEvents(evRes.rows);
    setDestinations(dests);
    setRules(rlist);
  }, [search, protocol, ipScope, severity, liveOnly]);

  useEffect(() => {
    void loadAll();
    const bridge = getBridge();
    const unsub = bridge.onNetworkUpdated((st) => {
      setState(st);
      void loadAll();
    });
    return unsub;
  }, [loadAll]);

  const handleControl = async (action: "start" | "pause" | "stop" | "refresh") => {
    const bridge = getBridge();
    if (action === "start") await bridge.startNetworkMonitor();
    else if (action === "pause") await bridge.pauseNetworkMonitor();
    else if (action === "stop") await bridge.stopNetworkMonitor();
    else await bridge.refreshNetworkNow();
    await loadAll();
    onRefreshDashboard();
  };

  const handleInvestigate = async (remoteIp: string, remotePort: number, proto: "TCP" | "UDP") => {
    const detail = await getBridge().investigateDestination({ remoteIp, remotePort, protocol: proto });
    setInvestigation(detail);
  };

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetValue.trim()) {
      setRuleMsg({ ok: false, text: "Enter an IP address, process name, or port number." });
      return;
    }
    const res = await getBridge().addNetworkRule({
      ruleType,
      targetType,
      targetValue: targetValue.trim(),
      reason: ruleReason.trim() || undefined,
    });
    if (!res.ok) {
      setRuleMsg({ ok: false, text: res.error ?? "Could not add rule." });
      return;
    }
    setTargetValue("");
    setRuleReason("");
    setRuleMsg({ ok: true, text: `Added ${ruleType.toUpperCase()} monitoring rule.` });
    await loadAll();
  };

  const quickRule = async (rt: NetworkRuleType, tt: NetworkRuleTargetType, val: string, reason: string) => {
    const res = await getBridge().addNetworkRule({ ruleType: rt, targetType: tt, targetValue: val, reason });
    setRuleMsg({ ok: res.ok, text: res.ok ? `Added ${rt} rule for ${val}` : res.error ?? "Failed" });
    await loadAll();
    if (investigation) {
      await handleInvestigate(
        investigation.destination.remoteIp,
        investigation.destination.remotePort,
        investigation.destination.protocol
      );
    }
  };

  return (
    <div className="space-y-5">
      {/* Honest monitoring limitation notice */}
      <div className="flex items-start gap-3 rounded-xl border border-ds-primary/25 bg-ds-primary/10 px-4 py-3 text-xs text-[#C7D7FF]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-ds-primary" />
        <div>
          <strong className="font-semibold text-white">Local-Only Outbound Monitoring (Phase 4):</strong>{" "}
          A TCP/UDP socket does <strong>not</strong> prove data was uploaded or reveal encrypted HTTPS
          contents. No external DNS, WHOIS, or geolocation lookups are sent. Allowlist/blocklist
          rules here flag alerts locally — explicit Windows Firewall blocking arrives in Phase 6.
        </div>
      </div>

      {/* Controls & live state bar */}
      <div className="ds-card flex flex-wrap items-center justify-between gap-4 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <Badge
            tone={
              state?.status === "running"
                ? "success"
                : state?.status === "paused"
                  ? "warning"
                  : state?.status === "error"
                    ? "danger"
                    : "neutral"
            }
          >
            {humanizeLabel(state?.status ?? "stopped")}
          </Badge>
          <span className="text-xs text-ds-muted">
            Active sockets: <strong className="text-white">{state?.activeConnections ?? 0}</strong>
          </span>
          <span className="text-xs text-ds-muted">
            Destinations: <strong className="text-white">{state?.trackedDestinations ?? 0}</strong>
          </span>
          <span className="text-xs text-ds-muted">
            Known apps: <strong className="text-white">{state?.knownAppsCount ?? 0}</strong>
          </span>
          <span className="text-xs text-ds-muted">
            Alerts: <strong className="text-white">{state?.alertsGenerated ?? 0}</strong>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void handleControl("refresh")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-ds-border bg-ds-surface px-3 py-1.5 text-xs font-medium text-white hover:bg-[#232d3d]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Poll Now
          </button>
          <button
            type="button"
            onClick={() => void handleControl("start")}
            disabled={state?.status === "running"}
            className="inline-flex items-center gap-1.5 rounded-lg bg-ds-primary px-3 py-1.5 text-xs font-medium text-white hover:bg-[#355cd1] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <PlayCircle className="h-3.5 w-3.5" />
            Start
          </button>
          <button
            type="button"
            onClick={() => void handleControl("pause")}
            disabled={state?.status !== "running"}
            className="inline-flex items-center gap-1.5 rounded-lg border border-ds-border bg-ds-surface px-3 py-1.5 text-xs font-medium text-white hover:bg-[#232d3d] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <PauseCircle className="h-3.5 w-3.5 text-ds-warning" />
            Pause
          </button>
          <button
            type="button"
            onClick={() => void handleControl("stop")}
            disabled={state?.status === "stopped"}
            className="inline-flex items-center gap-1.5 rounded-lg border border-ds-border bg-ds-surface px-3 py-1.5 text-xs font-medium text-white hover:bg-[#232d3d] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <Square className="h-3 w-3 text-ds-danger" />
            Stop
          </button>
        </div>
      </div>

      {/* Sub-navigation tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-lg border border-ds-border bg-ds-card p-1">
          {(
            [
              { id: "connections", label: `Connections (${events.length})` },
              { id: "destinations", label: `Destinations (${destinations.length})` },
              { id: "rules", label: `Allow / Block Rules (${rules.length})` },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                tab === t.id
                  ? "bg-ds-primary text-white"
                  : "text-ds-muted hover:text-white"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
        <span className="truncate text-[11px] text-ds-muted">
          Collector: {state?.collectorSource ?? "—"}
        </span>
      </div>

      {/* Destination Investigation Drawer/Card */}
      {investigation ? (
        <div className="ds-card border-ds-primary/40 p-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <Search className="h-4 w-4 text-ds-primary" />
                <h3 className="text-sm font-semibold text-white">
                  Destination Investigation: {investigation.destination.remoteIp}:
                  {investigation.destination.remotePort} ({investigation.destination.protocol})
                </h3>
                <Badge tone={investigation.destination.ipScope === "public" ? "warning" : "neutral"}>
                  {humanizeLabel(investigation.destination.ipScope)}
                </Badge>
                {investigation.destination.serviceLabel ? (
                  <Badge tone="primary">{investigation.destination.serviceLabel}</Badge>
                ) : null}
                {investigation.destination.ruleStatus !== "none" ? (
                  <Badge tone={investigation.destination.ruleStatus === "block" ? "danger" : "success"}>
                    Rule: {investigation.destination.ruleStatus.toUpperCase()}
                  </Badge>
                ) : null}
              </div>
              <p className="mt-1 text-[11px] text-ds-muted">
                Local evidence summary computed solely from SQLite history — zero external lookups.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  void quickRule("allow", "ip", investigation.destination.remoteIp, "Approved from investigation")
                }
                className="rounded-lg border border-ds-success/40 bg-ds-success/10 px-2.5 py-1 text-[11px] font-medium text-ds-success hover:bg-ds-success/20"
              >
                Allowlist IP
              </button>
              <button
                type="button"
                onClick={() =>
                  void quickRule("block", "ip", investigation.destination.remoteIp, "Flagged from investigation")
                }
                className="rounded-lg border border-ds-danger/40 bg-ds-danger/10 px-2.5 py-1 text-[11px] font-medium text-ds-danger hover:bg-ds-danger/20"
              >
                Flag/Blocklist IP
              </button>
              <button
                type="button"
                onClick={() => setInvestigation(null)}
                className="flex h-7 w-7 items-center justify-center rounded-lg border border-ds-border text-ds-muted hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <div className="ds-surface p-3.5">
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-ds-muted">
                Directly Observed Facts
              </h4>
              <ul className="mt-2 space-y-1.5 text-xs text-white/90">
                {investigation.factsObserved.map((f) => (
                  <li key={f} className="flex items-start gap-2">
                    <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-ds-primary" />
                    <span>{f}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="ds-surface p-3.5">
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-ds-muted">
                Associated Processes ({investigation.associatedProcesses.length})
              </h4>
              <div className="mt-2 space-y-1.5 text-xs">
                {investigation.associatedProcesses.map((p, idx) => (
                  <div key={`${p.pid ?? idx}-${p.processName}`} className="rounded border border-ds-border/60 bg-ds-input/60 px-2.5 py-1.5">
                    <div className="font-medium text-white">
                      {p.processName} <span className="font-mono text-[11px] text-ds-muted">(PID {p.pid ?? "—"})</span>
                    </div>
                    <div className="truncate font-mono text-[10px] text-ds-muted">
                      {p.executablePath ?? "Executable path unavailable"}
                    </div>
                  </div>
                ))}
              </div>
              <ul className="mt-3 space-y-1 text-[10px] text-ds-warning/90">
                {investigation.limitations.map((lim) => (
                  <li key={lim}>• {lim}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      ) : null}

      {/* TAB 1: Live & Historical Connections */}
      {tab === "connections" ? (
        <div className="ds-card p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-white">Outbound Network Connections</h2>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter process, IP, port…"
                className="ds-input h-8 w-44 px-2.5 text-xs"
              />
              <select
                value={protocol}
                onChange={(e) => setProtocol(e.target.value as "all" | "TCP" | "UDP")}
                className="ds-input h-8 px-2 text-xs"
              >
                <option value="all">All protocols</option>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
              </select>
              <select
                value={ipScope}
                onChange={(e) => setIpScope(e.target.value as "all" | IpScope)}
                className="ds-input h-8 px-2 text-xs"
              >
                <option value="all">All IP scopes</option>
                <option value="public">Public</option>
                <option value="private_lan">Private LAN</option>
                <option value="loopback">Loopback</option>
                <option value="link_local">Link-Local</option>
              </select>
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value as "all" | Severity)}
                className="ds-input h-8 px-2 text-xs"
              >
                <option value="all">All severities</option>
                <option value="info">Info</option>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
              </select>
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-ds-muted">
                <input
                  type="checkbox"
                  checked={liveOnly}
                  onChange={(e) => setLiveOnly(e.target.checked)}
                  className="accent-ds-primary"
                />
                Live only
              </label>
            </div>
          </div>

          <div className="mt-4 overflow-x-auto">
            {events.length === 0 ? (
              <EmptyState
                icon={Network}
                title="No matching network connections"
                description="When active outbound TCP/UDP sockets are observed locally, they appear here with process, PID, scope, duration, and evidence labels."
              />
            ) : (
              <table className="w-full min-w-[920px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-ds-border text-[11px] uppercase tracking-wider text-ds-muted">
                    <th className="py-2 pr-3 font-medium">Status</th>
                    <th className="py-2 pr-3 font-medium">Process / PID</th>
                    <th className="py-2 pr-3 font-medium">Remote Destination</th>
                    <th className="py-2 pr-3 font-medium">Proto / State</th>
                    <th className="py-2 pr-3 font-medium">Scope</th>
                    <th className="py-2 pr-3 font-medium">Duration</th>
                    <th className="py-2 pr-3 font-medium">Severity</th>
                    <th className="py-2 font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-ds-border/60">
                  {events.map((ev) => (
                    <tr key={ev.id} className="hover:bg-ds-surface/35">
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <Badge tone={ev.isLive ? "success" : "neutral"}>
                          {ev.isLive ? "Live" : "Seen"}
                        </Badge>
                      </td>
                      <td className="max-w-[240px] py-2.5 pr-3">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate font-medium text-white">
                            {ev.processName ?? "Unknown"}
                          </span>
                          <span className="font-mono text-[10px] text-ds-muted">
                            ({ev.pid ?? "—"})
                          </span>
                        </div>
                        <div
                          className="truncate font-mono text-[10px] text-ds-muted"
                          title={ev.executablePath ?? "Path unavailable"}
                        >
                          {ev.executablePath ?? "Path unavailable"}
                        </div>
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <div className="font-mono text-white">
                          {ev.remoteIp}:{ev.remotePort}
                        </div>
                        <div className="text-[10px] text-ds-muted">
                          {ev.serviceLabel ?? "Custom/ephemeral port"}
                          {ev.ruleStatus !== "none" ? ` · Rule: ${ev.ruleStatus.toUpperCase()}` : ""}
                        </div>
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3 text-[11px] text-ds-muted">
                        <span className="font-mono text-white">{ev.protocol}</span> ·{" "}
                        {ev.connectionState ?? "—"}
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <Badge tone={ev.ipScope === "public" ? "warning" : "neutral"}>
                          {humanizeLabel(ev.ipScope)}
                        </Badge>
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-[11px] text-ds-muted">
                        {formatDuration(Math.round(ev.durationMs / 1000))}
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <div className="flex items-center gap-1.5">
                          <SeverityBadge severity={ev.severity} />
                          <EvidenceBadge label={ev.evidenceLabel} />
                        </div>
                      </td>
                      <td className="whitespace-nowrap py-2.5">
                        <button
                          type="button"
                          onClick={() => void handleInvestigate(ev.remoteIp, ev.remotePort, ev.protocol)}
                          className="rounded-lg border border-ds-border bg-ds-surface px-2.5 py-1 text-[11px] font-medium text-white hover:border-ds-primary/60"
                        >
                          Investigate
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      ) : null}

      {/* TAB 2: Destinations Intelligence */}
      {tab === "destinations" ? (
        <div className="ds-card p-5">
          <h2 className="text-sm font-semibold text-white">Observed Remote Destinations</h2>
          <p className="mt-0.5 text-xs text-ds-muted">
            Local frequency &amp; process correlation across all observed IP:port pairs.
          </p>

          <div className="mt-4 overflow-x-auto">
            {destinations.length === 0 ? (
              <EmptyState
                icon={Shield}
                title="No destinations recorded yet"
                description="Destinations appear here once Network Guard observes active outbound sockets."
              />
            ) : (
              <table className="w-full min-w-[780px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-ds-border text-[11px] uppercase tracking-wider text-ds-muted">
                    <th className="py-2 pr-3 font-medium">Destination</th>
                    <th className="py-2 pr-3 font-medium">Service</th>
                    <th className="py-2 pr-3 font-medium">Scope</th>
                    <th className="py-2 pr-3 font-medium">Sightings</th>
                    <th className="py-2 pr-3 font-medium">Processes</th>
                    <th className="py-2 pr-3 font-medium">Last Seen</th>
                    <th className="py-2 font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-ds-border/60">
                  {destinations.map((d) => (
                    <tr key={d.id} className="hover:bg-ds-surface/35">
                      <td className="py-2.5 pr-3 font-mono text-white">
                        {d.remoteIp}:{d.remotePort}{" "}
                        <span className="text-[10px] text-ds-muted">({d.protocol})</span>
                        {d.flagged ? (
                          <div className="font-sans text-[10px] text-ds-warning">{d.flagReason}</div>
                        ) : null}
                      </td>
                      <td className="py-2.5 pr-3 text-ds-muted">{d.serviceLabel ?? "—"}</td>
                      <td className="py-2.5 pr-3">
                        <Badge tone={d.ipScope === "public" ? "warning" : "neutral"}>
                          {humanizeLabel(d.ipScope)}
                        </Badge>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-white">{d.hitCount}</td>
                      <td className="py-2.5 pr-3 font-mono text-white">{d.distinctProcesses}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-ds-muted">
                        {formatTimestamp(d.lastSeen)}
                      </td>
                      <td className="py-2.5">
                        <button
                          type="button"
                          onClick={() => void handleInvestigate(d.remoteIp, d.remotePort, d.protocol)}
                          className="rounded-lg border border-ds-border bg-ds-surface px-2.5 py-1 text-[11px] font-medium text-white hover:border-ds-primary/60"
                        >
                          Investigate
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      ) : null}

      {/* TAB 3: Allowlist / Blocklist Monitoring Rules */}
      {tab === "rules" ? (
        <div className="ds-card p-5">
          <h2 className="text-sm font-semibold text-white">Monitoring Allowlist &amp; Blocklist</h2>
          <p className="mt-0.5 text-xs text-ds-muted">
            Local alert rules only — <strong>Allow</strong> suppresses routine alerts for trusted
            targets; <strong>Block</strong> raises high-severity alerts when contacted (Windows
            Firewall enforcement is scheduled for Phase 6).
          </p>

          <form onSubmit={handleAddRule} className="mt-4 flex flex-wrap items-center gap-2">
            <select
              value={ruleType}
              onChange={(e) => setRuleType(e.target.value as NetworkRuleType)}
              className="ds-input h-9 px-2.5 text-xs"
            >
              <option value="allow">Allow</option>
              <option value="block">Block (alert)</option>
            </select>
            <select
              value={targetType}
              onChange={(e) => setTargetType(e.target.value as NetworkRuleTargetType)}
              className="ds-input h-9 px-2.5 text-xs"
            >
              <option value="ip">IP address</option>
              <option value="process">Process name</option>
              <option value="port">Port</option>
            </select>
            <input
              type="text"
              value={targetValue}
              onChange={(e) => setTargetValue(e.target.value)}
              placeholder={
                targetType === "ip"
                  ? "e.g. 93.184.216.34"
                  : targetType === "port"
                    ? "e.g. 4444"
                    : "e.g. chrome.exe"
              }
              className="ds-input h-9 min-w-[180px] flex-1 px-3 font-mono text-xs"
            />
            <input
              type="text"
              value={ruleReason}
              onChange={(e) => setRuleReason(e.target.value)}
              placeholder="Reason (optional)"
              className="ds-input h-9 w-48 px-3 text-xs"
            />
            <button
              type="submit"
              className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-ds-primary px-3.5 text-xs font-medium text-white hover:bg-[#355cd1]"
            >
              <Plus className="h-3.5 w-3.5" />
              Add Rule
            </button>
          </form>

          {ruleMsg ? (
            <p className={`mt-2 text-xs ${ruleMsg.ok ? "text-ds-success" : "text-ds-danger"}`}>
              {ruleMsg.text}
            </p>
          ) : null}

          <div className="mt-4 space-y-2">
            {rules.length === 0 ? (
              <EmptyState
                icon={Shield}
                title="No custom monitoring rules yet"
                description="Add an IP, process name, or port above to allowlist trusted traffic or raise alerts for unwanted targets."
              />
            ) : (
              rules.map((r) => (
                <div
                  key={r.id}
                  className="flex items-center justify-between gap-3 rounded-lg border border-ds-border bg-ds-surface/40 px-3.5 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone={r.ruleType === "block" ? "danger" : "success"}>
                        {r.ruleType === "block" ? "Block Alert" : "Allow"}
                      </Badge>
                      <Badge>{r.targetType.toUpperCase()}</Badge>
                      <span className="font-mono text-xs font-medium text-white">
                        {r.targetValue}
                      </span>
                    </div>
                    {r.reason ? <p className="mt-1 text-[11px] text-ds-muted">{r.reason}</p> : null}
                  </div>
                  <button
                    type="button"
                    onClick={async () => {
                      await getBridge().removeNetworkRule(r.id);
                      await loadAll();
                    }}
                    className="flex h-7 w-7 items-center justify-center rounded-lg border border-ds-border text-ds-muted hover:border-ds-danger/50 hover:text-ds-danger"
                    title="Remove rule"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
};
