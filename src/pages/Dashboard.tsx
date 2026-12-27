import React from "react";
import {
  Activity,
  AlertTriangle,
  Cpu,
  FileSearch,
  FolderLock,
  Network,
  ShieldAlert,
} from "lucide-react";
import type { DashboardSummary, EvidenceLabel } from "../../electron/types/shared";
import { getBridge } from "../services/ipcClient";
import { humanizeLabel } from "../utils/format";
import { SecurityStatusCard } from "../components/dashboard/SecurityStatusCard";
import { MetricCard } from "../components/dashboard/MetricCard";
import { ModuleStatusList } from "../components/dashboard/ModuleStatusList";
import { EventTimeline } from "../components/dashboard/EventTimeline";
import { FileActivityChart } from "../components/charts/FileActivityChart";
import { NetworkActivityChart } from "../components/charts/NetworkActivityChart";
import { SeverityChart } from "../components/charts/SeverityChart";
import { Badge } from "../components/common/Badge";

interface DashboardProps {
  summary: DashboardSummary;
  onNavigateFileGuard: () => void;
  onRefresh: () => void;
}

const EVIDENCE_ORDER: EvidenceLabel[] = [
  "observed",
  "suspicious",
  "potential_exposure",
  "confirmed_exposure",
  "resolved",
];

export const Dashboard: React.FC<DashboardProps> = ({
  summary,
  onNavigateFileGuard,
  onRefresh,
}) => {
  const handleToggleMonitoring = async () => {
    const bridge = getBridge();
    if (summary.fileGuard.status === "running") {
      await bridge.pauseFileGuard();
    } else {
      await bridge.startFileGuard();
    }
    onRefresh();
  };

  return (
    <div className="space-y-5">
      <SecurityStatusCard
        summary={summary}
        onManageFileGuard={onNavigateFileGuard}
        onToggleMonitoring={handleToggleMonitoring}
      />

      {/* Primary KPI Grid — strictly real SQLite & live monitor counts */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="File Monitoring"
          value={
            summary.fileGuard.status === "running"
              ? `${summary.fileGuard.activeWatchers}/${summary.fileGuard.watchedCount}`
              : humanizeLabel(summary.fileGuard.status)
          }
          subtext={`Queue: ${summary.fileGuard.queueDepth} · Dropped: ${summary.fileGuard.droppedEvents}`}
          icon={FolderLock}
          tone={summary.fileGuard.status === "running" ? "success" : "default"}
        />
        <MetricCard
          label="Total File Events"
          value={summary.totals.fileEvents}
          subtext="Persisted locally in SQLite"
          icon={FileSearch}
          tone="primary"
        />
        <MetricCard
          label="Network Sockets"
          value={summary.totals.activeConnections}
          subtext={`${summary.totals.networkEvents} stored · ${summary.networkMonitor.trackedDestinations} destinations`}
          icon={Network}
          tone={summary.networkMonitor.status === "running" ? "success" : "default"}
        />
        <MetricCard
          label="Suspicious Activity"
          value={summary.totals.suspiciousEvents}
          subtext="Flagged for review (not confirmed leaks)"
          icon={AlertTriangle}
          tone={summary.totals.suspiciousEvents > 0 ? "warning" : "default"}
        />
      </div>

      {/* Secondary row */}
      <div className="grid gap-4 sm:grid-cols-3">
        <MetricCard
          label="Running Processes"
          value={summary.totals.runningProcesses}
          subtext={`${summary.processMonitor.withConnectionsCount} with sockets · ${summary.processMonitor.unsignedCount} unsigned`}
          icon={Cpu}
          tone={summary.processMonitor.status === "running" ? "primary" : "default"}
        />
        <MetricCard
          label="Active Protection"
          value="Observe Only"
          subtext={`${summary.totals.pendingApprovals} pending alerts (Phase 6 Firewall)`}
          icon={Activity}
          tone="primary"
        />
        <MetricCard
          label="Open Investigations"
          value={summary.totals.openInvestigations}
          subtext="Leak Investigation Engine (Phase 5)"
          icon={ShieldAlert}
          tone="default"
        />
      </div>

      {/* Evidence classification breakdown */}
      <div className="ds-card px-5 py-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs font-medium text-ds-muted">Evidence Classification</span>
          <div className="flex flex-wrap items-center gap-2">
            {EVIDENCE_ORDER.map((label) => {
              const count = summary.evidenceBreakdown[label] ?? 0;
              const tone =
                label === "confirmed_exposure"
                  ? "danger"
                  : label === "suspicious" || label === "potential_exposure"
                    ? "warning"
                    : label === "resolved"
                      ? "success"
                      : "primary";
              return (
                <Badge key={label} tone={count > 0 ? tone : "neutral"}>
                  {humanizeLabel(label)}: <span className="font-mono">{count}</span>
                </Badge>
              );
            })}
          </div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid gap-5 xl:grid-cols-2">
        <FileActivityChart data={summary.fileActivitySeries} />
        <NetworkActivityChart data={summary.networkActivitySeries} />
      </div>

      <SeverityChart data={summary.severitySeries} />

      {/* Timeline & Modules */}
      <div className="grid gap-5 xl:grid-cols-3">
        <div className="xl:col-span-2">
          <EventTimeline events={summary.recentEvents} />
        </div>
        <ModuleStatusList modules={summary.modules} />
      </div>
    </div>
  );
};
