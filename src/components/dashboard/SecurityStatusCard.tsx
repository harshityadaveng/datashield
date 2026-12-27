import React from "react";
import { AlertTriangle, Clock, PauseCircle, PlayCircle, ShieldCheck, ShieldOff } from "lucide-react";
import type { DashboardSummary } from "../../../electron/types/shared";
import { formatDuration } from "../../utils/format";

interface SecurityStatusCardProps {
  summary: DashboardSummary;
  onManageFileGuard: () => void;
  onToggleMonitoring: () => void;
}

export const SecurityStatusCard: React.FC<SecurityStatusCardProps> = ({
  summary,
  onManageFileGuard,
  onToggleMonitoring,
}) => {
  const running = summary.fileGuard.status === "running";

  const visual = (() => {
    switch (summary.overallStatus) {
      case "protected":
        return {
          icon: ShieldCheck,
          accent: "text-ds-success",
          ring: "bg-ds-success/12 border-ds-success/30",
        };
      case "attention":
        return {
          icon: AlertTriangle,
          accent: "text-ds-warning",
          ring: "bg-ds-warning/12 border-ds-warning/30",
        };
      case "error":
        return {
          icon: ShieldOff,
          accent: "text-ds-danger",
          ring: "bg-ds-danger/12 border-ds-danger/30",
        };
      case "paused":
        return {
          icon: PauseCircle,
          accent: "text-ds-muted",
          ring: "bg-ds-surface border-ds-border",
        };
      default:
        return {
          icon: ShieldCheck,
          accent: "text-ds-primary",
          ring: "bg-ds-primary/15 border-ds-primary/35",
        };
    }
  })();

  const Icon = visual.icon;

  return (
    <div className="ds-card p-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-start gap-4">
          <div
            className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border ${visual.ring}`}
          >
            <Icon className={`h-6 w-6 ${visual.accent}`} />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-base font-semibold text-white">{summary.statusHeadline}</h2>
              <span className="inline-flex items-center gap-1 rounded-full border border-ds-border bg-ds-surface px-2 py-0.5 text-[11px] text-ds-muted">
                <Clock className="h-3 w-3" />
                Session: {formatDuration(summary.monitoringSeconds)}
              </span>
            </div>
            <p className="mt-1 max-w-2xl text-xs leading-relaxed text-ds-muted">
              {summary.statusDetail}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={onToggleMonitoring}
            className="inline-flex items-center gap-1.5 rounded-lg border border-ds-border bg-ds-surface px-3.5 py-2 text-xs font-medium text-white hover:bg-[#232d3d]"
          >
            {running ? (
              <>
                <PauseCircle className="h-3.5 w-3.5 text-ds-warning" />
                Pause
              </>
            ) : (
              <>
                <PlayCircle className="h-3.5 w-3.5 text-ds-success" />
                Start File Guard
              </>
            )}
          </button>
          <button
            type="button"
            onClick={onManageFileGuard}
            className="rounded-lg bg-ds-primary px-3.5 py-2 text-xs font-medium text-white hover:bg-[#355cd1]"
          >
            Configure Folders
          </button>
        </div>
      </div>
    </div>
  );
};
