import React from "react";
import { Clock, ShieldAlert } from "lucide-react";
import { Badge } from "./Badge";

interface PendingPhaseNoticeProps {
  moduleName: string;
  phase: number;
  summary: string;
  plannedCapabilities: string[];
  limitations: string[];
}

export const PendingPhaseNotice: React.FC<PendingPhaseNoticeProps> = ({
  moduleName,
  phase,
  summary,
  plannedCapabilities,
  limitations,
}) => (
  <div className="space-y-5">
    <div className="ds-card p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="max-w-2xl">
          <div className="mb-2 flex items-center gap-2">
            <Badge tone="warning">
              <Clock className="h-3 w-3" />
              Scheduled for Phase {phase}
            </Badge>
            <Badge tone="neutral">No simulated data shown</Badge>
          </div>
          <h2 className="text-lg font-semibold text-white">{moduleName}</h2>
          <p className="mt-1.5 text-sm leading-relaxed text-ds-muted">{summary}</p>
        </div>
      </div>

      <div className="mt-6 grid gap-4 md:grid-cols-2">
        <div className="ds-surface p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-ds-muted">
            Planned in Phase {phase}
          </h3>
          <ul className="mt-3 space-y-2 text-xs text-white/90">
            {plannedCapabilities.map((item) => (
              <li key={item} className="flex items-start gap-2">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-ds-primary" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="ds-surface p-4">
          <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-ds-muted">
            <ShieldAlert className="h-3.5 w-3.5 text-ds-warning" />
            Monitoring Principles &amp; Limitations
          </h3>
          <ul className="mt-3 space-y-2 text-xs text-ds-muted">
            {limitations.map((item) => (
              <li key={item} className="flex items-start gap-2">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-ds-warning/70" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  </div>
);
