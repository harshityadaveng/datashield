import React from "react";
import { Clock } from "lucide-react";
import type { SecurityEventRecord } from "../../../electron/types/shared";
import { formatTimeShort } from "../../utils/format";
import { EvidenceBadge, SeverityBadge } from "../common/Badge";
import { EmptyState } from "../common/EmptyState";

export const EventTimeline: React.FC<{ events: SecurityEventRecord[] }> = ({ events }) => (
  <div className="ds-card p-5">
    <div className="mb-3 flex items-center justify-between">
      <h3 className="text-sm font-semibold text-white">Recent Event Timeline</h3>
      <span className="text-[11px] text-ds-muted">Stored locally in SQLite</span>
    </div>

    {events.length === 0 ? (
      <EmptyState
        icon={Clock}
        title="No security events recorded yet"
        description="Add a protected folder in File Guard and modify, create, rename, or delete a file to see real observed events here."
      />
    ) : (
      <div className="space-y-2.5">
        {events.map((ev) => (
          <div
            key={ev.id}
            className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-ds-border/70 bg-ds-surface/35 px-3.5 py-2.5"
          >
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-medium text-white">{ev.title}</span>
                <SeverityBadge severity={ev.severity} />
                <EvidenceBadge label={ev.evidenceLabel} />
              </div>
              <p className="mt-1 truncate text-[11px] text-ds-muted">{ev.summary}</p>
              <p className="mt-0.5 text-[10px] text-ds-muted/80">
                Source: {ev.evidenceSource}
              </p>
            </div>
            <span className="shrink-0 font-mono text-[11px] text-ds-muted">
              {formatTimeShort(ev.timestamp)}
            </span>
          </div>
        ))}
      </div>
    )}
  </div>
);
