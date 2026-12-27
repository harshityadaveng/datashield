import React from "react";
import type { ModuleHealth } from "../../../electron/types/shared";
import { Badge } from "../common/Badge";

export const ModuleStatusList: React.FC<{ modules: ModuleHealth[] }> = ({ modules }) => (
  <div className="ds-card p-5">
    <div className="mb-3 flex items-center justify-between">
      <h3 className="text-sm font-semibold text-white">Monitoring Modules</h3>
      <span className="text-[11px] text-ds-muted">Honest phase availability</span>
    </div>
    <div className="space-y-2">
      {modules.map((mod) => {
        const tone =
          mod.status === "active"
            ? "success"
            : mod.status === "error"
              ? "danger"
              : mod.status === "paused"
                ? "warning"
                : mod.status === "pending"
                  ? "neutral"
                  : "primary";
        const label =
          mod.status === "pending"
            ? `Phase ${mod.phase}`
            : mod.status.charAt(0).toUpperCase() + mod.status.slice(1);
        return (
          <div
            key={mod.id}
            className="flex items-center justify-between gap-3 rounded-lg border border-ds-border/70 bg-ds-surface/40 px-3 py-2"
          >
            <div className="min-w-0">
              <div className="truncate text-xs font-medium text-white">{mod.name}</div>
              <div className="truncate text-[11px] text-ds-muted">{mod.detail}</div>
            </div>
            <Badge tone={tone} className="shrink-0">
              {label}
            </Badge>
          </div>
        );
      })}
    </div>
  </div>
);
