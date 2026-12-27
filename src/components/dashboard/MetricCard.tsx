import React from "react";
import type { LucideIcon } from "lucide-react";

interface MetricCardProps {
  label: string;
  value: string | number;
  subtext: string;
  icon: LucideIcon;
  tone?: "default" | "primary" | "success" | "warning" | "danger";
}

const ICON_TONE: Record<NonNullable<MetricCardProps["tone"]>, string> = {
  default: "text-ds-muted bg-ds-surface border-ds-border",
  primary: "text-ds-primary bg-ds-primary/15 border-ds-primary/30",
  success: "text-ds-success bg-ds-success/12 border-ds-success/30",
  warning: "text-ds-warning bg-ds-warning/12 border-ds-warning/30",
  danger: "text-ds-danger bg-ds-danger/12 border-ds-danger/30",
};

export const MetricCard: React.FC<MetricCardProps> = ({
  label,
  value,
  subtext,
  icon: Icon,
  tone = "default",
}) => (
  <div className="ds-card p-4">
    <div className="flex items-start justify-between gap-2">
      <div className="min-w-0">
        <p className="truncate text-[11px] font-medium uppercase tracking-wider text-ds-muted">
          {label}
        </p>
        <p className="mt-1.5 text-2xl font-semibold tracking-tight text-white">{value}</p>
      </div>
      <div
        className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${ICON_TONE[tone]}`}
      >
        <Icon className="h-4 w-4" />
      </div>
    </div>
    <p className="mt-2 truncate text-[11px] text-ds-muted">{subtext}</p>
  </div>
);
