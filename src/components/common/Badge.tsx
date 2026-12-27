import React from "react";
import type { EvidenceLabel, Severity } from "../../../electron/types/shared";
import { humanizeLabel } from "../../utils/format";

type BadgeTone = "neutral" | "primary" | "success" | "warning" | "danger";

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral: "bg-ds-surface text-ds-muted border-ds-border",
  primary: "bg-ds-primary/15 text-[#7CA0FF] border-ds-primary/35",
  success: "bg-ds-success/12 text-ds-success border-ds-success/30",
  warning: "bg-ds-warning/12 text-ds-warning border-ds-warning/30",
  danger: "bg-ds-danger/12 text-ds-danger border-ds-danger/30",
};

export const Badge: React.FC<{
  tone?: BadgeTone;
  children: React.ReactNode;
  className?: string;
}> = ({ tone = "neutral", children, className = "" }) => (
  <span
    className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium tracking-wide ${TONE_CLASSES[tone]} ${className}`}
  >
    {children}
  </span>
);

export const SeverityBadge: React.FC<{ severity: Severity }> = ({ severity }) => {
  const tone: BadgeTone =
    severity === "critical" || severity === "high"
      ? "danger"
      : severity === "medium"
        ? "warning"
        : severity === "low"
          ? "primary"
          : "neutral";
  return <Badge tone={tone}>{humanizeLabel(severity)}</Badge>;
};

export const EvidenceBadge: React.FC<{ label: EvidenceLabel }> = ({ label }) => {
  const tone: BadgeTone =
    label === "confirmed_exposure"
      ? "danger"
      : label === "potential_exposure" || label === "suspicious"
        ? "warning"
        : label === "resolved"
          ? "success"
          : "primary";
  return <Badge tone={tone}>{humanizeLabel(label)}</Badge>;
};
