import React from "react";
import type { LucideIcon } from "lucide-react";

interface EmptyStateProps {
  icon: LucideIcon;
  title: string;
  description: string;
  action?: React.ReactNode;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  icon: Icon,
  title,
  description,
  action,
}) => (
  <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-ds-border bg-ds-card/60 px-6 py-10 text-center">
    <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl border border-ds-border bg-ds-surface text-ds-muted">
      <Icon className="h-5 w-5" />
    </div>
    <h3 className="text-sm font-medium text-white">{title}</h3>
    <p className="mt-1 max-w-md text-xs leading-relaxed text-ds-muted">{description}</p>
    {action ? <div className="mt-4">{action}</div> : null}
  </div>
);
