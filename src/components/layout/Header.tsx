import React from "react";
import { Bell, Search, Settings } from "lucide-react";
import type { DashboardSummary, NavPage } from "../../../electron/types/shared";
import { Badge } from "../common/Badge";

const PAGE_TITLES: Record<NavPage, { title: string; subtitle: string }> = {
  dashboard: {
    title: "Security Overview",
    subtitle: "Live local security posture and real-time observations",
  },
  "file-guard": {
    title: "File Guard",
    subtitle: "Protected folder monitoring, exclusions, and SHA-256 event history",
  },
  "network-guard": {
    title: "Network Guard",
    subtitle: "Live outbound connections, destination investigation, and monitoring rules",
  },
  "app-monitor": {
    title: "Application Monitor",
    subtitle: "Running processes, resource usage, signatures, and socket correlation",
  },
  "secret-scanner": {
    title: "Secret Scanner",
    subtitle: "Local credential & API key detection (scheduled for Phase 3)",
  },
  investigations: {
    title: "Leak Investigation",
    subtitle: "Evidence correlation timelines (scheduled for Phase 5)",
  },
  "protection-center": {
    title: "Protection Center",
    subtitle: "User-approved Windows Firewall rules (scheduled for Phase 6)",
  },
  reports: {
    title: "Security Reports",
    subtitle: "Redacted PDF, CSV, and JSON exports (scheduled for Phase 7)",
  },
  settings: {
    title: "Settings",
    subtitle: "Local monitoring preferences, retention policy, and SQLite database status",
  },
};

interface HeaderProps {
  activePage: NavPage;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  summary: DashboardSummary | null;
  onOpenSettings: () => void;
  onOpenFileGuard: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  activePage,
  searchQuery,
  onSearchChange,
  summary,
  onOpenSettings,
  onOpenFileGuard,
}) => {
  const meta = PAGE_TITLES[activePage];
  const alertCount = (summary?.totals.suspiciousEvents ?? 0) + (summary?.totals.pendingApprovals ?? 0);

  const statusBadge = () => {
    if (!summary) return <Badge tone="neutral">Connecting…</Badge>;
    switch (summary.overallStatus) {
      case "protected":
        return <Badge tone="success">File Guard Active</Badge>;
      case "attention":
        return <Badge tone="warning">Attention Needed</Badge>;
      case "error":
        return <Badge tone="danger">Watcher Error</Badge>;
      case "paused":
        return <Badge tone="neutral">Paused</Badge>;
      default:
        return <Badge tone="primary">Setup Required</Badge>;
    }
  };

  return (
    <header className="flex h-16 shrink-0 items-center justify-between gap-4 border-b border-ds-border bg-ds-bg/90 px-6 backdrop-blur-sm">
      <div className="min-w-0">
        <h1 className="truncate text-[17px] font-semibold tracking-tight text-white">
          {meta.title}
        </h1>
        <p className="truncate text-xs text-ds-muted">{meta.subtitle}</p>
      </div>

      <div className="flex items-center gap-3">
        <div className="relative hidden md:block">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ds-muted" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search events or paths…"
            className="ds-input h-8 w-56 pl-8 pr-3 text-xs placeholder:text-ds-muted/70"
          />
        </div>

        <button
          type="button"
          onClick={onOpenFileGuard}
          className="relative flex h-8 w-8 items-center justify-center rounded-lg border border-ds-border bg-ds-card text-ds-muted hover:text-white"
          title={alertCount > 0 ? `${alertCount} flagged event(s)` : "No active alerts"}
        >
          <Bell className="h-4 w-4" />
          {alertCount > 0 ? (
            <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-ds-warning px-1 text-[10px] font-bold text-black">
              {alertCount > 99 ? "99+" : alertCount}
            </span>
          ) : null}
        </button>

        {statusBadge()}

        <button
          type="button"
          onClick={onOpenSettings}
          className="flex h-8 w-8 items-center justify-center rounded-lg border border-ds-border bg-ds-card text-ds-muted hover:text-white"
          title="Settings"
        >
          <Settings className="h-4 w-4" />
        </button>
      </div>
    </header>
  );
};
