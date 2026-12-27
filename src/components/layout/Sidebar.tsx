import React from "react";
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileText,
  FolderLock,
  KeyRound,
  Lock,
  Network,
  Search,
  Settings,
  Shield,
  ShieldCheck,
} from "lucide-react";
import type { NavPage } from "../../../electron/types/shared";

interface SidebarProps {
  activePage: NavPage;
  onSelectPage: (page: NavPage) => void;
  compact: boolean;
  onToggleCompact: () => void;
  version: string;
}

const NAV_ITEMS: Array<{
  id: NavPage;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  phase?: number;
}> = [
  { id: "dashboard", label: "Security Overview", icon: Activity },
  { id: "file-guard", label: "File Guard", icon: FolderLock },
  { id: "network-guard", label: "Network Guard", icon: Network, phase: 4 },
  { id: "app-monitor", label: "Application Monitor", icon: Cpu, phase: 4 },
  { id: "secret-scanner", label: "Secret Scanner", icon: KeyRound, phase: 3 },
  { id: "investigations", label: "Leak Investigation", icon: Search, phase: 5 },
  { id: "protection-center", label: "Protection Center", icon: ShieldCheck, phase: 6 },
  { id: "reports", label: "Security Reports", icon: FileText, phase: 7 },
  { id: "settings", label: "Settings", icon: Settings },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activePage,
  onSelectPage,
  compact,
  onToggleCompact,
  version,
}) => {
  return (
    <aside
      className={`flex h-full shrink-0 flex-col border-r border-ds-border bg-ds-sidebar transition-[width] duration-150 ${
        compact ? "w-[72px]" : "w-[252px]"
      }`}
    >
      {/* Brand header */}
      <div className="flex h-16 items-center justify-between border-b border-ds-border px-4">
        <div className="flex items-center gap-2.5 overflow-hidden">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-ds-primary to-ds-secondary shadow-sm">
            <Shield className="h-5 w-5 text-white" strokeWidth={2.2} />
          </div>
          {!compact ? (
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold tracking-tight text-white">
                DataShield
              </div>
              <div className="truncate text-[10px] font-medium uppercase tracking-wider text-ds-muted">
                Personal Security
              </div>
            </div>
          ) : null}
        </div>
        <button
          type="button"
          onClick={onToggleCompact}
          title={compact ? "Expand sidebar" : "Compact sidebar"}
          className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-ds-border bg-ds-surface/60 text-ds-muted hover:text-white"
        >
          {compact ? <ChevronRight className="h-3.5 w-3.5" /> : <ChevronLeft className="h-3.5 w-3.5" />}
        </button>
      </div>

      {/* Navigation */}
      <nav className="flex-1 space-y-1 overflow-y-auto px-2.5 py-3">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activePage === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectPage(item.id)}
              title={compact ? item.label : undefined}
              className={`group flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13px] font-medium transition-colors ${
                active
                  ? "bg-ds-primary/15 text-white ring-1 ring-ds-primary/35"
                  : "text-ds-muted hover:bg-ds-surface/70 hover:text-white"
              } ${compact ? "justify-center" : ""}`}
            >
              <Icon
                className={`h-[17px] w-[17px] shrink-0 ${
                  active ? "text-ds-primary" : "text-ds-muted group-hover:text-white"
                }`}
              />
              {!compact ? (
                <>
                  <span className="flex-1 truncate">{item.label}</span>
                  {item.phase ? (
                    <span className="rounded bg-ds-surface px-1.5 py-0.5 text-[10px] font-medium text-ds-muted">
                      P{item.phase}
                    </span>
                  ) : null}
                </>
              ) : null}
            </button>
          );
        })}
      </nav>

      {/* Bottom privacy & version footer */}
      <div className="border-t border-ds-border p-3">
        {compact ? (
          <div
            className="flex flex-col items-center gap-1.5"
            title={`LOCAL ONLY — ENABLED · v${version}`}
          >
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-ds-success/30 bg-ds-success/10 text-ds-success">
              <Lock className="h-4 w-4" />
            </div>
            <span className="text-[10px] text-ds-muted">v{version}</span>
          </div>
        ) : (
          <div className="space-y-2">
            <div className="flex items-center gap-2 rounded-lg border border-ds-success/25 bg-ds-success/10 px-2.5 py-2">
              <Lock className="h-3.5 w-3.5 shrink-0 text-ds-success" />
              <div className="min-w-0">
                <div className="truncate text-[10px] font-semibold tracking-wider text-ds-success">
                  LOCAL ONLY — ENABLED
                </div>
                <div className="truncate text-[10px] text-ds-muted">
                  Zero telemetry · No cloud uploads
                </div>
              </div>
            </div>
            <div className="flex items-center justify-between px-1 text-[11px] text-ds-muted">
              <span>Phase 1 Build</span>
              <span className="font-mono">v{version}</span>
            </div>
          </div>
        )}
      </div>
    </aside>
  );
};
