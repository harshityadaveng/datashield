import { useState } from "react";
import { ShieldAlert } from "lucide-react";
import type { NavPage } from "../electron/types/shared";
import { useDataShield } from "./hooks/useDataShield";
import { Sidebar } from "./components/layout/Sidebar";
import { Header } from "./components/layout/Header";
import { Dashboard } from "./pages/Dashboard";
import { FileGuard } from "./pages/FileGuard";
import { NetworkGuard } from "./pages/NetworkGuard";
import { ApplicationMonitor } from "./pages/ApplicationMonitor";
import { SecretScanner } from "./pages/SecretScanner";
import { Investigations } from "./pages/Investigations";
import { ProtectionCenter } from "./pages/ProtectionCenter";
import { SecurityReports } from "./pages/SecurityReports";
import { Settings } from "./pages/Settings";

export function App() {
  const [activePage, setActivePage] = useState<NavPage>("dashboard");
  const [compactSidebar, setCompactSidebar] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [networkFilter, setNetworkFilter] = useState<string | undefined>(undefined);
  const ds = useDataShield();

  if (!ds.available) {
    return (
      <div className="flex h-screen items-center justify-center bg-ds-bg p-8">
        <div className="ds-card max-w-md p-6 text-center">
          <div className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-xl border border-ds-warning/30 bg-ds-warning/10 text-ds-warning">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <h1 className="text-base font-semibold text-white">Desktop Runtime Required</h1>
          <p className="mt-2 text-xs leading-relaxed text-ds-muted">
            DataShield is a local Windows desktop security application built on Electron. It does
            not run with fake browser data. Launch it using Electron via{" "}
            <code className="rounded bg-ds-surface px-1.5 py-0.5 font-mono text-[11px] text-white">
              npm run build &amp;&amp; npm start
            </code>
            .
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-ds-bg text-white">
      <Sidebar
        activePage={activePage}
        onSelectPage={setActivePage}
        compact={compactSidebar}
        onToggleCompact={() => setCompactSidebar((v) => !v)}
        version={ds.appInfo?.version ?? "0.1.0"}
      />

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <Header
          activePage={activePage}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          summary={ds.summary}
          onOpenSettings={() => setActivePage("settings")}
          onOpenFileGuard={() => setActivePage("file-guard")}
        />

        <main className="flex-1 overflow-y-auto px-6 py-5">
          {ds.error ? (
            <div className="mb-4 rounded-xl border border-ds-danger/40 bg-ds-danger/10 px-4 py-3 text-xs text-ds-danger">
              {ds.error}
            </div>
          ) : null}

          {ds.loading && !ds.summary ? (
            <div className="flex h-64 items-center justify-center text-xs text-ds-muted">
              Loading local SQLite security state…
            </div>
          ) : null}

          {activePage === "dashboard" && ds.summary ? (
            <Dashboard
              summary={ds.summary}
              onNavigateFileGuard={() => setActivePage("file-guard")}
              onRefresh={() => void ds.refresh()}
            />
          ) : null}

          {activePage === "file-guard" && ds.summary ? (
            <FileGuard
              folders={ds.folders}
              exclusions={ds.exclusions}
              state={ds.summary.fileGuard}
              eventSeq={ds.eventSeq}
              globalSearch={searchQuery}
              onRefresh={() => void ds.refresh()}
            />
          ) : null}

          {activePage === "network-guard" ? (
            <NetworkGuard
              globalSearch={searchQuery}
              initialFilter={networkFilter}
              onRefreshDashboard={() => void ds.refresh()}
            />
          ) : null}
          {activePage === "app-monitor" ? (
            <ApplicationMonitor
              globalSearch={searchQuery}
              onInvestigateProcess={(procName) => {
                setNetworkFilter(procName);
                setActivePage("network-guard");
              }}
            />
          ) : null}
          {activePage === "secret-scanner" ? <SecretScanner /> : null}
          {activePage === "investigations" ? <Investigations /> : null}
          {activePage === "protection-center" ? <ProtectionCenter /> : null}
          {activePage === "reports" ? <SecurityReports /> : null}

          {activePage === "settings" && ds.settings ? (
            <Settings
              settings={ds.settings}
              dbInfo={ds.dbInfo}
              appVersion={ds.appInfo?.version ?? "0.1.0"}
              onRefresh={() => void ds.refresh()}
            />
          ) : null}
        </main>
      </div>
    </div>
  );
}

export default App;
