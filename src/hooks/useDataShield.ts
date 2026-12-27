import { useCallback, useEffect, useState } from "react";
import type {
  ApplicationSettings,
  DashboardSummary,
  DatabaseInfo,
  ExcludedFolder,
  FileEventRecord,
  FileGuardState,
  ProtectedFolder,
} from "../../electron/types/shared";
import { getBridge, isElectronAvailable } from "../services/ipcClient";

export function useDataShield() {
  const available = isElectronAvailable();
  const [appInfo, setAppInfo] = useState<{
    version: string;
    platform: string;
    dataDir: string;
    localOnly: boolean;
  } | null>(null);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [folders, setFolders] = useState<ProtectedFolder[]>([]);
  const [exclusions, setExclusions] = useState<ExcludedFolder[]>([]);
  const [settings, setSettings] = useState<ApplicationSettings | null>(null);
  const [dbInfo, setDbInfo] = useState<DatabaseInfo | null>(null);
  const [liveEvents, setLiveEvents] = useState<FileEventRecord[]>([]);
  const [eventSeq, setEventSeq] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(available);

  const refresh = useCallback(async () => {
    if (!available) return;
    try {
      const bridge = getBridge();
      const [info, sum, prot, excl, cfg, db] = await Promise.all([
        bridge.getAppInfo(),
        bridge.getDashboardSummary(),
        bridge.listProtectedFolders(),
        bridge.listExcludedFolders(),
        bridge.getSettings(),
        bridge.getDatabaseInfo(),
      ]);
      setAppInfo(info);
      setSummary(sum);
      setFolders(prot);
      setExclusions(excl);
      setSettings(cfg);
      setDbInfo(db);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [available]);

  useEffect(() => {
    if (!available) {
      setLoading(false);
      return;
    }
    void refresh();
    const bridge = getBridge();

    const unsubEvent = bridge.onFileEvent((event) => {
      setLiveEvents((prev) => [event, ...prev].slice(0, 150));
      setEventSeq((n) => n + 1);
    });

    const unsubStatus = bridge.onStatusChanged((state: FileGuardState) => {
      setSummary((prev) => (prev ? { ...prev, fileGuard: state } : prev));
    });

    const interval = window.setInterval(() => {
      void bridge
        .getDashboardSummary()
        .then((sum) => setSummary(sum))
        .catch(() => {});
    }, 5000);

    return () => {
      unsubEvent();
      unsubStatus();
      window.clearInterval(interval);
    };
  }, [available, refresh]);

  return {
    available,
    loading,
    error,
    appInfo,
    summary,
    folders,
    exclusions,
    settings,
    dbInfo,
    liveEvents,
    eventSeq,
    refresh,
  };
}
