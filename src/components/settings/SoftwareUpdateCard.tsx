import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Download,
  ExternalLink,
  KeyRound,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import type { UpdateState } from "../../../electron/types/shared";
import { getBridge } from "../../services/ipcClient";
import { formatBytes, formatTimestamp, truncateHash } from "../../utils/format";
import { Badge } from "../common/Badge";

export const SoftwareUpdateCard: React.FC<{ appVersion: string }> = ({ appVersion }) => {
  const [update, setUpdate] = useState<UpdateState | null>(null);
  const [tokenInput, setTokenInput] = useState("");
  const [showTokenForm, setShowTokenForm] = useState(false);
  const [tokenMsg, setTokenMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [installError, setInstallError] = useState<string | null>(null);

  useEffect(() => {
    const bridge = getBridge();
    void bridge.getUpdateState().then(setUpdate);
    const unsub = bridge.onUpdateStateChanged(setUpdate);
    return unsub;
  }, []);

  const state = update;
  const busy = state?.status === "checking" || state?.status === "downloading" || state?.status === "verifying";

  const handleCheck = async () => {
    setInstallError(null);
    const next = await getBridge().checkForUpdates();
    setUpdate(next);
  };

  const handleDownload = async () => {
    setInstallError(null);
    const next = await getBridge().downloadUpdate();
    setUpdate(next);
  };

  const handleCancel = async () => {
    const next = await getBridge().cancelUpdateDownload();
    setUpdate(next);
  };

  const handleInstall = async () => {
    setInstallError(null);
    const res = await getBridge().installUpdate();
    if (!res.ok) {
      setInstallError(res.error ?? "Failed to launch installer.");
    }
  };

  const handleSaveToken = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await getBridge().setUpdateToken(tokenInput);
    if (res.ok) {
      setTokenInput("");
      setShowTokenForm(false);
      setTokenMsg({ ok: true, text: "Read-only token encrypted and saved locally." });
    } else {
      setTokenMsg({ ok: false, text: res.error ?? "Could not save token." });
    }
  };

  const handleClearToken = async () => {
    await getBridge().clearUpdateToken();
    setTokenMsg({ ok: true, text: "Saved token removed." });
  };

  const statusBadge = () => {
    if (!state) return <Badge>Idle</Badge>;
    switch (state.status) {
      case "up_to_date":
        return <Badge tone="success">Up to date</Badge>;
      case "available":
        return <Badge tone="primary">Update available: v{state.latestVersion}</Badge>;
      case "downloading":
        return <Badge tone="primary">Downloading {state.downloadPercent}%</Badge>;
      case "verifying":
        return <Badge tone="warning">Verifying SHA-256…</Badge>;
      case "downloaded":
        return <Badge tone="success">Ready to install</Badge>;
      case "checking":
        return <Badge tone="neutral">Checking…</Badge>;
      case "auth_required":
        return <Badge tone="warning">Repo private / auth needed</Badge>;
      case "error":
        return <Badge tone="danger">Update error</Badge>;
      default:
        return <Badge>Manual check only</Badge>;
    }
  };

  return (
    <div className="ds-card p-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-sm font-semibold text-white">Software Updates</h2>
            {statusBadge()}
          </div>
          <p className="mt-1 text-xs text-ds-muted">
            Installed version: <span className="font-mono text-white">v{state?.currentVersion ?? appVersion}</span>
            {state?.latestVersion ? (
              <>
                {" · "}Latest: <span className="font-mono text-white">v{state.latestVersion}</span>
              </>
            ) : null}
            {state?.lastCheckedAt ? (
              <>
                {" · "}Last checked: {formatTimestamp(state.lastCheckedAt)}
              </>
            ) : null}
          </p>
          <p className="mt-1 text-[11px] text-ds-muted">
            Manual only — DataShield never phones home automatically. Updates are checked inside the
            Electron main process against GitHub Releases (HTTPS only).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleCheck}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-lg bg-ds-primary px-3.5 py-2 text-xs font-medium text-white hover:bg-[#355cd1] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${state?.status === "checking" ? "animate-spin" : ""}`} />
            {state?.status === "checking" ? "Checking…" : "Check for Updates"}
          </button>

          <button
            type="button"
            onClick={() => void getBridge().openReleasesPage()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-ds-border bg-ds-surface px-3 py-2 text-xs font-medium text-white hover:bg-[#232d3d]"
          >
            <ExternalLink className="h-3.5 w-3.5" />
            Releases Page
          </button>
        </div>
      </div>

      {/* Download progress */}
      {state?.status === "downloading" || state?.status === "verifying" ? (
        <div className="mt-4 rounded-lg border border-ds-border bg-ds-surface/40 p-3.5">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-white">
              {state.status === "verifying"
                ? "Verifying SHA-256 checksum…"
                : `Downloading ${state.assetName ?? "DataShield-Setup.exe"}`}
            </span>
            <span className="font-mono text-ds-muted">
              {formatBytes(state.bytesDownloaded)}
              {state.assetSizeBytes ? ` / ${formatBytes(state.assetSizeBytes)}` : ""}
              {state.speedBytesPerSec > 0 ? ` · ${formatBytes(state.speedBytesPerSec)}/s` : ""}
            </span>
          </div>
          <div className="mt-2 h-2 overflow-hidden rounded-full bg-ds-input">
            <div
              className="h-full rounded-full bg-ds-primary transition-all duration-150"
              style={{ width: `${state.downloadPercent}%` }}
            />
          </div>
          {state.status === "downloading" ? (
            <div className="mt-2 flex justify-end">
              <button
                type="button"
                onClick={handleCancel}
                className="inline-flex items-center gap-1 text-[11px] text-ds-muted hover:text-ds-danger"
              >
                <X className="h-3 w-3" />
                Cancel download
              </button>
            </div>
          ) : null}
        </div>
      ) : null}

      {/* Available update panel */}
      {state?.status === "available" ? (
        <div className="mt-4 rounded-lg border border-ds-primary/35 bg-ds-primary/10 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-xs font-semibold text-white">
                {state.releaseName || `DataShield v${state.latestVersion}`} is ready to download
              </div>
              <div className="mt-0.5 text-[11px] text-ds-muted">
                {state.assetName}
                {state.assetSizeBytes ? ` · ${formatBytes(state.assetSizeBytes)}` : ""}
                {state.expectedSha256 ? ` · SHA-256 verified on download` : ""}
              </div>
            </div>
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 rounded-lg bg-ds-primary px-3.5 py-2 text-xs font-medium text-white hover:bg-[#355cd1]"
            >
              <Download className="h-3.5 w-3.5" />
              Download Update
            </button>
          </div>
          {state.releaseNotes ? (
            <pre className="mt-3 max-h-36 overflow-y-auto whitespace-pre-wrap rounded-lg border border-ds-border/70 bg-ds-bg/70 p-3 font-sans text-[11px] leading-relaxed text-ds-muted">
              {state.releaseNotes}
            </pre>
          ) : null}
        </div>
      ) : null}

      {/* Downloaded & verified panel */}
      {state?.status === "downloaded" ? (
        <div className="mt-4 rounded-lg border border-ds-success/35 bg-ds-success/10 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-ds-success" />
              <div>
                <div className="text-xs font-semibold text-white">
                  DataShield v{state.latestVersion} downloaded &amp; verified
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-ds-muted">
                  SHA-256: {truncateHash(state.verifiedSha256)}
                  {state.expectedSha256 ? " (matched GitHub release digest)" : " (computed locally)"}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={handleInstall}
              className="inline-flex items-center gap-1.5 rounded-lg bg-ds-success px-3.5 py-2 text-xs font-semibold text-[#0B0D12] hover:opacity-90"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Install &amp; Restart
            </button>
          </div>
          <p className="mt-2 text-[11px] text-ds-muted">
            Your SQLite database and protected folders in <code className="font-mono">%APPDATA%/DataShield/</code>{" "}
            are preserved during updates.
          </p>
        </div>
      ) : null}

      {/* Up to date notice */}
      {state?.status === "up_to_date" ? (
        <div className="mt-4 flex items-center gap-2 rounded-lg border border-ds-success/25 bg-ds-success/10 px-3.5 py-2.5 text-xs text-ds-success">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>You are running the latest version (v{state.currentVersion}).</span>
        </div>
      ) : null}

      {/* Errors / auth guidance */}
      {(state?.error || installError) ? (
        <div className="mt-4 rounded-lg border border-ds-warning/35 bg-ds-warning/10 px-3.5 py-2.5 text-xs text-ds-warning">
          {installError ?? state?.error}
        </div>
      ) : null}

      {/* Optional encrypted read-only GitHub token for private repo */}
      <div className="mt-4 border-t border-ds-border/70 pt-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <div className="flex items-center gap-1.5 text-ds-muted">
            <KeyRound className="h-3.5 w-3.5" />
            <span>
              Private repo access:{" "}
              <strong className="text-white">
                {state?.hasSavedToken ? "Encrypted token saved" : "Not configured (public repo mode)"}
              </strong>
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setShowTokenForm((v) => !v)}
              className="text-ds-primary hover:underline"
            >
              {showTokenForm ? "Cancel" : state?.hasSavedToken ? "Replace token" : "Add read-only token"}
            </button>
            {state?.hasSavedToken ? (
              <button
                type="button"
                onClick={handleClearToken}
                className="inline-flex items-center gap-1 text-ds-danger hover:underline"
              >
                <Trash2 className="h-3 w-3" />
                Remove
              </button>
            ) : null}
          </div>
        </div>

        {showTokenForm ? (
          <form onSubmit={handleSaveToken} className="mt-2.5 flex flex-wrap gap-2">
            <input
              type="password"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="github_pat_... (Contents: Read-only)"
              className="ds-input h-8 min-w-[240px] flex-1 px-2.5 font-mono text-xs"
            />
            <button
              type="submit"
              className="rounded-lg border border-ds-border bg-ds-surface px-3 py-1 text-xs font-medium text-white hover:bg-[#232d3d]"
            >
              Encrypt &amp; Save
            </button>
          </form>
        ) : null}
        {tokenMsg ? (
          <p className={`mt-1.5 text-[11px] ${tokenMsg.ok ? "text-ds-success" : "text-ds-danger"}`}>
            {tokenMsg.text}
          </p>
        ) : null}
      </div>
    </div>
  );
};
