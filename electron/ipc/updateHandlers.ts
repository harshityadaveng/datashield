import { ipcMain, shell } from "electron";
import { z } from "zod";
import { RELEASES_PAGE_URL, type UpdateService } from "../services/updateService";
import type { AuditService } from "../services/auditService";

const tokenSchema = z.string().trim().min(10).max(300);

export function registerUpdateHandlers(deps: {
  updateService: UpdateService;
  auditService: AuditService;
}): void {
  ipcMain.handle("update:getState", () => deps.updateService.getState());

  ipcMain.handle("update:check", async () => {
    const state = await deps.updateService.checkForUpdates();
    deps.auditService.record({
      actor: "user",
      action: "update_check",
      target: state.latestVersion ? `v${state.latestVersion}` : "github-releases",
      outcome: state.status === "error" || state.status === "auth_required" ? "error" : "ok",
      details: state.status,
    });
    return state;
  });

  ipcMain.handle("update:download", async () => {
    deps.auditService.record({
      actor: "user",
      action: "update_download_started",
      target: deps.updateService.getState().assetName ?? "DataShield-Setup.exe",
      outcome: "ok",
    });
    return deps.updateService.downloadUpdate();
  });

  ipcMain.handle("update:cancel", () => deps.updateService.cancelDownload());

  ipcMain.handle("update:install", () => {
    const res = deps.updateService.installUpdate();
    deps.auditService.record({
      actor: "user",
      action: "update_install_launched",
      target: deps.updateService.getState().latestVersion ?? "unknown",
      outcome: res.ok ? "ok" : "error",
      details: res.error ?? null,
    });
    return res;
  });

  ipcMain.handle("update:openReleases", async () => {
    const candidate = deps.updateService.getState().releaseUrl || RELEASES_PAGE_URL;
    const safeUrl = candidate.startsWith("https://github.com/harshityadaveng/datashield/releases")
      ? candidate
      : RELEASES_PAGE_URL;
    await shell.openExternal(safeUrl);
    return { ok: true };
  });

  ipcMain.handle("update:setToken", (_event, rawToken: unknown) => {
    const parsed = tokenSchema.safeParse(rawToken);
    if (!parsed.success) {
      return {
        ok: false,
        hasSavedToken: deps.updateService.hasSavedToken(),
        error: "Enter a valid GitHub token (at least 10 characters).",
      };
    }
    const res = deps.updateService.setToken(parsed.data);
    deps.auditService.record({
      actor: "user",
      action: "update_token_saved",
      outcome: res.ok ? "ok" : "error",
      details: res.error ?? "encrypted via safeStorage",
    });
    return res;
  });

  ipcMain.handle("update:clearToken", () => {
    const res = deps.updateService.clearToken();
    deps.auditService.record({
      actor: "user",
      action: "update_token_cleared",
      outcome: "ok",
    });
    return res;
  });
}
