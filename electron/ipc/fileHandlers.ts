import { dialog, ipcMain, type BrowserWindow } from "electron";
import fs from "fs";
import path from "path";
import type { FoldersRepository } from "../database/repositories/foldersRepo";
import type { FileEventsRepository } from "../database/repositories/fileEventsRepo";
import type { FileMonitor } from "../security/fileMonitor";
import type { AuditService } from "../services/auditService";
import {
  addExcludedFolderSchema,
  addProtectedFolderSchema,
  fileEventsFilterSchema,
  positiveIntSchema,
  toggleFolderSchema,
} from "./validators";

export interface FileHandlerDeps {
  foldersRepo: FoldersRepository;
  fileEventsRepo: FileEventsRepository;
  fileMonitor: FileMonitor;
  auditService: AuditService;
  getWindow: () => BrowserWindow | null;
}

export function registerFileHandlers(deps: FileHandlerDeps): void {
  ipcMain.handle("file:getState", () => deps.fileMonitor.getState());

  ipcMain.handle("file:listProtectedFolders", () =>
    deps.fileMonitor.getProtectedFoldersWithStatus()
  );

  ipcMain.handle("file:pickFolder", async () => {
    const win = deps.getWindow();
    const res = win
      ? await dialog.showOpenDialog(win, {
          title: "Select Protected Folder",
          properties: ["openDirectory", "dontAddToRecent"],
        })
      : await dialog.showOpenDialog({
          title: "Select Protected Folder",
          properties: ["openDirectory", "dontAddToRecent"],
        });
    if (res.canceled || res.filePaths.length === 0) return null;
    return res.filePaths[0];
  });

  ipcMain.handle("file:addProtectedFolder", (_event, rawInput: unknown) => {
    const parsed = addProtectedFolderSchema.safeParse(rawInput);
    if (!parsed.success) {
      return { ok: false, error: parsed.error.issues[0]?.message ?? "Invalid folder input" };
    }
    const resolved = path.resolve(parsed.data.path);
    try {
      const stat = fs.statSync(resolved);
      if (!stat.isDirectory()) {
        return { ok: false, error: "Selected path is not a directory" };
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      return {
        ok: false,
        error:
          code === "ENOENT"
            ? "Directory does not exist"
            : code === "EACCES" || code === "EPERM"
              ? "Permission denied accessing directory"
              : "Could not inspect directory",
      };
    }

    try {
      const folder = deps.foldersRepo.addProtected({
        folderPath: resolved,
        label: parsed.data.label,
        recursive: parsed.data.recursive,
        sensitivity: parsed.data.sensitivity,
      });
      deps.fileMonitor.reloadConfig();
      deps.auditService.record({
        actor: "user",
        action: "protected_folder_added",
        target: folder.path,
        outcome: "ok",
      });
      const updated = deps.fileMonitor
        .getProtectedFoldersWithStatus()
        .find((f) => f.id === folder.id);
      return { ok: true, folder: updated ?? folder };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/UNIQUE constraint/i.test(msg)) {
        return { ok: false, error: "That folder is already in your protected list" };
      }
      return { ok: false, error: "Failed to save protected folder" };
    }
  });

  ipcMain.handle("file:removeProtectedFolder", (_event, rawId: unknown) => {
    const parsed = positiveIntSchema.safeParse(rawId);
    if (!parsed.success) return { ok: false };
    const existing = deps.foldersRepo.listProtected().find((f) => f.id === parsed.data);
    const ok = deps.foldersRepo.removeProtected(parsed.data);
    if (ok) {
      deps.fileMonitor.reloadConfig();
      deps.auditService.record({
        actor: "user",
        action: "protected_folder_removed",
        target: existing?.path ?? String(parsed.data),
        outcome: "ok",
      });
    }
    return { ok };
  });

  ipcMain.handle("file:toggleProtectedFolder", (_event, rawInput: unknown) => {
    const parsed = toggleFolderSchema.safeParse(rawInput);
    if (!parsed.success) return { ok: false };
    const ok = deps.foldersRepo.setProtectedEnabled(parsed.data.id, parsed.data.enabled);
    if (ok) {
      deps.fileMonitor.reloadConfig();
      deps.auditService.record({
        actor: "user",
        action: parsed.data.enabled ? "protected_folder_enabled" : "protected_folder_disabled",
        target: String(parsed.data.id),
        outcome: "ok",
      });
    }
    return { ok };
  });

  ipcMain.handle("file:listExcludedFolders", () => deps.foldersRepo.listExcluded());

  ipcMain.handle("file:addExcludedFolder", (_event, rawInput: unknown) => {
    const parsed = addExcludedFolderSchema.safeParse(rawInput);
    if (!parsed.success) {
      return { ok: false, error: parsed.error.issues[0]?.message ?? "Invalid exclusion pattern" };
    }
    try {
      const exclusion = deps.foldersRepo.addExcluded(parsed.data.pattern, parsed.data.reason);
      deps.fileMonitor.reloadConfig();
      deps.auditService.record({
        actor: "user",
        action: "exclusion_added",
        target: exclusion.pattern,
        outcome: "ok",
      });
      return { ok: true, exclusion };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/UNIQUE constraint/i.test(msg)) {
        return { ok: false, error: "That exclusion pattern already exists" };
      }
      return { ok: false, error: "Failed to save exclusion pattern" };
    }
  });

  ipcMain.handle("file:removeExcludedFolder", (_event, rawId: unknown) => {
    const parsed = positiveIntSchema.safeParse(rawId);
    if (!parsed.success) return { ok: false };
    const ok = deps.foldersRepo.removeExcluded(parsed.data);
    if (ok) {
      deps.fileMonitor.reloadConfig();
      deps.auditService.record({
        actor: "user",
        action: "exclusion_removed",
        target: String(parsed.data),
        outcome: "ok",
      });
    }
    return { ok };
  });

  ipcMain.handle("file:start", () => deps.fileMonitor.start());
  ipcMain.handle("file:pause", () => deps.fileMonitor.pause());
  ipcMain.handle("file:stop", () => deps.fileMonitor.stop());

  ipcMain.handle("file:listEvents", (_event, rawFilter: unknown) => {
    const parsed = fileEventsFilterSchema.safeParse(rawFilter);
    if (!parsed.success) {
      return { rows: [], total: 0 };
    }
    return deps.fileEventsRepo.list(parsed.data ?? {});
  });
}
