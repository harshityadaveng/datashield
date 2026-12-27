import { contextBridge, ipcRenderer } from "electron";
import type { DataShieldApi, FileEventRecord, FileGuardState, UpdateState } from "./types/shared";

/**
 * Explicit, least-privilege contextBridge API.
 * Never exposes raw ipcRenderer, Node.js modules, arbitrary shell execution, or generic fs access.
 */
const api: DataShieldApi = {
  getAppInfo: () => ipcRenderer.invoke("app:getInfo"),
  getDashboardSummary: () => ipcRenderer.invoke("dashboard:getSummary"),
  getFileGuardState: () => ipcRenderer.invoke("file:getState"),
  listProtectedFolders: () => ipcRenderer.invoke("file:listProtectedFolders"),
  pickFolder: () => ipcRenderer.invoke("file:pickFolder"),
  addProtectedFolder: (input) => ipcRenderer.invoke("file:addProtectedFolder", input),
  removeProtectedFolder: (id) => ipcRenderer.invoke("file:removeProtectedFolder", id),
  toggleProtectedFolder: (id, enabled) =>
    ipcRenderer.invoke("file:toggleProtectedFolder", { id, enabled }),
  listExcludedFolders: () => ipcRenderer.invoke("file:listExcludedFolders"),
  addExcludedFolder: (input) => ipcRenderer.invoke("file:addExcludedFolder", input),
  removeExcludedFolder: (id) => ipcRenderer.invoke("file:removeExcludedFolder", id),
  startFileGuard: () => ipcRenderer.invoke("file:start"),
  pauseFileGuard: () => ipcRenderer.invoke("file:pause"),
  stopFileGuard: () => ipcRenderer.invoke("file:stop"),
  listFileEvents: (filter) => ipcRenderer.invoke("file:listEvents", filter),
  getSettings: () => ipcRenderer.invoke("settings:get"),
  updateSettings: (patch) => ipcRenderer.invoke("settings:update", patch),
  getDatabaseInfo: () => ipcRenderer.invoke("db:getInfo"),
  clearEventHistory: () => ipcRenderer.invoke("db:clearEventHistory"),
  getUpdateState: () => ipcRenderer.invoke("update:getState"),
  checkForUpdates: () => ipcRenderer.invoke("update:check"),
  downloadUpdate: () => ipcRenderer.invoke("update:download"),
  cancelUpdateDownload: () => ipcRenderer.invoke("update:cancel"),
  installUpdate: () => ipcRenderer.invoke("update:install"),
  openReleasesPage: () => ipcRenderer.invoke("update:openReleases"),
  setUpdateToken: (token) => ipcRenderer.invoke("update:setToken", token),
  clearUpdateToken: () => ipcRenderer.invoke("update:clearToken"),
  onFileEvent: (cb) => {
    const listener = (_event: Electron.IpcRendererEvent, payload: FileEventRecord) => {
      cb(payload);
    };
    ipcRenderer.on("file:event", listener);
    return () => ipcRenderer.removeListener("file:event", listener);
  },
  onStatusChanged: (cb) => {
    const listener = (_event: Electron.IpcRendererEvent, payload: FileGuardState) => {
      cb(payload);
    };
    ipcRenderer.on("file:status", listener);
    return () => ipcRenderer.removeListener("file:status", listener);
  },
  onUpdateStateChanged: (cb) => {
    const listener = (_event: Electron.IpcRendererEvent, payload: UpdateState) => {
      cb(payload);
    };
    ipcRenderer.on("update:state", listener);
    return () => ipcRenderer.removeListener("update:state", listener);
  },
  getPhaseStatus: (module) => {
    if (module === "network") return ipcRenderer.invoke("network:getPhaseStatus");
    if (module === "scanner") return ipcRenderer.invoke("scanner:getPhaseStatus");
    return ipcRenderer.invoke("protection:getPhaseStatus");
  },
};

contextBridge.exposeInMainWorld("dataShield", api);
