import { app, BrowserWindow, Menu, Notification, safeStorage, session, Tray, nativeImage } from "electron";
import path from "path";
import { DataShieldDatabase } from "./database/database";
import { DashboardRepository } from "./database/repositories/dashboardRepo";
import { FileEventsRepository } from "./database/repositories/fileEventsRepo";
import { FoldersRepository } from "./database/repositories/foldersRepo";
import { NetworkRepository } from "./database/repositories/networkRepo";
import { ProcessRepository } from "./database/repositories/processRepo";
import { SecurityEventsRepository } from "./database/repositories/securityEventsRepo";
import { SettingsRepository } from "./database/repositories/settingsRepo";
import { registerAllIpcHandlers } from "./ipc/registerAll";
import { FileMonitor } from "./security/fileMonitor";
import { NetworkMonitor } from "./security/networkMonitor";
import { ProcessMonitor } from "./security/processMonitor";
import { ProtectionService } from "./security/protectionService";
import { SecretScanner } from "./security/secretScanner";
import { AuditService } from "./services/auditService";
import { NotificationService } from "./services/notificationService";
import { UpdateService } from "./services/updateService";
import { DefenderService } from "./windows/defenderService";
import { FirewallService } from "./windows/firewallService";
import { WindowsNetworkService } from "./windows/networkService";

const isDev = Boolean(process.env.VITE_DEV_SERVER_URL);
const APP_NAME = "DataShield";

let mainWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let isQuitting = false;
let db: DataShieldDatabase | null = null;
let fileMonitor: FileMonitor | null = null;
let networkMonitor: NetworkMonitor | null = null;
let processMonitor: ProcessMonitor | null = null;
let settingsRepo: SettingsRepository | null = null;

function resolveDataDir(): string {
  // Windows target: %APPDATA%/DataShield/
  const appData = process.env.APPDATA;
  if (process.platform === "win32" && appData) {
    return path.join(appData, APP_NAME);
  }
  return app.getPath("userData");
}

function getIconPath(): string {
  if (app.isPackaged) {
    return path.join(process.resourcesPath, "icons", "datashield.ico");
  }
  return path.join(__dirname, "..", "..", "resources", "icons", "datashield.ico");
}

function createWindow(): void {
  const preloadPath = path.join(__dirname, "preload.js");
  mainWindow = new BrowserWindow({
    width: 1320,
    height: 860,
    minWidth: 1024,
    minHeight: 680,
    backgroundColor: "#0B0D12",
    title: APP_NAME,
    show: false,
    autoHideMenuBar: true,
    icon: getIconPath(),
    webPreferences: {
      preload: preloadPath,
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      spellcheck: false,
    },
  });

  // Block external navigations and popup windows
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  mainWindow.webContents.on("will-navigate", (event, url) => {
    const allowedDevOrigin = process.env.VITE_DEV_SERVER_URL;
    if (isDev && allowedDevOrigin && url.startsWith(allowedDevOrigin)) {
      return;
    }
    if (url.startsWith("file://")) {
      return;
    }
    event.preventDefault();
  });

  mainWindow.once("ready-to-show", () => {
    const startMinimized = settingsRepo?.getAll().startMinimized ?? false;
    if (!startMinimized) {
      mainWindow?.show();
    }
  });

  mainWindow.on("close", (event) => {
    const minimizeToTray = settingsRepo?.getAll().minimizeToTray ?? true;
    if (!isQuitting && minimizeToTray && tray) {
      event.preventDefault();
      mainWindow?.hide();
    }
  });

  mainWindow.on("closed", () => {
    mainWindow = null;
  });

  if (isDev && process.env.VITE_DEV_SERVER_URL) {
    void mainWindow.loadURL(process.env.VITE_DEV_SERVER_URL);
  } else {
    void mainWindow.loadFile(path.join(__dirname, "..", "..", "dist", "index.html"));
  }
}

function setupTray(): void {
  try {
    const icon = nativeImage.createFromPath(getIconPath());
    tray = new Tray(icon.isEmpty() ? nativeImage.createEmpty() : icon);
    tray.setToolTip(`${APP_NAME} — Local Security Monitor`);
    updateTrayMenu();
    tray.on("double-click", () => {
      mainWindow?.show();
      mainWindow?.focus();
    });
  } catch {
    tray = null;
  }
}

function updateTrayMenu(): void {
  if (!tray || !fileMonitor) return;
  const state = fileMonitor.getState();
  const isRunning = state.status === "running";
  const menu = Menu.buildFromTemplate([
    {
      label: `Open ${APP_NAME}`,
      click: () => {
        if (!mainWindow) {
          createWindow();
        } else {
          mainWindow.show();
          mainWindow.focus();
        }
      },
    },
    { type: "separator" },
    {
      label: `Status: ${state.status.toUpperCase()} (${state.activeWatchers} watched)`,
      enabled: false,
    },
    {
      label: isRunning ? "Pause Monitoring" : "Resume Monitoring",
      click: () => {
        if (!fileMonitor) return;
        if (isRunning) {
          fileMonitor.pause();
        } else {
          fileMonitor.start();
        }
        updateTrayMenu();
      },
    },
    { type: "separator" },
    {
      label: "Exit",
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  ]);
  tray.setContextMenu(menu);
}

function applySecurityPolicies(): void {
  // Deny all browser permission requests (camera, microphone, geolocation, etc.)
  session.defaultSession.setPermissionRequestHandler((_webContents, _permission, callback) => {
    callback(false);
  });

  // Enforce strict Content Security Policy header on all responses
  const csp = isDev
    ? "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' http://127.0.0.1:* ws://127.0.0.1:*; object-src 'none'; base-uri 'self'; form-action 'none';"
    : "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'self'; form-action 'none';";

  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        "Content-Security-Policy": [csp],
      },
    });
  });
}

function bootstrap(): void {
  app.setName(APP_NAME);
  app.setAppUserModelId("com.datashield.personal");

  applySecurityPolicies();

  const dataDir = resolveDataDir();
  const dbPath = path.join(dataDir, "datashield.db");

  db = new DataShieldDatabase(dbPath);
  settingsRepo = new SettingsRepository(db.db);
  const foldersRepo = new FoldersRepository(db.db);
  const fileEventsRepo = new FileEventsRepository(db.db);
  const securityEventsRepo = new SecurityEventsRepository(db.db);
  const dashboardRepo = new DashboardRepository(db.db);
  const auditService = new AuditService(db.db);

  // Enforce configured retention policy on startup
  const currentSettings = settingsRepo.getAll();
  db.enforceRetention(currentSettings.retentionDays);

  const notificationService = new NotificationService((req) => {
    if (!Notification.isSupported()) return;
    new Notification({
      title: req.title,
      body: req.body,
      silent: req.urgency === "low",
    }).show();
  });
  notificationService.setEnabled(currentSettings.notificationsEnabled);

  fileMonitor = new FileMonitor(
    foldersRepo,
    fileEventsRepo,
    securityEventsRepo,
    settingsRepo,
    auditService,
    notificationService,
    {
      onFileEvent: (event) => {
        if (mainWindow && !mainWindow.isDestroyed() && !mainWindow.isMinimized()) {
          mainWindow.webContents.send("file:event", event);
        }
      },
      onStatusChanged: (state) => {
        if (mainWindow && !mainWindow.isDestroyed()) {
          mainWindow.webContents.send("file:status", state);
        }
        updateTrayMenu();
      },
    }
  );

  const windowsNetworkService = new WindowsNetworkService();
  const networkRepo = new NetworkRepository(db.db);
  const processRepo = new ProcessRepository(db.db);
  processMonitor = new ProcessMonitor(windowsNetworkService, processRepo, settingsRepo);
  networkMonitor = new NetworkMonitor(
    windowsNetworkService,
    networkRepo,
    securityEventsRepo,
    settingsRepo,
    processMonitor,
    auditService,
    notificationService,
    {
      onStateChanged: (state) => {
        if (mainWindow && !mainWindow.isDestroyed() && !mainWindow.isMinimized()) {
          mainWindow.webContents.send("network:updated", state);
        }
      },
    }
  );
  const secretScanner = new SecretScanner();
  const protectionService = new ProtectionService();
  const updateService = new UpdateService({
    currentVersion: app.getVersion(),
    dataDir,
    secretStore: {
      isAvailable: () => safeStorage.isEncryptionAvailable(),
      encrypt: (plain) => safeStorage.encryptString(plain),
      decrypt: (cipher) => safeStorage.decryptString(cipher),
    },
    onStateChanged: (state) => {
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send("update:state", state);
      }
    },
    onBeforeInstallQuit: () => {
      isQuitting = true;
      app.quit();
    },
  });
  const firewallService = new FirewallService();
  const defenderService = new DefenderService();

  registerAllIpcHandlers({
    appVersion: app.getVersion(),
    dataDir,
    database: db,
    dashboardRepo,
    foldersRepo,
    fileEventsRepo,
    securityEventsRepo,
    settingsRepo,
    fileMonitor,
    auditService,
    networkMonitor,
    processMonitor,
    networkRepo,
    secretScanner,
    protectionService,
    updateService,
    firewallService,
    defenderService,
    windowsNetworkService,
    getWindow: () => mainWindow,
    onSettingsUpdated: () => updateTrayMenu(),
  });

  if (currentSettings.fileMonitorEnabled) {
    fileMonitor.start();
  }
  if (currentSettings.processMonitorEnabled) {
    processMonitor.start();
  }
  if (currentSettings.networkMonitorEnabled) {
    networkMonitor.start();
  }

  setupTray();
  createWindow();
}

const gotSingleInstanceLock = app.requestSingleInstanceLock();
if (!gotSingleInstanceLock) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });

  app.whenReady().then(bootstrap);
}

app.on("before-quit", () => {
  isQuitting = true;
  fileMonitor?.stop();
  networkMonitor?.stop();
  processMonitor?.stop();
  db?.close();
  db = null;
});

app.on("window-all-closed", () => {
  const minimizeToTray = settingsRepo?.getAll().minimizeToTray ?? true;
  if (!minimizeToTray || !tray) {
    app.quit();
  }
});

app.on("activate", () => {
  if (BrowserWindow.getAllWindows().length === 0) {
    createWindow();
  }
});
