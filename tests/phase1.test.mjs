import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { DataShieldDatabase } = require("../dist-electron/electron/database/database.js");
const { SettingsRepository } = require("../dist-electron/electron/database/repositories/settingsRepo.js");
const { FoldersRepository } = require("../dist-electron/electron/database/repositories/foldersRepo.js");
const { FileEventsRepository } = require("../dist-electron/electron/database/repositories/fileEventsRepo.js");
const { SecurityEventsRepository } = require("../dist-electron/electron/database/repositories/securityEventsRepo.js");
const { DashboardRepository } = require("../dist-electron/electron/database/repositories/dashboardRepo.js");
const { AuditService } = require("../dist-electron/electron/services/auditService.js");
const { NotificationService } = require("../dist-electron/electron/services/notificationService.js");
const { FileMonitor } = require("../dist-electron/electron/security/fileMonitor.js");

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const EXPECTED_TABLES = [
  "SecurityEvents",
  "FileEvents",
  "NetworkEvents",
  "ProcessEvents",
  "SecretFindings",
  "ThreatAlerts",
  "Investigations",
  "ProtectedFolders",
  "ExcludedFolders",
  "FirewallRules",
  "ApplicationSettings",
  "AuditLogs",
];

async function run() {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "datashield-phase1-"));
  const dbPath = path.join(tempRoot, "data", "datashield.db");
  const watchedDir = path.join(tempRoot, "watched");
  const missingDir = path.join(tempRoot, "does-not-exist");
  fs.mkdirSync(watchedDir, { recursive: true });
  fs.mkdirSync(path.join(watchedDir, "node_modules"), { recursive: true });

  console.log("1. Testing SQLite schema, migrations, integrity, and persistence...");
  let dsDb = new DataShieldDatabase(dbPath);
  const info = dsDb.getInfo();
  assert.equal(info.integrity, "ok", "SQLite integrity check must be ok");
  assert.equal(info.schemaVersion, 1, "Schema version should be 1");
  for (const table of EXPECTED_TABLES) {
    assert.ok(table in info.tableCounts, `Expected table ${table} in DB`);
  }

  let settingsRepo = new SettingsRepository(dsDb.db);
  settingsRepo.update({ debounceMs: 100, hashEnabled: true, maxHashSizeMb: 1, largeChangeMb: 5 });
  assert.equal(settingsRepo.getAll().debounceMs, 100);
  assert.equal(settingsRepo.getAll().localOnlyMode, true, "localOnlyMode must remain enforced");

  let foldersRepo = new FoldersRepository(dsDb.db);
  const added = foldersRepo.addProtected({
    folderPath: watchedDir,
    label: "Temp Watched",
    recursive: true,
    sensitivity: "high",
  });
  const missingFolder = foldersRepo.addProtected({
    folderPath: missingDir,
    label: "Missing Dir",
    recursive: false,
    sensitivity: "standard",
  });

  // Verify persistence across close & reopen
  dsDb.close();
  dsDb = new DataShieldDatabase(dbPath);
  settingsRepo = new SettingsRepository(dsDb.db);
  foldersRepo = new FoldersRepository(dsDb.db);
  assert.equal(settingsRepo.getAll().debounceMs, 100, "Settings must persist after reopen");
  assert.equal(foldersRepo.listProtected().length, 2, "Protected folders must persist after reopen");

  const fileEventsRepo = new FileEventsRepository(dsDb.db);
  const securityEventsRepo = new SecurityEventsRepository(dsDb.db);
  const dashboardRepo = new DashboardRepository(dsDb.db);
  const auditService = new AuditService(dsDb.db);
  const notifications = [];
  const notifService = new NotificationService((req) => notifications.push(req), 100);

  const emitted = [];
  const monitor = new FileMonitor(
    foldersRepo,
    fileEventsRepo,
    securityEventsRepo,
    settingsRepo,
    auditService,
    notifService,
    { onFileEvent: (ev) => emitted.push(ev) }
  );

  console.log("2. Starting File Guard and testing create / modify / rename / ext change / delete / exclusions...");
  const startedState = monitor.start();
  assert.equal(startedState.status, "running");
  assert.equal(startedState.activeWatchers, 1, "Only existing folder should be actively watched");

  const missingStatus = monitor.getProtectedFoldersWithStatus().find((f) => f.id === missingFolder.id);
  assert.equal(missingStatus?.status, "missing", "Missing directory must be reported as missing");

  // Give fs.watch a brief moment to settle
  await wait(200);

  // Excluded directory should be ignored
  const ignoredFile = path.join(watchedDir, "node_modules", "ignored.js");
  fs.writeFileSync(ignoredFile, "console.log('ignore me');");

  // Real create
  const fileA = path.join(watchedDir, "notes.txt");
  const contentA = "hello datashield phase 1";
  fs.writeFileSync(fileA, contentA);
  await wait(350);

  // Real modify
  const contentB = "hello datashield phase 1 modified";
  fs.writeFileSync(fileA, contentB);
  await wait(350);

  // Real rename + extension change (.txt -> .env)
  const fileEnv = path.join(watchedDir, "config.env");
  fs.renameSync(fileA, fileEnv);
  await wait(600);

  // Real delete
  fs.unlinkSync(fileEnv);
  await wait(600);

  // Oversized file should skip SHA-256 (maxHashSizeMb = 1)
  const bigFile = path.join(watchedDir, "big.bin");
  fs.writeFileSync(bigFile, Buffer.alloc(1.2 * 1024 * 1024, 0x41));
  await wait(450);

  monitor.flushNow();

  const allEvents = fileEventsRepo.list({ limit: 100 }).rows;
  const types = new Set(allEvents.map((e) => e.eventType));
  console.log("   Captured event types:", [...types].sort().join(", "));

  assert.ok(!allEvents.some((e) => e.filePath.includes("node_modules")), "Excluded node_modules must be ignored");
  assert.ok(types.has("created") || types.has("modified"), "Should capture file creation/modification");
  assert.ok(types.has("extension_changed") || types.has("renamed"), "Should capture rename/extension change");
  assert.ok(types.has("deleted"), "Should capture file deletion");
  assert.ok(types.has("watcher_error"), "Should record watcher_error for missing directory");

  // Verify real SHA-256 hash on small file event
  const expectedHashB = crypto.createHash("sha256").update(contentB).digest("hex");
  const hashedMatch = allEvents.find((e) => e.sha256 === expectedHashB);
  assert.ok(hashedMatch, "Small file content SHA-256 must match actual digest");

  // Verify oversized file skipped hashing
  const bigEvent = allEvents.find((e) => e.fileName === "big.bin");
  assert.ok(bigEvent, "Should record event for oversized file");
  assert.equal(bigEvent.sha256, null, "Oversized file must skip SHA-256 hashing");

  // Verify dashboard summary counts are real & non-negative
  const totals = dashboardRepo.getTotals();
  assert.equal(totals.fileEvents, allEvents.length);
  assert.ok(totals.suspiciousEvents >= 0);

  console.log("3. Testing pause, resume, stop, retention, clear history, and cleanup...");
  const paused = monitor.pause();
  assert.equal(paused.status, "paused");
  const resumed = monitor.start();
  assert.equal(resumed.status, "running");
  const stopped = monitor.stop();
  assert.equal(stopped.status, "stopped");

  // Toggle folder off
  assert.equal(foldersRepo.setProtectedEnabled(added.id, false), true);
  assert.equal(foldersRepo.listProtected().find((f) => f.id === added.id)?.enabled, false);

  // Retention removes old records without touching fresh ones
  const purged = dsDb.enforceRetention(90);
  assert.equal(purged, 0, "Recent events should remain within 90-day retention");

  // Clear history works and preserves protected folders
  const cleared = dsDb.clearEventHistory();
  assert.ok(cleared > 0, "Clear history should remove recorded events");
  assert.equal(fileEventsRepo.list({ limit: 10 }).total, 0);
  assert.equal(foldersRepo.listProtected().length, 2, "Protected folders must be preserved");

  // Integrity check after operations
  assert.equal(dsDb.checkIntegrity(), "ok");

  console.log("4. Testing uncached deep-folder delete & UpdateService security checks...");
  const deepDir = path.join(watchedDir, "d1", "d2", "d3", "d4", "d5", "d6");
  fs.mkdirSync(deepDir, { recursive: true });
  const deepFile = path.join(deepDir, "deep-secret.txt");
  fs.writeFileSync(deepFile, "deep file beyond depth 4 cache");
  assert.equal(foldersRepo.setProtectedEnabled(added.id, true), true);
  monitor.start();
  await wait(250);
  fs.unlinkSync(deepFile);
  await wait(650);
  monitor.flushNow();
  const deepDeleted = fileEventsRepo
    .list({ limit: 100 })
    .rows.find((e) => e.fileName === "deep-secret.txt" && e.eventType === "deleted");
  assert.ok(deepDeleted, "Deleting a file deeper than startup cache depth must still emit deleted");
  monitor.stop();

  const {
    UpdateService,
    compareSemver,
    normalizeSha256Digest,
  } = require("../dist-electron/electron/services/updateService.js");
  assert.ok(compareSemver("0.1.1", "0.1.0") > 0);
  assert.ok(compareSemver("v1.0.0", "0.9.9") > 0);
  assert.equal(compareSemver("v0.1.1", "0.1.1"), 0);
  assert.equal(
    normalizeSha256Digest("sha256:AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899"),
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
  );
  assert.equal(normalizeSha256Digest("not-a-sha"), null);

  const noEncUpdater = new UpdateService({
    currentVersion: "0.1.1",
    dataDir: path.join(tempRoot, "upd-noenc"),
    secretStore: { isAvailable: () => false, encrypt: (s) => Buffer.from(s), decrypt: (b) => b.toString() },
  });
  assert.equal(noEncUpdater.setToken("github_pat_1234567890").ok, false, "Must refuse plaintext token storage");

  const encUpdater = new UpdateService({
    currentVersion: "0.1.1",
    dataDir: path.join(tempRoot, "upd-enc"),
    secretStore: {
      isAvailable: () => true,
      encrypt: (s) => Buffer.from(s, "utf8").reverse(),
      decrypt: (b) => Buffer.from(b).reverse().toString("utf8"),
    },
  });
  assert.equal(encUpdater.setToken("github_pat_1234567890").ok, true);
  assert.equal(encUpdater.hasSavedToken(), true);
  assert.equal(encUpdater.clearToken().hasSavedToken, false);

  dsDb.close();
  fs.rmSync(tempRoot, { recursive: true, force: true });
  console.log("PHASE1_TESTS_PASSED");
}

run().catch((err) => {
  console.error("PHASE1_TESTS_FAILED:", err);
  process.exit(1);
});
