import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { DataShieldDatabase } = require("../dist-electron/electron/database/database.js");
const { SettingsRepository } = require("../dist-electron/electron/database/repositories/settingsRepo.js");
const { SecurityEventsRepository } = require("../dist-electron/electron/database/repositories/securityEventsRepo.js");
const {
  NetworkRepository,
  classifyIpScope,
  getServiceLabel,
} = require("../dist-electron/electron/database/repositories/networkRepo.js");
const { ProcessRepository } = require("../dist-electron/electron/database/repositories/processRepo.js");
const { DashboardRepository } = require("../dist-electron/electron/database/repositories/dashboardRepo.js");
const { AuditService } = require("../dist-electron/electron/services/auditService.js");
const { NotificationService } = require("../dist-electron/electron/services/notificationService.js");
const {
  WindowsNetworkService,
  parseNetstatOutput,
} = require("../dist-electron/electron/windows/networkService.js");
const { ProcessMonitor } = require("../dist-electron/electron/security/processMonitor.js");
const { NetworkMonitor } = require("../dist-electron/electron/security/networkMonitor.js");

async function run() {
  console.log("1. Testing Windows netstat -ano parser (IPv4, IPv6, TCP, UDP, skip LISTENING)...");
  const sampleNetstat = `
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1120
  TCP    192.168.1.12:51234     93.184.216.34:443      ESTABLISHED     4520
  TCP    [::1]:55111            [::1]:8080             ESTABLISHED     8888
  TCP    [fe80::1%12]:52000     [2606:2800:220:1:248:1893:25c8:1946]:443  TIME_WAIT  0
  UDP    0.0.0.0:5353           *:*                                    1200
  UDP    192.168.1.12:60000     8.8.8.8:53                             5100
`;
  const parsed = parseNetstatOutput(sampleNetstat);
  assert.equal(parsed.length, 4, "Should skip LISTENING and wildcard *:* entries");
  assert.deepEqual(
    { ip: parsed[0].remoteIp, port: parsed[0].remotePort, pid: parsed[0].pid, proto: parsed[0].protocol },
    { ip: "93.184.216.34", port: 443, pid: 4520, proto: "TCP" }
  );
  assert.equal(parsed[1].remoteIp, "::1");
  assert.equal(parsed[2].remoteIp, "2606:2800:220:1:248:1893:25c8:1946");
  assert.equal(parsed[3].protocol, "UDP");
  assert.equal(parsed[3].remoteIp, "8.8.8.8");

  console.log("2. Testing IP scope classification & well-known service labeling...");
  assert.equal(classifyIpScope("127.0.0.1"), "loopback");
  assert.equal(classifyIpScope("::1"), "loopback");
  assert.equal(classifyIpScope("192.168.1.10"), "private_lan");
  assert.equal(classifyIpScope("10.0.0.5"), "private_lan");
  assert.equal(classifyIpScope("172.16.0.1"), "private_lan");
  assert.equal(classifyIpScope("169.254.1.1"), "link_local");
  assert.equal(classifyIpScope("8.8.8.8"), "public");
  assert.equal(getServiceLabel(443), "HTTPS / TLS");
  assert.equal(getServiceLabel(4444), "Common Reverse Shell Port");

  console.log("3. Testing SQLite migration v2, live local TCP socket tracking, & destination investigation...");
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "datashield-phase4-"));
  const dbPath = path.join(tempRoot, "datashield.db");
  const dsDb = new DataShieldDatabase(dbPath);
  const info = dsDb.getInfo();
  assert.equal(info.schemaVersion, 2);
  assert.ok("NetworkRules" in info.tableCounts);
  assert.ok("DestinationIntel" in info.tableCounts);

  const settingsRepo = new SettingsRepository(dsDb.db);
  const securityRepo = new SecurityEventsRepository(dsDb.db);
  const networkRepo = new NetworkRepository(dsDb.db);
  const processRepo = new ProcessRepository(dsDb.db);
  const dashboardRepo = new DashboardRepository(dsDb.db);
  const auditService = new AuditService(dsDb.db);
  const alertsNotified = [];
  const notifService = new NotificationService((req) => alertsNotified.push(req), 10);

  const collector = new WindowsNetworkService();
  const procMon = new ProcessMonitor(collector, processRepo, settingsRepo);
  const netMon = new NetworkMonitor(
    collector,
    networkRepo,
    securityRepo,
    settingsRepo,
    procMon,
    auditService,
    notifService
  );

  // Spin up a real local loopback TCP server + client belonging to this Node.js PID
  const server = net.createServer((sock) => sock.resume());
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const client = net.createConnection({ host: "127.0.0.1", port });
  await new Promise((resolve) => client.once("connect", resolve));

  try {
    // Poll real OS processes and real OS sockets
    await procMon.pollOnce();
    const procState = procMon.getState();
    assert.ok(procState.runningCount > 0, "Should detect real running processes");
    const selfProc = procMon.getProcessByPid(process.pid);
    assert.ok(selfProc, "Should observe current test runner PID");

    // Add a blocklist monitoring rule targeting our test port to verify alert generation
    const blockRule = networkRepo.addRule({
      ruleType: "block",
      targetType: "port",
      targetValue: String(port),
      reason: "Phase 4 automated test blocklist rule",
    });
    assert.ok(blockRule.id > 0);

    await netMon.pollOnce();
    const netState = netMon.getState();
    assert.ok(netState.activeConnections >= 1, "Should observe live loopback TCP socket");

    const evRes = netMon.listEvents({ search: String(port), liveOnly: true });
    assert.ok(evRes.rows.length >= 1, "Live socket to test server port should appear in listEvents");
    const matched = evRes.rows.find((e) => e.remotePort === port);
    assert.ok(matched, "Matched connection record must exist");
    assert.equal(matched.ipScope, "loopback");
    assert.equal(matched.ruleStatus, "block");
    assert.equal(matched.severity, "high");
    assert.equal(matched.evidenceLabel, "suspicious");
    assert.ok(netState.alertsGenerated >= 1, "Blocklist match must generate real alert");

    // Test local destination investigation
    const inv = netMon.investigateDestination("127.0.0.1", port, "TCP");
    assert.ok(inv, "Destination investigation must return details");
    assert.ok(inv.factsObserved.length >= 3);
    assert.ok(inv.limitations.some((l) => /does NOT prove/i.test(l)));
    assert.equal(inv.destination.ruleStatus, "block");

    // Verify removal of rule switches status back to none
    assert.equal(networkRepo.removeRule(blockRule.id), true);
    await netMon.pollOnce();
    const afterRemove = netMon.listEvents({ search: String(port), liveOnly: true }).rows.find((e) => e.remotePort === port);
    assert.equal(afterRemove?.ruleStatus, "none");

    // Verify 24h network activity chart series has real count
    const series = dashboardRepo.getNetworkActivityLast24Hours();
    assert.equal(series.length, 24);
    assert.ok(series.reduce((sum, p) => sum + p.count, 0) >= 1);

    // Pause / Stop cleanly
    assert.equal(netMon.pause().status, "paused");
    assert.equal(netMon.stop().status, "stopped");
    assert.equal(procMon.stop().status, "stopped");
    assert.equal(dsDb.checkIntegrity(), "ok");
  } finally {
    client.destroy();
    await new Promise((resolve) => server.close(resolve));
    dsDb.close();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }

  console.log("PHASE4_TESTS_PASSED");
}

run().catch((err) => {
  console.error("PHASE4_TESTS_FAILED:", err);
  process.exit(1);
});
