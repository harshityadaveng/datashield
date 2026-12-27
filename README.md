# DataShield

**Personal Cybersecurity & Data Leak Detection System for Windows**  
Local-only desktop application built with **Electron**, **React**, **TypeScript**, **Vite**, **Tailwind CSS**, **Recharts**, and **SQLite (`better-sqlite3`)**.

---

## Current Milestone: Phase 1 Complete (Awaiting Approval for Phase 2)

### Completed in Phase 1
- **Electron Security Foundation**
  - `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`
  - Strict Content Security Policy (`connect-src 'none'` in production)
  - Explicit least-privilege `contextBridge` API (`window.dataShield`) — no raw `ipcRenderer`, no shell execution, no arbitrary filesystem access exposed to React
  - Zod runtime validation on every IPC handler
  - Permission requests denied, external navigations and popups blocked
  - Single-instance lock and graceful shutdown (flushes queue, closes watchers, checkpoints WAL SQLite database)
  - System tray integration (`Open DataShield`, `Pause/Resume Monitoring`, `Exit`)
- **Local SQLite Database (`%APPDATA%/DataShield/datashield.db`)**
  - Transactional migrations (`SchemaMigrations` v1)
  - All 12 required tables: `SecurityEvents`, `FileEvents`, `NetworkEvents`, `ProcessEvents`, `SecretFindings`, `ThreatAlerts`, `Investigations`, `ProtectedFolders`, `ExcludedFolders`, `FirewallRules`, `ApplicationSettings`, `AuditLogs`
  - WAL mode, foreign keys, `busy_timeout = 5000`, `integrity_check`, retention enforcement, and history clearing
- **Working File Guard**
  - Multi-folder recursive filesystem monitoring via `fs.watch`
  - Add (browse or manual path), remove, enable/disable protected folders
  - Exclusion pattern management (seeded defaults: `node_modules`, `.git/objects`, `__pycache__`)
  - Start / Pause / Stop controls with bounded batching queue (`BoundedEventQueue`)
  - Detects: `created`, `modified`, `deleted`, `renamed`, `extension_changed`, `large_change`, `watcher_error`, `watcher_recovered`
  - Debouncing, duplicate suppression, extension filter, selective streaming SHA-256 hashing (skips files over `maxHashSizeMb`)
  - Missing directory and permission error reporting with periodic recovery attempts
- **Premium Dark UI (No Fake Data)**
  - Fixed collapsible left sidebar with `LOCAL ONLY — ENABLED` indicator and all 9 pages
  - Real `Security Overview` dashboard with live counts, Recharts 24h activity & severity charts, evidence breakdown, module phase list, and empty states when no data exists
  - Functional `File Guard` and `Settings` pages
  - Honest `Pending Phase` views for Phases 2–7 modules

### Pending (Phases 2–8)
- **Phase 2:** Windows Object Auditing / Security Event Log integration (Event IDs 4663/4656) for process/PID attribution on file reads & writes
- **Phase 3:** Local Secret Scanner (API keys, passwords, tokens, JWTs, private keys with strict redaction)
- **Phase 4:** Network Guard (Windows IP Helper API outbound tracking) & Application Monitor (process/signature inspection)
- **Phase 5:** Threat Detector, Risk Engine & Leak Investigation Engine (correlated timelines)
- **Phase 6:** Protection Center (user-approved Windows Firewall rules & read-only Defender status)
- **Phase 7:** Security Reports (redacted PDF/CSV/JSON exports), refined tray/notifications
- **Phase 8:** Performance benchmarking on Windows 11, security testing, and NSIS installer packaging (`DataShield Setup.exe`)

---

## Important Security & Monitoring Limitations
- Phase 1 File Guard uses basic `fs.watch`. It does **not** detect every file read or copy operation and does **not** identify the calling process name or PID. Deep read/access attribution requires Windows Security Auditing in Phase 2 (which requires elevated configuration on Windows 10/11).
- DataShield never uploads files, never transmits secrets, never silently modifies Windows Firewall rules, never disables Windows Defender, and never terminates unfamiliar processes.

---

## Commands
```bash
npm install          # Install dependencies
npm run typecheck    # Type-check renderer & Electron main/preload
npm run build        # Build Vite renderer (dist/) & Electron backend (dist-electron/)
npm run test:phase1  # Run automated SQLite + File Guard integration tests
npm start            # Launch Electron desktop application
npm run dist:win     # Build Windows x64 installer (run on Windows with native rebuild)
```

> **Note on native `better-sqlite3` ABI:** When switching between Node.js (`npm run test:phase1`) and Electron (`npm start` / `dist:win`), ensure `better-sqlite3` is rebuilt for the target runtime (e.g., `npx electron-builder install-app-deps` before launching Electron on Windows).
