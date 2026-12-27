import { execFile } from "child_process";
import fs from "fs";
import path from "path";
import { promisify } from "util";

const execFileAsync = promisify(execFile);

export interface RawConnectionSnapshot {
  protocol: "TCP" | "UDP";
  localIp: string;
  localPort: number;
  remoteIp: string;
  remotePort: number;
  state: string;
  pid: number | null;
}

export interface RawProcessSnapshot {
  pid: number;
  processName: string;
  executablePath: string | null;
  memoryBytes: number | null;
  cpuSeconds: number | null;
  publisher: string | null;
  isSigned: boolean | null;
  signatureStatus: string | null;
}

function parseEndpoint(endpoint: string): { ip: string; port: number } | null {
  const trimmed = endpoint.trim();
  if (!trimmed || trimmed === "*:*") return null;

  // IPv6 bracket form: [::1]:443 or [fe80::1%12]:443
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.lastIndexOf("]");
    if (closeIdx === -1) return null;
    let ip = trimmed.slice(1, closeIdx);
    const scopeIdx = ip.indexOf("%");
    if (scopeIdx !== -1) ip = ip.slice(0, scopeIdx);
    const portStr = trimmed.slice(closeIdx + 2);
    const port = Number.parseInt(portStr, 10);
    if (!Number.isFinite(port)) return null;
    return { ip, port };
  }

  const colonIdx = trimmed.lastIndexOf(":");
  if (colonIdx === -1) return null;
  const ip = trimmed.slice(0, colonIdx);
  const portStr = trimmed.slice(colonIdx + 1);
  if (portStr === "*") return { ip, port: 0 };
  const port = Number.parseInt(portStr, 10);
  if (!Number.isFinite(port)) return null;
  return { ip, port };
}

function parseHexIpv4(hex: string): string {
  const bytes = [
    Number.parseInt(hex.slice(6, 8), 16),
    Number.parseInt(hex.slice(4, 6), 16),
    Number.parseInt(hex.slice(2, 4), 16),
    Number.parseInt(hex.slice(0, 2), 16),
  ];
  return bytes.join(".");
}

function parseHexIpv6(hex: string): string {
  if (hex.length !== 32) return hex;
  // Detect IPv4-mapped IPv6 ::ffff:a.b.c.d
  if (hex.slice(0, 24).toUpperCase() === "0000000000000000FFFF0000") {
    return parseHexIpv4(hex.slice(24, 32));
  }
  const groups: string[] = [];
  for (let i = 0; i < 32; i += 8) {
    const word = hex.slice(i, i + 8);
    // Little-endian 32-bit words on x86/x64 Linux
    groups.push(word.slice(6, 8) + word.slice(4, 6));
    groups.push(word.slice(2, 4) + word.slice(0, 2));
  }
  const normalized = groups.map((g) => g.replace(/^0+/, "") || "0").join(":");
  if (normalized === "0:0:0:0:0:0:0:1") return "::1";
  if (normalized === "0:0:0:0:0:0:0:0") return "::";
  return normalized;
}

const LINUX_TCP_STATES: Record<string, string> = {
  "01": "ESTABLISHED",
  "02": "SYN_SENT",
  "03": "SYN_RECV",
  "04": "FIN_WAIT1",
  "05": "FIN_WAIT2",
  "06": "TIME_WAIT",
  "07": "CLOSE",
  "08": "CLOSE_WAIT",
  "09": "LAST_ACK",
  "0A": "LISTEN",
  "0B": "CLOSING",
};

/**
 * Pure parser exported for unit tests across platforms.
 */
export function parseNetstatOutput(output: string): RawConnectionSnapshot[] {
  const results: RawConnectionSnapshot[] = [];
  const lines = output.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    const protoRaw = parts[0]?.toUpperCase();
    if (protoRaw !== "TCP" && protoRaw !== "UDP") continue;

    if (protoRaw === "TCP" && parts.length >= 5) {
      const local = parseEndpoint(parts[1]);
      const remote = parseEndpoint(parts[2]);
      const state = parts[3].toUpperCase();
      const pid = Number.parseInt(parts[4], 10);
      if (!local || !remote) continue;
      // Focus on active / outbound sockets; skip pure listeners & unbound zeros
      if (state === "LISTENING" || remote.port === 0 || remote.ip === "0.0.0.0" || remote.ip === "::") {
        continue;
      }
      results.push({
        protocol: "TCP",
        localIp: local.ip,
        localPort: local.port,
        remoteIp: remote.ip,
        remotePort: remote.port,
        state,
        pid: Number.isFinite(pid) ? pid : null,
      });
    } else if (protoRaw === "UDP" && parts.length >= 4) {
      const local = parseEndpoint(parts[1]);
      const remote = parseEndpoint(parts[2]);
      const pid = Number.parseInt(parts[3], 10);
      if (!local || !remote) continue;
      if (remote.port === 0 || remote.ip === "*" || remote.ip === "0.0.0.0" || remote.ip === "::") {
        continue;
      }
      results.push({
        protocol: "UDP",
        localIp: local.ip,
        localPort: local.port,
        remoteIp: remote.ip,
        remotePort: remote.port,
        state: "ACTIVE",
        pid: Number.isFinite(pid) ? pid : null,
      });
    }
  }
  return results;
}

/**
 * Cross-platform read-only network & process collector.
 *
 * - On Windows 10/11: uses `netstat.exe -ano` (IP Helper API wrapper, zero admin required, windowsHide: true)
 *   plus cached PowerShell process metadata and Authenticode signature checks ONLY for unseen executable paths.
 * - On Linux (used for dev & automated testing): reads `/proc/net/{tcp,tcp6,udp,udp6}` and `/proc/<pid>/*`.
 * - Never executes arbitrary user-provided shell strings.
 */
export class WindowsNetworkService {
  private readonly signatureCache = new Map<
    string,
    { publisher: string | null; isSigned: boolean | null; status: string | null }
  >();
  private lastWindowsSigLookupMs = 0;

  public isSupported(): boolean {
    return process.platform === "win32" || process.platform === "linux";
  }

  public getCollectorSource(): string {
    if (process.platform === "win32") {
      return "Windows IP Helper (netstat -ano + cached process/Authenticode metadata)";
    }
    if (process.platform === "linux") {
      return "Linux /proc/net socket tables (dev/test collector)";
    }
    return `Unsupported platform (${process.platform})`;
  }

  public getStatus(): { supported: boolean; phase: number; status: "active" | "pending"; reason: string } {
    return {
      supported: this.isSupported(),
      phase: 4,
      status: this.isSupported() ? "active" : "pending",
      reason: this.isSupported()
        ? this.getCollectorSource()
        : `Live socket collection is unavailable on ${process.platform}.`,
    };
  }

  public async collectConnections(): Promise<RawConnectionSnapshot[]> {
    if (process.platform === "win32") {
      const { stdout } = await execFileAsync("netstat.exe", ["-ano"], {
        windowsHide: true,
        timeout: 8000,
        maxBuffer: 8 * 1024 * 1024,
      });
      return parseNetstatOutput(stdout);
    }
    if (process.platform === "linux") {
      return this.collectLinuxConnections();
    }
    return [];
  }

  public async collectProcesses(): Promise<RawProcessSnapshot[]> {
    if (process.platform === "win32") {
      return this.collectWindowsProcesses();
    }
    if (process.platform === "linux") {
      return this.collectLinuxProcesses();
    }
    return [];
  }

  private async collectWindowsProcesses(): Promise<RawProcessSnapshot[]> {
    const script =
      "Get-Process | Select-Object Id,Name,Path,WorkingSet64,CPU | ConvertTo-Json -Compress";
    const { stdout } = await execFileAsync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script],
      {
        windowsHide: true,
        timeout: 12_000,
        maxBuffer: 12 * 1024 * 1024,
      }
    );
    const trimmed = stdout.trim();
    if (!trimmed) return [];
    const parsed = JSON.parse(trimmed) as
      | Array<{ Id: number; Name: string; Path?: string | null; WorkingSet64?: number | null; CPU?: number | null }>
      | { Id: number; Name: string; Path?: string | null; WorkingSet64?: number | null; CPU?: number | null };
    const list = Array.isArray(parsed) ? parsed : [parsed];

    // Opportunistically resolve Authenticode signatures for up to 10 new unseen executables per poll cycle
    const uncachedPaths: string[] = [];
    for (const p of list) {
      if (p.Path && !this.signatureCache.has(p.Path.toLowerCase()) && !uncachedPaths.includes(p.Path)) {
        uncachedPaths.push(p.Path);
        if (uncachedPaths.length >= 10) break;
      }
    }
    if (uncachedPaths.length > 0 && Date.now() - this.lastWindowsSigLookupMs > 3000) {
      this.lastWindowsSigLookupMs = Date.now();
      await this.populateWindowsSignatures(uncachedPaths).catch(() => {
        // Non-fatal: leave signature unknown if blocked by permissions
      });
    }

    return list.map((p) => {
      const exePath = p.Path || null;
      const sig = exePath ? this.signatureCache.get(exePath.toLowerCase()) : undefined;
      return {
        pid: Number(p.Id),
        processName: String(p.Name || "unknown"),
        executablePath: exePath,
        memoryBytes: typeof p.WorkingSet64 === "number" ? p.WorkingSet64 : null,
        cpuSeconds: typeof p.CPU === "number" ? p.CPU : null,
        publisher: sig?.publisher ?? null,
        isSigned: sig?.isSigned ?? null,
        signatureStatus: sig?.status ?? null,
      };
    });
  }

  private async populateWindowsSignatures(filePaths: string[]): Promise<void> {
    // Pass paths strictly via environment variable JSON (zero string interpolation injection risk)
    const env = { ...process.env, DS_SIG_PATHS: JSON.stringify(filePaths) };
    const script =
      "$paths = ConvertFrom-Json $env:DS_SIG_PATHS; " +
      "$res = foreach ($p in $paths) { " +
      "try { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop; " +
      "[PSCustomObject]@{ Path=$p; Status=[string]$s.Status; Signer=if($s.SignerCertificate){[string]$s.SignerCertificate.Subject}else{$null} } } " +
      "catch { [PSCustomObject]@{ Path=$p; Status='Error'; Signer=$null } } }; " +
      "$res | ConvertTo-Json -Compress";
    const { stdout } = await execFileAsync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script],
      {
        env,
        windowsHide: true,
        timeout: 12_000,
        maxBuffer: 4 * 1024 * 1024,
      }
    );
    const trimmed = stdout.trim();
    if (!trimmed) return;
    const raw = JSON.parse(trimmed) as
      | Array<{ Path: string; Status: string; Signer: string | null }>
      | { Path: string; Status: string; Signer: string | null };
    const items = Array.isArray(raw) ? raw : [raw];
    for (const item of items) {
      if (!item?.Path) continue;
      const status = String(item.Status || "Unknown");
      let publisher: string | null = null;
      if (item.Signer) {
        const cnMatch = /CN=("[^"]+"|[^,]+)/i.exec(item.Signer);
        publisher = cnMatch ? cnMatch[1].replace(/^"|"$/g, "").trim() : item.Signer.slice(0, 120);
      }
      const isSigned =
        status === "Valid" ? true : status === "NotSigned" ? false : null;
      this.signatureCache.set(item.Path.toLowerCase(), { publisher, isSigned, status });
    }
  }

  private buildLinuxInodePidMap(): Map<string, number> {
    const inodeToPid = new Map<string, number>();
    let entries: string[];
    try {
      entries = fs.readdirSync("/proc");
    } catch {
      return inodeToPid;
    }
    for (const entry of entries) {
      if (!/^\d+$/.test(entry)) continue;
      const pid = Number.parseInt(entry, 10);
      const fdDir = path.join("/proc", entry, "fd");
      let fds: string[];
      try {
        fds = fs.readdirSync(fdDir);
      } catch {
        continue;
      }
      for (const fd of fds) {
        try {
          const target = fs.readlinkSync(path.join(fdDir, fd));
          const m = /^socket:\[(\d+)\]$/.exec(target);
          if (m) {
            inodeToPid.set(m[1], pid);
          }
        } catch {
          // permission denied or fd closed
        }
      }
    }
    return inodeToPid;
  }

  private collectLinuxConnections(): RawConnectionSnapshot[] {
    const inodeToPid = this.buildLinuxInodePidMap();
    const sources: Array<{ file: string; protocol: "TCP" | "UDP"; ipv6: boolean }> = [
      { file: "/proc/net/tcp", protocol: "TCP", ipv6: false },
      { file: "/proc/net/tcp6", protocol: "TCP", ipv6: true },
      { file: "/proc/net/udp", protocol: "UDP", ipv6: false },
      { file: "/proc/net/udp6", protocol: "UDP", ipv6: true },
    ];
    const results: RawConnectionSnapshot[] = [];

    for (const src of sources) {
      let content: string;
      try {
        content = fs.readFileSync(src.file, "utf8");
      } catch {
        continue;
      }
      const lines = content.split("\n").slice(1);
      for (const rawLine of lines) {
        const parts = rawLine.trim().split(/\s+/);
        if (parts.length < 10) continue;
        const [localHex, localPortHex] = parts[1].split(":");
        const [remHex, remPortHex] = parts[2].split(":");
        const stateHex = parts[3].toUpperCase();
        const inode = parts[9];

        const localPort = Number.parseInt(localPortHex, 16);
        const remotePort = Number.parseInt(remPortHex, 16);
        const localIp = src.ipv6 ? parseHexIpv6(localHex) : parseHexIpv4(localHex);
        const remoteIp = src.ipv6 ? parseHexIpv6(remHex) : parseHexIpv4(remHex);
        const state = src.protocol === "TCP" ? (LINUX_TCP_STATES[stateHex] ?? stateHex) : "ACTIVE";

        if (state === "LISTEN" || remotePort === 0 || remoteIp === "0.0.0.0" || remoteIp === "::") {
          continue;
        }
        results.push({
          protocol: src.protocol,
          localIp,
          localPort,
          remoteIp,
          remotePort,
          state,
          pid: inodeToPid.get(inode) ?? null,
        });
      }
    }
    return results;
  }

  private collectLinuxProcesses(): RawProcessSnapshot[] {
    let entries: string[];
    try {
      entries = fs.readdirSync("/proc");
    } catch {
      return [];
    }
    const procs: RawProcessSnapshot[] = [];
    const clkTck = 100;

    for (const entry of entries) {
      if (!/^\d+$/.test(entry)) continue;
      const pid = Number.parseInt(entry, 10);
      const base = path.join("/proc", entry);
      let comm = "";
      try {
        comm = fs.readFileSync(path.join(base, "comm"), "utf8").trim();
      } catch {
        continue;
      }

      let exePath: string | null = null;
      try {
        exePath = fs.readlinkSync(path.join(base, "exe"));
      } catch {
        exePath = null;
      }

      let memoryBytes: number | null = null;
      try {
        const status = fs.readFileSync(path.join(base, "status"), "utf8");
        const m = /^VmRSS:\s+(\d+)\s+kB/m.exec(status);
        if (m) memoryBytes = Number.parseInt(m[1], 10) * 1024;
      } catch {
        memoryBytes = null;
      }

      let cpuSeconds: number | null = null;
      try {
        const stat = fs.readFileSync(path.join(base, "stat"), "utf8");
        const closeParen = stat.lastIndexOf(")");
        if (closeParen !== -1) {
          const rest = stat.slice(closeParen + 2).split(/\s+/);
          const utime = Number.parseInt(rest[11], 10);
          const stime = Number.parseInt(rest[12], 10);
          if (Number.isFinite(utime) && Number.isFinite(stime)) {
            cpuSeconds = (utime + stime) / clkTck;
          }
        }
      } catch {
        cpuSeconds = null;
      }

      procs.push({
        pid,
        processName: comm || `pid-${pid}`,
        executablePath: exePath,
        memoryBytes,
        cpuSeconds,
        publisher: null,
        isSigned: null,
        signatureStatus: null,
      });
    }
    return procs;
  }
}
