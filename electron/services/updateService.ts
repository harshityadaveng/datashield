import crypto from "crypto";
import fs from "fs";
import https from "https";
import os from "os";
import path from "path";
import { spawn } from "child_process";
import type { IncomingMessage, ClientRequest } from "http";
import type { UpdateState } from "../types/shared";

export const GITHUB_OWNER = "harshityadaveng";
export const GITHUB_REPO = "datashield";
export const RELEASES_PAGE_URL = `https://github.com/${GITHUB_OWNER}/${GITHUB_REPO}/releases`;
export const INSTALLER_ASSET_NAME = "DataShield-Setup.exe";

const ALLOWED_HOSTS = new Set([
  "api.github.com",
  "github.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
]);

interface GitHubReleaseAsset {
  name: string;
  size: number;
  url: string;
  browser_download_url: string;
  digest?: string | null;
}

interface GitHubRelease {
  tag_name: string;
  name?: string | null;
  body?: string | null;
  draft: boolean;
  prerelease: boolean;
  published_at?: string | null;
  html_url?: string | null;
  assets?: GitHubReleaseAsset[];
}

export interface SecretStoreAdapter {
  isAvailable: () => boolean;
  encrypt: (plain: string) => Buffer;
  decrypt: (cipher: Buffer) => string;
}

export interface UpdateServiceOptions {
  currentVersion: string;
  dataDir: string;
  tempRootDir?: string;
  apiBaseUrl?: string;
  secretStore?: SecretStoreAdapter;
  onStateChanged?: (state: UpdateState) => void;
  onBeforeInstallQuit?: () => void;
}

/**
 * Strict semver comparison: returns > 0 if a > b, < 0 if a < b, 0 if equal.
 */
export function compareSemver(a: string, b: string): number {
  const clean = (v: string): [number[], string] => {
    const trimmed = v.trim().replace(/^v/i, "");
    const [core, pre = ""] = trimmed.split("-", 2);
    const nums = core.split(".").map((n) => {
      const parsed = Number.parseInt(n, 10);
      return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
    });
    while (nums.length < 3) nums.push(0);
    return [nums.slice(0, 3), pre];
  };
  const [aNums, aPre] = clean(a);
  const [bNums, bPre] = clean(b);
  for (let i = 0; i < 3; i += 1) {
    if (aNums[i] !== bNums[i]) return aNums[i] - bNums[i];
  }
  if (!aPre && bPre) return 1;
  if (aPre && !bPre) return -1;
  return aPre.localeCompare(bPre);
}

export function normalizeSha256Digest(digest: string | null | undefined): string | null {
  if (!digest) return null;
  const cleaned = digest.trim().toLowerCase().replace(/^sha256:/, "");
  return /^[a-f0-9]{64}$/.test(cleaned) ? cleaned : null;
}

export function computeFileSha256(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", reject);
  });
}

function validateAllowedHttpsUrl(rawUrl: string): URL {
  const url = new URL(rawUrl);
  if (url.protocol !== "https:") {
    throw new Error("Blocked non-HTTPS update URL");
  }
  if (!ALLOWED_HOSTS.has(url.hostname.toLowerCase())) {
    throw new Error(`Blocked untrusted update host: ${url.hostname}`);
  }
  return url;
}

/**
 * User-initiated software updater for DataShield.
 *
 * Security & privacy design:
 * - Zero background polling and zero telemetry: checks run ONLY when the user clicks Check for Updates.
 * - All network I/O stays inside the Electron main process (renderer CSP remains connect-src 'none').
 * - Strict HTTPS host allowlist (GitHub API & release asset hosts only).
 * - Verifies SHA-256 digest (when published by GitHub) before allowing installer execution.
 * - Optional read-only GitHub token is encrypted via OS safeStorage (Windows DPAPI) and never sent to React.
 */
export class UpdateService {
  private state: UpdateState;
  private selectedAsset: GitHubReleaseAsset | null = null;
  private activeRequest: ClientRequest | null = null;
  private cancelRequested = false;
  private readonly tokenFilePath: string;
  private readonly updateDir: string;

  constructor(private readonly options: UpdateServiceOptions) {
    this.tokenFilePath = path.join(options.dataDir, "update-token.enc");
    this.updateDir = path.join(options.tempRootDir ?? os.tmpdir(), "DataShield-Update");
    this.state = {
      status: "idle",
      currentVersion: options.currentVersion,
      latestVersion: null,
      releaseName: null,
      releaseNotes: null,
      publishedAt: null,
      releaseUrl: RELEASES_PAGE_URL,
      assetName: null,
      assetSizeBytes: null,
      expectedSha256: null,
      verifiedSha256: null,
      downloadedPath: null,
      bytesDownloaded: 0,
      downloadPercent: 0,
      speedBytesPerSec: 0,
      hasSavedToken: this.hasSavedToken(),
      tokenEncryptionAvailable: Boolean(options.secretStore?.isAvailable()),
      lastCheckedAt: null,
      error: null,
    };
  }

  public getState(): UpdateState {
    return { ...this.state };
  }

  public hasSavedToken(): boolean {
    try {
      return fs.existsSync(this.tokenFilePath) && fs.statSync(this.tokenFilePath).size > 0;
    } catch {
      return false;
    }
  }

  public setToken(rawToken: string): { ok: boolean; hasSavedToken: boolean; error?: string } {
    const token = rawToken.trim();
    if (!token) {
      return { ok: false, hasSavedToken: this.hasSavedToken(), error: "Token cannot be empty." };
    }
    if (!this.options.secretStore?.isAvailable()) {
      return {
        ok: false,
        hasSavedToken: this.hasSavedToken(),
        error: "OS credential encryption (DPAPI/safeStorage) is unavailable; refusing to store token in plaintext.",
      };
    }
    try {
      fs.mkdirSync(path.dirname(this.tokenFilePath), { recursive: true });
      const encrypted = this.options.secretStore.encrypt(token);
      fs.writeFileSync(this.tokenFilePath, encrypted, { mode: 0o600 });
      this.patchState({ hasSavedToken: true, error: null });
      return { ok: true, hasSavedToken: true };
    } catch (err) {
      return {
        ok: false,
        hasSavedToken: this.hasSavedToken(),
        error: err instanceof Error ? err.message : "Failed to encrypt token.",
      };
    }
  }

  public clearToken(): { ok: boolean; hasSavedToken: boolean } {
    try {
      if (fs.existsSync(this.tokenFilePath)) {
        fs.unlinkSync(this.tokenFilePath);
      }
    } catch {
      // ignore missing file errors
    }
    this.patchState({ hasSavedToken: false });
    return { ok: true, hasSavedToken: false };
  }

  private readSavedToken(): string | null {
    if (!this.hasSavedToken()) return null;
    if (!this.options.secretStore?.isAvailable()) return null;
    try {
      const cipher = fs.readFileSync(this.tokenFilePath);
      const token = this.options.secretStore.decrypt(cipher).trim();
      return token || null;
    } catch {
      return null;
    }
  }

  public async checkForUpdates(): Promise<UpdateState> {
    if (this.state.status === "downloading" || this.state.status === "verifying") {
      return this.getState();
    }

    this.selectedAsset = null;
    this.patchState({
      status: "checking",
      error: null,
      verifiedSha256: null,
      downloadedPath: null,
      bytesDownloaded: 0,
      downloadPercent: 0,
      speedBytesPerSec: 0,
      lastCheckedAt: new Date().toISOString(),
    });

    const token = this.readSavedToken();
    const url =
      this.options.apiBaseUrl ??
      `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}/releases?per_page=15`;

    try {
      const response = await this.httpsGetJson(url, token);
      if (response.statusCode === 401 || response.statusCode === 403) {
        this.patchState({
          status: "auth_required",
          error:
            "GitHub rejected the request (401/403). Check your optional read-only token or download directly from the Releases page.",
        });
        return this.getState();
      }
      if (response.statusCode === 404) {
        this.patchState({
          status: "auth_required",
          error:
            "Could not access releases (HTTP 404). If harshityadaveng/datashield is private, make it public for one-click updates or add a read-only GitHub token below.",
        });
        return this.getState();
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        this.patchState({
          status: "error",
          error: `GitHub API returned HTTP ${response.statusCode}.`,
        });
        return this.getState();
      }

      const releases = JSON.parse(response.body) as GitHubRelease[];
      if (!Array.isArray(releases)) {
        throw new Error("Unexpected response format from GitHub Releases API.");
      }

      const candidates = releases
        .filter((r) => !r.draft && Boolean(r.tag_name))
        .sort((a, b) => compareSemver(b.tag_name, a.tag_name));

      const latest = candidates[0] ?? null;
      if (!latest) {
        this.patchState({
          status: "up_to_date",
          latestVersion: this.state.currentVersion,
          releaseNotes: null,
          publishedAt: null,
          error: null,
        });
        return this.getState();
      }

      const latestVersion = latest.tag_name.replace(/^v/i, "");
      const asset =
        latest.assets?.find((a) => a.name.toLowerCase() === INSTALLER_ASSET_NAME.toLowerCase()) ??
        latest.assets?.find((a) => /setup.*\.exe$/i.test(a.name)) ??
        null;

      const isNewer = compareSemver(latestVersion, this.state.currentVersion) > 0;
      const expectedSha256 = normalizeSha256Digest(asset?.digest);
      this.selectedAsset = asset;

      if (isNewer && asset) {
        this.patchState({
          status: "available",
          latestVersion,
          releaseName: latest.name || latest.tag_name,
          releaseNotes: (latest.body || "").slice(0, 4000),
          publishedAt: latest.published_at || null,
          releaseUrl: latest.html_url || RELEASES_PAGE_URL,
          assetName: asset.name,
          assetSizeBytes: asset.size || null,
          expectedSha256,
          error: null,
        });
      } else if (isNewer && !asset) {
        this.patchState({
          status: "error",
          latestVersion,
          releaseName: latest.name || latest.tag_name,
          releaseNotes: (latest.body || "").slice(0, 4000),
          publishedAt: latest.published_at || null,
          releaseUrl: latest.html_url || RELEASES_PAGE_URL,
          assetName: null,
          assetSizeBytes: null,
          expectedSha256: null,
          error: `Release v${latestVersion} was found, but no ${INSTALLER_ASSET_NAME} asset is attached yet.`,
        });
      } else {
        this.patchState({
          status: "up_to_date",
          latestVersion,
          releaseName: latest.name || latest.tag_name,
          releaseNotes: (latest.body || "").slice(0, 4000),
          publishedAt: latest.published_at || null,
          releaseUrl: latest.html_url || RELEASES_PAGE_URL,
          assetName: asset?.name ?? null,
          assetSizeBytes: asset?.size ?? null,
          expectedSha256,
          error: null,
        });
      }
    } catch (err) {
      this.patchState({
        status: "error",
        error: err instanceof Error ? err.message : "Failed to check for updates.",
      });
    }
    return this.getState();
  }

  public async downloadUpdate(): Promise<UpdateState> {
    if (!this.selectedAsset || this.state.status !== "available") {
      return this.getState();
    }

    const asset = this.selectedAsset;
    const token = this.readSavedToken();
    const downloadUrl = token ? asset.url : asset.browser_download_url;
    const partPath = path.join(this.updateDir, `${INSTALLER_ASSET_NAME}.part`);
    const finalPath = path.join(this.updateDir, INSTALLER_ASSET_NAME);

    fs.mkdirSync(this.updateDir, { recursive: true });
    for (const p of [partPath, finalPath]) {
      try {
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {
        // ignore cleanup errors
      }
    }

    this.cancelRequested = false;
    this.patchState({
      status: "downloading",
      bytesDownloaded: 0,
      downloadPercent: 0,
      speedBytesPerSec: 0,
      verifiedSha256: null,
      downloadedPath: null,
      error: null,
    });

    try {
      await this.downloadFileWithRedirects(
        downloadUrl,
        partPath,
        asset.size || 0,
        token,
        0
      );

      if (this.cancelRequested) {
        try {
          if (fs.existsSync(partPath)) fs.unlinkSync(partPath);
        } catch {
          // ignore
        }
        this.patchState({
          status: "available",
          bytesDownloaded: 0,
          downloadPercent: 0,
          speedBytesPerSec: 0,
          error: "Download canceled.",
        });
        return this.getState();
      }

      this.patchState({ status: "verifying", speedBytesPerSec: 0 });
      const actualSha256 = await computeFileSha256(partPath);
      const expected = this.state.expectedSha256;

      if (expected && actualSha256 !== expected) {
        try {
          fs.unlinkSync(partPath);
        } catch {
          // ignore
        }
        this.patchState({
          status: "error",
          verifiedSha256: null,
          error: "SHA-256 verification failed! The downloaded installer was deleted for safety.",
        });
        return this.getState();
      }

      fs.renameSync(partPath, finalPath);
      this.patchState({
        status: "downloaded",
        verifiedSha256: actualSha256,
        downloadedPath: finalPath,
        downloadPercent: 100,
        error: null,
      });
    } catch (err) {
      try {
        if (fs.existsSync(partPath)) fs.unlinkSync(partPath);
      } catch {
        // ignore
      }
      if (this.cancelRequested) {
        this.patchState({
          status: "available",
          bytesDownloaded: 0,
          downloadPercent: 0,
          speedBytesPerSec: 0,
          error: "Download canceled.",
        });
      } else {
        this.patchState({
          status: "error",
          error: err instanceof Error ? err.message : "Update download failed.",
        });
      }
    } finally {
      this.activeRequest = null;
    }

    return this.getState();
  }

  public cancelDownload(): UpdateState {
    this.cancelRequested = true;
    try {
      this.activeRequest?.destroy(new Error("Download canceled by user"));
    } catch {
      // ignore
    }
    return this.getState();
  }

  public installUpdate(): { ok: boolean; error?: string } {
    if (process.platform !== "win32") {
      return {
        ok: false,
        error: `Automatic installer launch is only supported on Windows (current: ${process.platform}).`,
      };
    }
    const exePath = this.state.downloadedPath;
    if (!exePath || this.state.status !== "downloaded") {
      return { ok: false, error: "No verified installer is ready to launch." };
    }

    const resolvedDir = path.resolve(this.updateDir);
    const resolvedExe = path.resolve(exePath);
    if (!resolvedExe.startsWith(resolvedDir + path.sep) || !resolvedExe.toLowerCase().endsWith(".exe")) {
      return { ok: false, error: "Invalid installer path rejected." };
    }
    if (!fs.existsSync(resolvedExe)) {
      return { ok: false, error: "Downloaded installer file was not found on disk." };
    }

    try {
      const child = spawn(resolvedExe, [], {
        detached: true,
        stdio: "ignore",
        windowsHide: false,
      });
      child.unref();
      this.options.onBeforeInstallQuit?.();
      return { ok: true };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Failed to launch installer.",
      };
    }
  }

  private httpsGetJson(
    rawUrl: string,
    token: string | null,
    redirects = 0
  ): Promise<{ statusCode: number; body: string }> {
    if (redirects > 5) {
      return Promise.reject(new Error("Too many redirects while checking updates."));
    }
    const url = validateAllowedHttpsUrl(rawUrl);

    return new Promise((resolve, reject) => {
      const headers: Record<string, string> = {
        "User-Agent": `DataShield/${this.options.currentVersion}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
      };
      if (token && url.hostname.toLowerCase() === "api.github.com") {
        headers.Authorization = `Bearer ${token}`;
      }

      const req = https.request(url, { method: "GET", headers, timeout: 15_000 }, (res: IncomingMessage) => {
        const code = res.statusCode ?? 0;
        if (code >= 300 && code < 400 && res.headers.location) {
          res.resume();
          const next = new URL(res.headers.location, url).toString();
          this.httpsGetJson(next, token, redirects + 1).then(resolve, reject);
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          total += chunk.length;
          if (total > 5 * 1024 * 1024) {
            req.destroy(new Error("Response too large."));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          resolve({ statusCode: code, body: Buffer.concat(chunks).toString("utf8") });
        });
        res.on("error", reject);
      });

      req.on("timeout", () => req.destroy(new Error("Update check timed out.")));
      req.on("error", reject);
      req.end();
    });
  }

  private downloadFileWithRedirects(
    rawUrl: string,
    destPath: string,
    expectedTotalBytes: number,
    token: string | null,
    redirects: number
  ): Promise<void> {
    if (redirects > 5) {
      return Promise.reject(new Error("Too many redirects while downloading update."));
    }
    const url = validateAllowedHttpsUrl(rawUrl);

    return new Promise((resolve, reject) => {
      const headers: Record<string, string> = {
        "User-Agent": `DataShield/${this.options.currentVersion}`,
      };
      if (token && url.hostname.toLowerCase() === "api.github.com") {
        headers.Authorization = `Bearer ${token}`;
        headers.Accept = "application/octet-stream";
      }

      const req = https.request(url, { method: "GET", headers, timeout: 60_000 }, (res: IncomingMessage) => {
        const code = res.statusCode ?? 0;
        if (code >= 300 && code < 400 && res.headers.location) {
          res.resume();
          const next = new URL(res.headers.location, url).toString();
          // Never forward GitHub Authorization header to signed asset redirect hosts
          const nextToken = new URL(next).hostname.toLowerCase() === "api.github.com" ? token : null;
          this.downloadFileWithRedirects(next, destPath, expectedTotalBytes, nextToken, redirects + 1).then(
            resolve,
            reject
          );
          return;
        }
        if (code < 200 || code >= 300) {
          res.resume();
          reject(new Error(`Installer download failed (HTTP ${code}).`));
          return;
        }

        const headerLen = Number.parseInt(String(res.headers["content-length"] ?? "0"), 10);
        const totalBytes = headerLen > 0 ? headerLen : expectedTotalBytes;
        const out = fs.createWriteStream(destPath);
        let received = 0;
        let lastEmitMs = Date.now();
        let lastEmitBytes = 0;

        res.on("data", (chunk: Buffer) => {
          received += chunk.length;
          const now = Date.now();
          if (now - lastEmitMs >= 180) {
            const elapsedSec = Math.max(0.05, (now - lastEmitMs) / 1000);
            const speed = Math.round((received - lastEmitBytes) / elapsedSec);
            const pct = totalBytes > 0 ? Math.min(99, Math.round((received / totalBytes) * 100)) : 0;
            lastEmitMs = now;
            lastEmitBytes = received;
            this.patchState({
              bytesDownloaded: received,
              assetSizeBytes: totalBytes || this.state.assetSizeBytes,
              downloadPercent: pct,
              speedBytesPerSec: speed,
            });
          }
        });

        res.pipe(out);
        out.on("finish", () => {
          out.close(() => {
            this.patchState({
              bytesDownloaded: received,
              assetSizeBytes: totalBytes || received,
              downloadPercent: totalBytes > 0 ? 100 : this.state.downloadPercent,
            });
            resolve();
          });
        });
        out.on("error", (err) => {
          res.destroy();
          reject(err);
        });
        res.on("error", (err) => {
          out.destroy();
          reject(err);
        });
      });

      this.activeRequest = req;
      req.on("timeout", () => req.destroy(new Error("Download timed out.")));
      req.on("error", reject);
      req.end();
    });
  }

  private patchState(partial: Partial<UpdateState>): void {
    this.state = { ...this.state, ...partial };
    this.options.onStateChanged?.(this.getState());
  }
}
