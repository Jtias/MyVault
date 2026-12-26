// GitHub private-repo sync for the encrypted vault file.
//
// Only the already-encrypted vault bytes ever leave the device. The
// master password and recovery key are never sent anywhere, and the
// GitHub token is sent only to api.github.com (enforced by CSP
// connect-src as well as by this code, which builds every URL from a
// fixed host). Manual sync lives here; auto-sync scheduling (debounce,
// periodic checks, backoff, cross-tab lock) lives in auto-sync.ts and
// reuses the same decision/conflict logic. Conflicts resolve by
// most-recent-wins when both timestamps are trustworthy and clearly
// apart (the losing version is always kept as a backup); otherwise
// the user is asked. Auto-resolution is silent — no notice/toast, only
// the sync status / last-sync line in Settings reflects it.

import { parseVaultFile } from "./vault-web";

export interface SyncSettings {
  owner: string;
  repo: string;
  branch: string;
  path: string;
  /** Persist the token on this device. Off unless the user opts in. */
  rememberToken: boolean;
  /** Automatic push/pull. Default on, but it can only run when sync is
   *  configured AND the token is remembered on this device (otherwise
   *  there is no token available after lock/restart). */
  autoSync: boolean;
  /** Conflict handling: "recent" = most-recent version wins
   *  automatically (default); "ask" = always show the conflict modal. */
  conflictMode: "recent" | "ask";
}

export interface SyncResolution {
  at: number;
  winner: "local" | "remote";
  localModifiedAt: number;
  remoteModifiedAt: number;
  /** Where the losing version was kept. */
  backup: string;
}

export interface SyncState {
  /** owner/repo/branch/path the baseline belongs to. */
  target: string;
  /** Git blob SHA of the remote file at last successful sync. */
  remoteSha: string;
  /** SHA-256 hex of the local vault text at last successful sync. */
  localHash: string;
  lastSyncAt: number;
  lastAction: string;
  /** When the synced vault content was last modified on its device. */
  localModifiedAt?: number | null;
  /** Modification time of the remote vault file (see
   *  GitHubSyncClient.getRemoteModifiedAt). */
  remoteModifiedAt?: number | null;
  /** Most recent automatic conflict resolution, for Settings status. */
  lastResolution?: SyncResolution | null;
}

export const DEFAULT_SETTINGS: SyncSettings = {
  owner: "",
  repo: "MyVaultSync",
  branch: "main",
  path: "vault.evault.json",
  rememberToken: false,
  autoSync: true,
  conflictMode: "recent",
};

/** Timestamps closer than this are treated as unresolvable (clock skew
 *  between devices / GitHub) and fall back to asking the user. */
export const CONFLICT_RECENCY_WINDOW_MS = 60_000;

/** GitHub rejects files of 100 MB or more in a normal repo. */
export const GITHUB_FILE_LIMIT_BYTES = 100 * 1024 * 1024;
/** Warn (and ask) before pushing a vault this large: the Contents API
 *  base64-inflates the payload by a third and every sync is a commit. */
export const SYNC_WARN_BYTES = 50 * 1024 * 1024;

const SETTINGS_KEY = "myvault-sync-settings-v1";
const TOKEN_KEY = "myvault-sync-token-v1";
const STATE_KEY = "myvault-sync-state-v1";
const LOCAL_MODIFIED_KEY = "myvault-local-vault-modified-v1";

function storage(): Storage | null {
  try {
    return typeof localStorage !== "undefined" ? localStorage : null;
  } catch {
    return null;
  }
}

export function loadSettings(): SyncSettings {
  try {
    const raw = storage()?.getItem(SETTINGS_KEY);
    if (!raw) return { ...DEFAULT_SETTINGS };
    const parsed = JSON.parse(raw) as Partial<SyncSettings>;
    return {
      owner: typeof parsed.owner === "string" ? parsed.owner : "",
      repo: typeof parsed.repo === "string" && parsed.repo ? parsed.repo : DEFAULT_SETTINGS.repo,
      branch: typeof parsed.branch === "string" && parsed.branch ? parsed.branch : DEFAULT_SETTINGS.branch,
      path: typeof parsed.path === "string" && parsed.path ? parsed.path : DEFAULT_SETTINGS.path,
      rememberToken: parsed.rememberToken === true,
      // Settings saved before auto-sync existed have no flag: default on.
      autoSync: parsed.autoSync !== false,
      // Settings saved before conflict modes existed: most-recent wins.
      conflictMode: parsed.conflictMode === "ask" ? "ask" : "recent",
    };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

/** Persist settings. The token is written only when the user explicitly
 *  chose "remember on this device"; otherwise any saved token is removed.
 *  Storage is this browser's / desktop webview's local storage — readable
 *  by anything that can run script in the app origin or read the app
 *  profile on disk. It is NOT the OS credential store. The UI says so. */
export function saveSettings(settings: SyncSettings, token: string): void {
  const store = storage();
  if (!store) return;
  store.setItem(SETTINGS_KEY, JSON.stringify(settings));
  if (settings.rememberToken && token) store.setItem(TOKEN_KEY, token);
  else store.removeItem(TOKEN_KEY);
}

export function loadSavedToken(): string {
  try {
    return storage()?.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

export function clearSavedToken(): void {
  try {
    storage()?.removeItem(TOKEN_KEY);
    const settings = loadSettings();
    settings.rememberToken = false;
    storage()?.setItem(SETTINGS_KEY, JSON.stringify(settings));
  } catch {
    /* storage unavailable */
  }
}

export const targetOf = (s: SyncSettings) =>
  `${s.owner}/${s.repo}@${s.branch}:${s.path}`;

export function loadSyncState(settings: SyncSettings): SyncState | null {
  try {
    const raw = storage()?.getItem(STATE_KEY);
    if (!raw) return null;
    const state = JSON.parse(raw) as SyncState;
    // A baseline recorded for a different repo/branch/path must never be
    // used to decide overwrites against this target.
    if (state.target !== targetOf(settings)) return null;
    if (typeof state.remoteSha !== "string" || typeof state.localHash !== "string")
      return null;
    return state;
  } catch {
    return null;
  }
}

/** Forget the sync baseline (e.g. after importing a backup): the next
 *  sync must ask before pushing/pulling instead of trusting recency. */
export function clearSyncState(): void {
  try {
    storage()?.removeItem(STATE_KEY);
    storage()?.removeItem(LOCAL_MODIFIED_KEY);
  } catch {
    /* ignore */
  }
}

export function saveSyncState(state: SyncState): void {
  try {
    storage()?.setItem(STATE_KEY, JSON.stringify(state));
  } catch {
    /* storage unavailable: next sync treats it as no baseline (conflict-safe) */
  }
}

/** Record when the local vault content last changed on this device.
 *  Called on every local mutation (even when auto-sync is off or the
 *  token is not remembered) so a later conflict can compare recency.
 *  Stored outside the encrypted vault; it is a timestamp only. */
export function recordLocalVaultModified(at: number = Date.now()): void {
  try {
    storage()?.setItem(LOCAL_MODIFIED_KEY, JSON.stringify({ at }));
  } catch {
    /* storage unavailable: conflicts fall back to asking */
  }
}

export function loadLocalVaultModifiedAt(): number | null {
  try {
    const raw = storage()?.getItem(LOCAL_MODIFIED_KEY);
    if (!raw) return null;
    const at = (JSON.parse(raw) as { at?: unknown }).at;
    return typeof at === "number" && Number.isFinite(at) && at > 0 ? at : null;
  } catch {
    return null;
  }
}

/** Local modification time trustworthy for conflict comparison, or
 *  null. With a baseline, the record must postdate the last sync —
 *  an older record describes the baseline content, not the current
 *  (changed) local vault, e.g. edits made before this tracking
 *  existed or a device clock moved backwards. */
export function reliableLocalModifiedAt(state: SyncState | null): number | null {
  const at = loadLocalVaultModifiedAt();
  if (at === null) return null;
  if (state && at <= state.lastSyncAt) return null;
  return at;
}

/** Most-recent-wins decision (pure; unit-tested). Returns the winning
 *  side only when both timestamps exist and differ by more than the
 *  clock-skew window; otherwise null = ask the user, never guess. */
export function resolveConflictByRecency(
  localModifiedAt: number | null,
  remoteModifiedAt: number | null,
  windowMs: number = CONFLICT_RECENCY_WINDOW_MS,
): "local" | "remote" | null {
  const valid = (t: number | null): t is number =>
    typeof t === "number" && Number.isFinite(t) && t > 0;
  if (!valid(localModifiedAt) || !valid(remoteModifiedAt)) return null;
  if (Math.abs(localModifiedAt - remoteModifiedAt) <= windowMs) return null;
  return localModifiedAt > remoteModifiedAt ? "local" : "remote";
}

export function validateSettings(s: SyncSettings): void {
  const owner = s.owner.trim();
  const repo = s.repo.trim();
  const branch = s.branch.trim();
  const path = s.path.trim();
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/.test(owner))
    throw new Error("Enter a valid GitHub owner (username or organization).");
  if (!/^[A-Za-z0-9._-]{1,100}$/.test(repo) || repo === "." || repo === "..")
    throw new Error("Enter a valid repository name.");
  if (!branch || /[\s~^:?*[\\]/.test(branch) || branch.includes(".."))
    throw new Error("Enter a valid branch name.");
  if (
    !path ||
    path.startsWith("/") ||
    path.includes("\\") ||
    path.split("/").some((part) => part === "" || part === "." || part === "..")
  )
    throw new Error("Enter a valid file path inside the repository.");
}

// ---- Encoding helpers (chunked; multi-MB vaults must not blow the stack)

export function textToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  const parts: string[] = [];
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    parts.push(String.fromCharCode(...bytes.subarray(i, i + CHUNK)));
  }
  return btoa(parts.join(""));
}

export function base64ToText(b64: string): string {
  // GitHub wraps content base64 with newlines.
  const binary = atob(b64.replace(/\s/g, ""));
  const bytes = new Uint8Array(binary.length);
  const CHUNK = 0x8000;
  for (let i = 0; i < binary.length; i += CHUNK) {
    const end = Math.min(i + CHUNK, binary.length);
    for (let j = i; j < end; j++) bytes[j] = binary.charCodeAt(j);
  }
  return new TextDecoder().decode(bytes);
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// ---- Sync decision (pure; unit-tested with a mock API below) -------------

export type SyncDecision =
  | "up-to-date"
  | "push"
  | "pull"
  | "conflict"
  | "nothing-to-sync";

export interface DecisionInput {
  /** SHA-256 of local vault text, or null when no local vault exists. */
  localHash: string | null;
  /** Remote blob SHA, or null when the remote file does not exist. */
  remoteSha: string | null;
  /** SHA-256 of remote vault text when downloaded, else null. */
  remoteHash: string | null;
  /** Baseline from the last successful sync against this target. */
  state: SyncState | null;
}

export function decideSync(input: DecisionInput): SyncDecision {
  const { localHash, remoteSha, remoteHash, state } = input;
  if (localHash === null && remoteSha === null) return "nothing-to-sync";
  if (remoteSha === null) return "push"; // first sync: create remote file
  if (localHash === null) return "pull"; // bootstrap a new device
  if (remoteHash !== null && remoteHash === localHash) return "up-to-date";
  if (!state) {
    // No baseline: both sides exist and differ (or remote content was not
    // downloaded to compare). Never guess which is newer.
    return "conflict";
  }
  const localChanged = localHash !== state.localHash;
  const remoteChanged = remoteSha !== state.remoteSha;
  if (!localChanged && !remoteChanged) return "up-to-date";
  if (localChanged && !remoteChanged) return "push";
  if (!localChanged && remoteChanged) return "pull";
  return "conflict";
}

// ---- GitHub Contents API client -------------------------------------------

export interface RemoteFile {
  sha: string;
  size: number;
  /** Vault text; null when metadata was fetched without content. */
  text: string | null;
}

type FetchFn = typeof fetch;

export type SyncErrorKind = "auth" | "rate-limit" | "network" | "other";

export class GitHubSyncError extends Error {
  readonly kind: SyncErrorKind;
  readonly status: number | null;
  constructor(message: string, kind: SyncErrorKind = "other", status: number | null = null) {
    super(message);
    this.name = "GitHubSyncError";
    this.kind = kind;
    this.status = status;
  }
}

/** Classify a sync failure for auto-sync retry policy: auth failures
 *  pause auto-sync until settings are fixed; rate limits and network
 *  failures back off and retry; everything else backs off too. */
export function classifySyncError(e: unknown): SyncErrorKind {
  if (e instanceof GitHubSyncError) return e.kind;
  const detail = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
  if (/failed to fetch|networkerror|load failed/i.test(detail)) return "network";
  return "other";
}

function apiError(status: number, headers: Headers, bodyText: string): GitHubSyncError {
  let detail = "";
  try {
    const parsed = JSON.parse(bodyText) as { message?: string };
    if (typeof parsed.message === "string") detail = parsed.message;
  } catch {
    /* non-JSON error body */
  }
  const remaining = headers.get("x-ratelimit-remaining");
  if (status === 401)
    return new GitHubSyncError(
      "GitHub rejected the token (401). It may be expired, revoked, or mistyped. Create a new fine-grained token for the sync repo and try again.",
      "auth", 401,
    );
  if (status === 403 && (remaining === "0" || /rate limit/i.test(detail)))
    return new GitHubSyncError(
      "GitHub API rate limit reached (403). Wait a while and try syncing again.",
      "rate-limit", 403,
    );
  if (status === 403)
    return new GitHubSyncError(
      `GitHub refused the request (403)${detail ? `: ${detail}` : ""}. Check the token has Contents read/write on the sync repo only.`,
      "auth", 403,
    );
  if (status === 404)
    return new GitHubSyncError(
      "Not found on GitHub (404). Check the owner/repo names, and that the token was granted access to that private repo.",
    );
  if (status === 409)
    return new GitHubSyncError(
      "GitHub reported a conflict (409) — the remote file changed during sync. Run Sync now again and resolve the conflict it shows.",
    );
  if (status === 422)
    return new GitHubSyncError(
      `GitHub could not accept the file (422)${detail ? `: ${detail}` : ""}. If the repo is empty, the branch must be the repo's default branch name.`,
    );
  return new GitHubSyncError(
    `GitHub request failed (${status})${detail ? `: ${detail}` : ""}.`,
  );
}

export class GitHubSyncClient {
  private settings: SyncSettings;
  private token: string;
  private fetchFn: FetchFn;

  constructor(
    settings: SyncSettings,
    token: string,
    // Never default to bare `fetch`: storing it and calling it as
    // this.fetchFn(...) loses the window receiver, and browsers/webviews
    // throw "Illegal invocation" before any network request is made.
    fetchFn: FetchFn = (input, init) => globalThis.fetch(input, init),
  ) {
    validateSettings(settings);
    if (!token.trim())
      throw new GitHubSyncError("Enter your GitHub token first.");
    this.settings = {
      ...settings,
      owner: settings.owner.trim(),
      repo: settings.repo.trim(),
      branch: settings.branch.trim(),
      path: settings.path.trim(),
    };
    this.token = token.trim();
    this.fetchFn = fetchFn;
  }

  private url(suffix: string): string {
    const { owner, repo } = this.settings;
    return `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}${suffix}`;
  }

  private async request(
    url: string,
    init: RequestInit,
    accept = "application/vnd.github+json",
  ): Promise<Response> {
    let response: Response;
    try {
      response = await this.fetchFn(url, {
        ...init,
        headers: {
          Accept: accept,
          Authorization: `Bearer ${this.token}`,
          "X-GitHub-Api-Version": "2022-11-28",
          ...(init.headers ?? {}),
        },
        // Never leak the token via referrer, and never follow a redirect
        // to another host with the Authorization header attached.
        referrerPolicy: "no-referrer",
        redirect: "error",
      });
    } catch (e) {
      // Browsers report genuine network/CORS failures as a TypeError
      // ("Failed to fetch" / "NetworkError..."). Anything else is a bug
      // in the request itself — say so instead of blaming the connection.
      // Error name/message only; the token is never included.
      const detail =
        e instanceof Error ? `${e.name}: ${e.message}` : String(e);
      if (/failed to fetch|networkerror|load failed/i.test(detail)) {
        throw new GitHubSyncError(
          "Could not reach api.github.com. Check your internet connection and try again.",
          "network",
        );
      }
      throw new GitHubSyncError(
        `Sync request failed before reaching GitHub (${detail}).`,
      );
    }
    return response;
  }

  /** Verify the repo exists, the token can see it, and it is private.
   *  Refusing public repos prevents publishing the encrypted vault (and
   *  its metadata) to the world by picking the wrong repo. */
  async checkRepo(): Promise<{ private: boolean; defaultBranch: string }> {
    const response = await this.request(this.url(""), { method: "GET" });
    if (!response.ok)
      throw apiError(response.status, response.headers, await response.text());
    const data = (await response.json()) as {
      private?: boolean;
      default_branch?: string;
    };
    return {
      private: data.private === true,
      defaultBranch: data.default_branch ?? "",
    };
  }

  async requirePrivateRepo(): Promise<void> {
    const repo = await this.checkRepo();
    if (!repo.private)
      throw new GitHubSyncError(
        "That repository is public. MyVault will not sync to a public repo — create a private repo (e.g. MyVaultSync) and point sync at it.",
      );
  }

  /** Metadata + content for the remote vault file, or null if absent.
   *  The JSON contents response only inlines content up to ~1 MB; above
   *  that GitHub omits it (encoding "none"), so fetch the file through
   *  the Git Blob API by SHA instead, which returns base64 content for
   *  files up to 100 MB. The raw media type is not used: what it
   *  returns for large files is not reliably the file text. */
  async getRemoteFile(withContent: boolean): Promise<RemoteFile | null> {
    const { branch, path } = this.settings;
    const encodedPath = path.split("/").map(encodeURIComponent).join("/");
    const url = `${this.url(`/contents/${encodedPath}`)}?ref=${encodeURIComponent(branch)}`;
    const response = await this.request(url, { method: "GET" });
    if (response.status === 404) {
      // Distinguish "file not created yet" from "repo/branch wrong" only
      // when needed: an empty repo has no branch, which also 404s here.
      // First push creates the file (and branch) via PUT.
      await response.text().catch(() => "");
      return null;
    }
    if (!response.ok)
      throw apiError(response.status, response.headers, await response.text());
    const data = (await response.json()) as {
      type?: string;
      sha?: string;
      size?: number;
      content?: string;
      encoding?: string;
    };
    if (data.type !== "file" || typeof data.sha !== "string")
      throw new GitHubSyncError(
        "The sync path on GitHub is not a file. Check the file path setting.",
      );
    const size = typeof data.size === "number" ? data.size : 0;
    if (size >= GITHUB_FILE_LIMIT_BYTES)
      throw new GitHubSyncError(
        "The remote vault file is at or over GitHub's 100 MB file limit and cannot be synced through the Contents API. Transfer it as an encrypted backup file instead.",
      );
    let text: string | null = null;
    if (withContent) {
      if (
        typeof data.content === "string" &&
        data.content.length > 0 &&
        data.encoding === "base64"
      ) {
        text = base64ToText(data.content);
      }
      // Inline content is absent (or truncated) once the vault passes
      // ~1 MB; never validate a partial download as if it were whole.
      if (text === null || new TextEncoder().encode(text).length !== size) {
        text = size > 0 ? await this.getBlobText(data.sha, size) : "";
      }
    }
    return { sha: data.sha, size, text };
  }

  /** Full file text via the Git Blob API (base64), verified against the
   *  size the Contents API reported so a truncated download is reported
   *  as a download problem, not as an invalid vault. */
  private async getBlobText(sha: string, expectedSize: number): Promise<string> {
    const response = await this.request(
      this.url(`/git/blobs/${encodeURIComponent(sha)}`),
      { method: "GET" },
    );
    if (!response.ok)
      throw apiError(response.status, response.headers, await response.text());
    const data = (await response.json()) as {
      content?: string;
      encoding?: string;
      size?: number;
    };
    if (typeof data.content !== "string" || data.encoding !== "base64")
      throw new GitHubSyncError(
        "GitHub returned the remote vault in an unexpected format. Local vault was not changed.",
      );
    const text = base64ToText(data.content);
    const bytes = new TextEncoder().encode(text).length;
    if (bytes !== expectedSize)
      throw new GitHubSyncError(
        `Downloaded ${(bytes / 1024).toFixed(1)} KB of the ${(expectedSize / 1024).toFixed(1)} KB remote vault — the download was incomplete. Local vault was not changed. Try syncing again.`,
      );
    return text;
  }

  /** Modification time of the remote vault file, or null when it cannot
   *  be determined (no commits, API refusal, unparsable dates) — the
   *  caller then falls back to asking instead of guessing.
   *
   *  Source: the latest commit touching the file. Pushes from this app
   *  carry the pushing device's content-modification time in the commit
   *  message ("MyVault sync <ISO time>"), which is the truest "when was
   *  this version made"; older/manual commits fall back to the GitHub
   *  committer/author date (when it was pushed, which can be later than
   *  when it was edited if that device was offline). */
  async getRemoteModifiedAt(): Promise<number | null> {
    try {
      const { branch, path } = this.settings;
      const url =
        `${this.url("/commits")}?sha=${encodeURIComponent(branch)}` +
        `&path=${encodeURIComponent(path)}&per_page=1`;
      const response = await this.request(url, { method: "GET" });
      if (!response.ok) {
        await response.text().catch(() => "");
        return null;
      }
      const data = (await response.json()) as Array<{
        commit?: {
          message?: string;
          author?: { date?: string };
          committer?: { date?: string };
        };
      }>;
      const commit = Array.isArray(data) ? data[0]?.commit : undefined;
      if (!commit) return null;
      const fromMessage =
        typeof commit.message === "string"
          ? commit.message.match(
              /^MyVault sync (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)/,
            )?.[1]
          : undefined;
      for (const candidate of [
        fromMessage,
        commit.committer?.date,
        commit.author?.date,
      ]) {
        if (typeof candidate === "string") {
          const at = Date.parse(candidate);
          if (Number.isFinite(at) && at > 0) return at;
        }
      }
      return null;
    } catch {
      return null;
    }
  }

  /** Create or update the remote file. `sha` is required by GitHub when
   *  updating; omitting it on an existing file fails rather than
   *  silently overwriting, which is the behaviour we want.
   *  `modifiedAt` (when this vault content was made on this device) is
   *  recorded in the commit message for most-recent-wins comparisons. */
  async putRemoteFile(
    text: string,
    sha: string | null,
    modifiedAt?: number | null,
  ): Promise<{ sha: string; modifiedAt: number | null }> {
    const bytes = new TextEncoder().encode(text).length;
    if (bytes >= GITHUB_FILE_LIMIT_BYTES)
      throw new GitHubSyncError(
        `Your encrypted vault is ${(bytes / (1024 * 1024)).toFixed(1)} MB, at or over GitHub's 100 MB file limit. It cannot sync through the Contents API — remove large files or transfer an encrypted backup manually.`,
      );
    const { branch, path } = this.settings;
    const encodedPath = path.split("/").map(encodeURIComponent).join("/");
    const body: Record<string, string> = {
      message:
        typeof modifiedAt === "number" &&
        Number.isFinite(modifiedAt) &&
        modifiedAt > 0
          ? `MyVault sync ${new Date(modifiedAt).toISOString()}`
          : "MyVault sync",
      content: textToBase64(text),
      branch,
    };
    if (sha) body.sha = sha;
    const response = await this.request(this.url(`/contents/${encodedPath}`), {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!response.ok)
      throw apiError(response.status, response.headers, await response.text());
    const data = (await response.json()) as {
      content?: { sha?: string };
      commit?: {
        author?: { date?: string };
        committer?: { date?: string };
      };
    };
    const newSha = data.content?.sha;
    if (typeof newSha !== "string")
      throw new GitHubSyncError("GitHub accepted the upload but returned no file SHA.");
    // The content's own modification time is what future comparisons
    // use (it is in the commit message); fall back to GitHub's commit
    // date, then to the caller's timestamp.
    let commitAt: number | null = null;
    for (const candidate of [
      data.commit?.committer?.date,
      data.commit?.author?.date,
    ]) {
      if (typeof candidate === "string") {
        const at = Date.parse(candidate);
        if (Number.isFinite(at) && at > 0) {
          commitAt = at;
          break;
        }
      }
    }
    return {
      sha: newSha,
      modifiedAt:
        typeof modifiedAt === "number" && modifiedAt > 0
          ? modifiedAt
          : commitAt,
    };
  }
}

// ---- Orchestration ----------------------------------------------------------

export type ConflictChoice = "keep-mine" | "use-remote" | "download-remote" | "cancel";

/** Why sync is asking instead of resolving automatically. The dialog
 *  must show `message` and default to Cancel. */
export interface ConflictReason {
  /** This device has never synced with this repo: the local vault may
   *  be a brand-new empty one and the remote the real vault. Recency
   *  must never resolve this. */
  noBaseline: boolean;
  /** Local and remote recovery-key wrappings differ: overwriting either
   *  side changes which recovery key opens the vault. */
  recoveryWrapDiffers: boolean;
  message: string;
}

function recoveryWrapDiffers(localText: string, remoteText: string): boolean {
  try {
    const local = parseVaultFile(localText).wrapped_key_recovery;
    const remote = parseVaultFile(remoteText).wrapped_key_recovery;
    return (
      local.nonce_b64 !== remote.nonce_b64 ||
      local.ciphertext_b64 !== remote.ciphertext_b64
    );
  } catch {
    return true; // unparsable side: never resolve silently
  }
}

function conflictReason(noBaseline: boolean, wrapDiffers: boolean): ConflictReason {
  const parts: string[] = [];
  if (noBaseline)
    parts.push(
      "This device has no sync history for that repo, so it cannot tell " +
        "whether this device's vault or the GitHub vault is the real one. " +
        "A brand-new empty vault on this device must never overwrite the " +
        "GitHub vault automatically.",
    );
  if (wrapDiffers)
    parts.push(
      "The recovery key wrapping differs between this device and GitHub " +
        "(for example, a new recovery key was generated on one of them). " +
        "Overwriting either side changes which recovery key opens the vault.",
    );
  if (parts.length === 0)
    parts.push(
      "Both this device and GitHub changed since the last sync, and the " +
        "most recent version could not be determined safely — the change " +
        "times are too close together or unknown, or conflict mode is " +
        "set to “Ask me”.",
    );
  parts.push("Nothing has been overwritten. Choose what to do:");
  return { noBaseline, recoveryWrapDiffers: wrapDiffers, message: parts.join(" ") };
}

export interface SyncDeps {
  client: GitHubSyncClient;
  settings: SyncSettings;
  /** Current local encrypted vault text, or null if none exists yet. */
  getLocalVaultText: () => Promise<string | null>;
  /** Validate + back up current local vault + replace + lock. */
  replaceLocalVaultText: (text: string, opts?: { protectedBackup?: boolean; backupLabel?: string }) => Promise<void>;
  /** Save the remote vault as a backup file without replacing local. */
  downloadRemoteBackup: (text: string) => Promise<void>;
  /** Ask before overwriting the local vault with the remote one. */
  confirmPullOverwrite: () => Promise<boolean>;
  /** Ask before force-pushing over a remote that changed since baseline. */
  confirmForcePush: () => Promise<boolean>;
  /** Ask before pushing a very large vault. */
  confirmLargePush: (bytes: number) => Promise<boolean>;
  onConflict: (reason: ConflictReason) => Promise<ConflictChoice>;
  /** Rechecked immediately before a pull replaces the local vault:
   *  return false if the user started editing meanwhile. */
  beforeReplaceLocal?: () => Promise<boolean>;
  /** Auto-sync restrictions. When set, a push/pull that is not allowed
   *  right now (e.g. push while locked, pull while editing) returns a
   *  "deferred" outcome instead of touching either side. */
  auto?: { allowPush: boolean; allowPull: boolean };
}

export interface SyncOutcome {
  action:
    | "pushed" | "pulled" | "up-to-date" | "cancelled"
    | "downloaded-remote" | "deferred";
  message: string;
  /** True when the local vault was replaced (caller should lock/reload). */
  replacedLocal: boolean;
  /** Set when a conflict was auto-resolved by most-recent-wins. The
   *  caller must NOT show a notice/toast for this (Junan: silent);
   *  it is reflected only in sync status / last-sync settings. */
  resolution?: SyncResolution;
}

function validateRemoteVaultText(text: string): void {
  try {
    parseVaultFile(text);
  } catch (e) {
    const reason = e instanceof Error ? e.message : String(e);
    const kb = (new TextEncoder().encode(text).length / 1024).toFixed(1);
    throw new GitHubSyncError(
      `The file downloaded from GitHub (${kb} KB) is not a valid MyVault vault: ${reason}. Local vault was not changed.`,
    );
  }
}

interface ResolutionContext {
  winner: "local" | "remote";
  localModifiedAt: number;
  remoteModifiedAt: number;
}

async function pushLocal(
  deps: SyncDeps,
  localText: string,
  remoteSha: string | null,
  resolution?: ResolutionContext,
): Promise<SyncOutcome> {
  parseVaultFile(localText); // never push a corrupt local vault over a good remote
  const bytes = new TextEncoder().encode(localText).length;
  // Never auto-confirm a very large push: auto-sync's confirm returns
  // false, so this defers to an explicit manual sync.
  if (bytes >= SYNC_WARN_BYTES && !(await deps.confirmLargePush(bytes))) {
    return {
      action: "cancelled",
      message:
        "Vault is very large (50 MB+). Open Settings and run Sync now to confirm the push.",
      replacedLocal: false,
    };
  }
  const state = loadSyncState(deps.settings);
  const localModifiedAt =
    resolution?.localModifiedAt ?? reliableLocalModifiedAt(state);
  const uploaded = await deps.client.putRemoteFile(
    localText,
    remoteSha,
    localModifiedAt,
  );
  const resolved: SyncResolution | undefined = resolution
    ? {
        at: Date.now(),
        winner: "local",
        localModifiedAt: resolution.localModifiedAt,
        remoteModifiedAt: resolution.remoteModifiedAt,
        // The overwritten remote version remains in repo commit history.
        backup: "GitHub repo commit history",
      }
    : undefined;
  saveSyncState({
    target: targetOf(deps.settings),
    remoteSha: uploaded.sha,
    localHash: await sha256Hex(localText),
    lastSyncAt: Date.now(),
    lastAction: resolved
      ? "conflict auto-resolved: this device was newer, pushed"
      : "pushed",
    localModifiedAt,
    remoteModifiedAt: uploaded.modifiedAt,
    lastResolution: resolved ?? state?.lastResolution ?? null,
  });
  return {
    action: "pushed",
    message: resolved
      ? "Conflict auto-resolved: this device's vault was newer and was pushed. The GitHub version is kept in the repo's commit history."
      : "Encrypted vault pushed to GitHub.",
    replacedLocal: false,
    resolution: resolved,
  };
}

async function pullRemote(
  deps: SyncDeps,
  remote: RemoteFile,
  resolution?: ResolutionContext,
  expectedLocalHash?: string | null,
): Promise<SyncOutcome> {
  if (remote.text === null) throw new GitHubSyncError("Remote vault was not downloaded.");
  validateRemoteVaultText(remote.text);
  // Last-moment recheck: editing may have started, or the local vault
  // may have changed, while downloading/confirming. Never replace then.
  if (deps.beforeReplaceLocal && !(await deps.beforeReplaceLocal()))
    return {
      action: "deferred",
      message: "A newer vault is on GitHub. It will be pulled when you finish editing.",
      replacedLocal: false,
    };
  if (expectedLocalHash !== undefined) {
    const nowText = await deps.getLocalVaultText();
    const nowHash = nowText === null ? null : await sha256Hex(nowText);
    if (nowHash !== expectedLocalHash)
      return {
        action: "deferred",
        message: "The local vault changed while syncing. Nothing was overwritten; sync again.",
        replacedLocal: false,
      };
  }
  // replaceLocalVaultText keeps the previous (losing) local vault as a
  // local backup copy before replacing — see backend.replaceVaultText.
  await deps.replaceLocalVaultText(remote.text, {
    // A most-recent-wins loser is protected from backup rotation.
    protectedBackup: !!resolution,
    backupLabel: resolution ? "conflict-loser" : "pre-pull",
  });
  const state = loadSyncState(deps.settings);
  const remoteModifiedAt =
    resolution?.remoteModifiedAt ??
    (await deps.client.getRemoteModifiedAt().catch(() => null));
  const resolved: SyncResolution | undefined = resolution
    ? {
        at: Date.now(),
        winner: "remote",
        localModifiedAt: resolution.localModifiedAt,
        remoteModifiedAt: resolution.remoteModifiedAt,
        backup:
          "previous local vault backup on this device (Settings → GitHub sync → Restore previous local vault backup)",
      }
    : undefined;
  saveSyncState({
    target: targetOf(deps.settings),
    remoteSha: remote.sha,
    localHash: await sha256Hex(remote.text),
    lastSyncAt: Date.now(),
    lastAction: resolved
      ? "conflict auto-resolved: GitHub was newer, pulled"
      : "pulled",
    localModifiedAt: remoteModifiedAt,
    remoteModifiedAt,
    lastResolution: resolved ?? state?.lastResolution ?? null,
  });
  return {
    action: "pulled",
    message: resolved
      ? "Conflict auto-resolved: the GitHub vault was newer and was pulled. This device's previous vault is kept as a local backup (Settings → GitHub sync → Restore previous local vault backup). Unlock with your master password."
      : "Encrypted vault pulled from GitHub. Unlock with your master password.",
    replacedLocal: true,
    resolution: resolved,
  };
}

/** Smart manual sync: push, pull, up-to-date, or conflict dialog.
 *  Neither side is ever overwritten without the matching confirmation. */
export async function syncNow(deps: SyncDeps): Promise<SyncOutcome> {
  await deps.client.requirePrivateRepo();
  const localText = await deps.getLocalVaultText();
  const localHash = localText === null ? null : await sha256Hex(localText);
  const state = loadSyncState(deps.settings);
  let remote = await deps.client.getRemoteFile(false);

  // Download remote content only when needed to decide: no baseline and
  // both sides exist (compare hashes), or a pull/conflict is likely.
  let remoteHash: string | null = null;
  const needContentToDecide =
    remote !== null &&
    localHash !== null &&
    (!state ||
      localHash !== state.localHash ||
      remote.sha !== state.remoteSha);
  if (remote !== null && needContentToDecide) {
    remote = await deps.client.getRemoteFile(true);
    if (remote?.text != null) {
      validateRemoteVaultText(remote.text);
      remoteHash = await sha256Hex(remote.text);
    }
  }

  let decision = decideSync({
    localHash,
    remoteSha: remote?.sha ?? null,
    remoteHash,
    state,
  });

  // A changed recovery-key wrapping must never be overwritten silently
  // in either direction, even when only one side changed since the
  // baseline (e.g. a regenerated recovery key). Force the ask dialog.
  const wrapDiffers =
    localText !== null &&
    remote?.text != null &&
    remoteHash !== localHash &&
    recoveryWrapDiffers(localText, remote.text);
  if (wrapDiffers && (decision === "push" || decision === "pull"))
    decision = "conflict";

  switch (decision) {
    case "nothing-to-sync":
      throw new GitHubSyncError(
        "No local vault and no remote vault file yet. Create a vault first, then sync.",
      );
    case "up-to-date": {
      if (remote && localHash) {
        saveSyncState({
          target: targetOf(deps.settings),
          remoteSha: remote.sha,
          localHash,
          lastSyncAt: Date.now(),
          lastAction: "up-to-date",
          localModifiedAt: state?.localModifiedAt ?? null,
          remoteModifiedAt: state?.remoteModifiedAt ?? null,
          lastResolution: state?.lastResolution ?? null,
        });
      }
      return { action: "up-to-date", message: "Already in sync.", replacedLocal: false };
    }
    case "push":
      if (deps.auto && !deps.auto.allowPush)
        return {
          action: "deferred",
          message: "Local changes will auto-sync after you unlock.",
          replacedLocal: false,
        };
      return pushLocal(deps, localText!, remote?.sha ?? null);
    case "pull": {
      if (deps.auto && !deps.auto.allowPull)
        return {
          action: "deferred",
          message: "A newer vault is on GitHub. It will be pulled when you finish editing.",
          replacedLocal: false,
        };
      if (remote!.text === null) remote = await deps.client.getRemoteFile(true);
      if (localText !== null && !(await deps.confirmPullOverwrite()))
        return { action: "cancelled", message: "Pull cancelled.", replacedLocal: false };
      return pullRemote(deps, remote!, undefined, localHash);
    }
    case "conflict": {
      if (remote!.text === null) remote = await deps.client.getRemoteFile(true);
      validateRemoteVaultText(remote!.text!);
      // Most-recent-wins (default): resolve silently when both
      // timestamps are trustworthy and clearly apart. The losing
      // version is kept — remote in repo commit history, local as the
      // previous-vault backup replaceLocalVaultText makes. Near-equal
      // or missing timestamps, and "ask" mode, fall through to the
      // conflict modal below. Locked/editing deferral still applies.
      // NEVER resolve by recency with no sync baseline (a new empty
      // vault is always "newest") or when the recovery-key wrapping
      // differs: those always ask.
      const mustAsk = !state || wrapDiffers;
      if (!mustAsk && deps.settings.conflictMode !== "ask") {
        const localModifiedAt = reliableLocalModifiedAt(state);
        const remoteModifiedAt = await deps.client.getRemoteModifiedAt();
        const winner = resolveConflictByRecency(
          localModifiedAt,
          remoteModifiedAt,
        );
        if (winner !== null) {
          const context: ResolutionContext = {
            winner,
            localModifiedAt: localModifiedAt!,
            remoteModifiedAt: remoteModifiedAt!,
          };
          if (winner === "local") {
            if (deps.auto && !deps.auto.allowPush)
              return {
                action: "deferred",
                message:
                  "This device's vault is newer. It will auto-sync after you unlock.",
                replacedLocal: false,
              };
            return pushLocal(deps, localText!, remote!.sha, context);
          }
          if (deps.auto && !deps.auto.allowPull)
            return {
              action: "deferred",
              message:
                "A newer vault is on GitHub. It will be pulled when you finish editing.",
              replacedLocal: false,
            };
          return pullRemote(deps, remote!, context, localHash);
        }
      }
      const choice = await deps.onConflict(
        conflictReason(!state, wrapDiffers),
      );
      if (choice === "cancel")
        return { action: "cancelled", message: "Sync cancelled; nothing was overwritten.", replacedLocal: false };
      if (choice === "download-remote") {
        await deps.downloadRemoteBackup(remote!.text!);
        return {
          action: "downloaded-remote",
          message: "Remote vault downloaded as a backup file. Local and remote vaults unchanged.",
          replacedLocal: false,
        };
      }
      if (choice === "use-remote") {
        if (!(await deps.confirmPullOverwrite()))
          return { action: "cancelled", message: "Pull cancelled.", replacedLocal: false };
        return pullRemote(deps, remote!, undefined, localHash);
      }
      // keep-mine: the explicit choice IS the confirmation for this
      // conflict (auto-sync's confirmForcePush always returns false).
      // If the remote changed again while deciding, ask again.
      for (let attempt = 0; attempt < 3; attempt++) {
        const nowRemote = await deps.client.getRemoteFile(false);
        if (!nowRemote || nowRemote.sha === remote!.sha)
          return pushLocal(deps, localText!, remote!.sha);
        remote = await deps.client.getRemoteFile(true);
        if (remote?.text != null) validateRemoteVaultText(remote.text);
        const again = await deps.onConflict({
          noBaseline: false,
          recoveryWrapDiffers: wrapDiffers,
          message:
            "The GitHub vault changed again while you were deciding. Nothing has been overwritten. Choose what to do:",
        });
        if (again !== "keep-mine")
          return {
            action: "cancelled",
            message: "Sync cancelled; nothing was overwritten.",
            replacedLocal: false,
          };
      }
      return {
        action: "cancelled",
        message: "The GitHub vault kept changing. Nothing was overwritten; sync again.",
        replacedLocal: false,
      };
    }
  }
}

/** Explicit pull (bootstrap a new device, or deliberately take remote). */
export async function pullNow(deps: SyncDeps): Promise<SyncOutcome> {
  await deps.client.requirePrivateRepo();
  const remote = await deps.client.getRemoteFile(true);
  if (!remote)
    throw new GitHubSyncError(
      "No vault file found in that repo/branch/path yet. Push from your other device first.",
    );
  validateRemoteVaultText(remote.text!);
  const localText = await deps.getLocalVaultText();
  if (localText !== null) {
    if ((await sha256Hex(localText)) === (await sha256Hex(remote.text!))) {
      saveSyncState({
        target: targetOf(deps.settings),
        remoteSha: remote.sha,
        localHash: await sha256Hex(localText),
        lastSyncAt: Date.now(),
        lastAction: "up-to-date",
        localModifiedAt: loadSyncState(deps.settings)?.localModifiedAt ?? null,
        remoteModifiedAt: loadSyncState(deps.settings)?.remoteModifiedAt ?? null,
        lastResolution: loadSyncState(deps.settings)?.lastResolution ?? null,
      });
      return { action: "up-to-date", message: "Already in sync.", replacedLocal: false };
    }
    if (!(await deps.confirmPullOverwrite()))
      return { action: "cancelled", message: "Pull cancelled.", replacedLocal: false };
  }
  return pullRemote(
    deps,
    remote,
    undefined,
    localText === null ? null : await sha256Hex(localText),
  );
}

/** Explicit push. Still refuses to silently overwrite a remote that
 *  changed since the last sync baseline. */
export async function pushNow(deps: SyncDeps): Promise<SyncOutcome> {
  await deps.client.requirePrivateRepo();
  const localText = await deps.getLocalVaultText();
  if (localText === null)
    throw new GitHubSyncError("No local vault to push. Create or pull a vault first.");
  const remote = await deps.client.getRemoteFile(false);
  const state = loadSyncState(deps.settings);
  if (remote && (!state || remote.sha !== state.remoteSha)) {
    // Remote exists and is not the version we last synced: confirm
    // before overwriting it, unless it is byte-identical to local.
    const withContent = await deps.client.getRemoteFile(true);
    if (withContent?.text != null) {
      validateRemoteVaultText(withContent.text);
      if ((await sha256Hex(withContent.text)) === (await sha256Hex(localText))) {
        saveSyncState({
          target: targetOf(deps.settings),
          remoteSha: remote.sha,
          localHash: await sha256Hex(localText),
          lastSyncAt: Date.now(),
          lastAction: "up-to-date",
        });
        return { action: "up-to-date", message: "Already in sync.", replacedLocal: false };
      }
    }
    if (!(await deps.confirmForcePush()))
      return { action: "cancelled", message: "Push cancelled.", replacedLocal: false };
  }
  return pushLocal(deps, localText, remote?.sha ?? null);
}

export async function testConnection(
  client: GitHubSyncClient,
): Promise<string> {
  const repo = await client.checkRepo();
  if (!repo.private)
    throw new GitHubSyncError(
      "Connected, but that repository is public. MyVault will not sync to a public repo — use a private repo.",
    );
  const remote = await client.getRemoteFile(false);
  return remote
    ? `Connected to private repo. Remote vault file exists (${(remote.size / 1024).toFixed(1)} KB).`
    : "Connected to private repo. No remote vault file yet — first push will create it.";
}
