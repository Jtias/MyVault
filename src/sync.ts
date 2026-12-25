// GitHub private-repo sync for the encrypted vault file.
//
// Only the already-encrypted vault bytes ever leave the device. The
// master password and recovery key are never sent anywhere, and the
// GitHub token is sent only to api.github.com (enforced by CSP
// connect-src as well as by this code, which builds every URL from a
// fixed host). Manual sync lives here; auto-sync scheduling (debounce,
// periodic checks, backoff, cross-tab lock) lives in auto-sync.ts and
// reuses the same decision/conflict logic, so neither path can silently
// overwrite the other side.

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
}

export const DEFAULT_SETTINGS: SyncSettings = {
  owner: "",
  repo: "MyVaultSync",
  branch: "main",
  path: "vault.evault.json",
  rememberToken: false,
  autoSync: true,
};

/** GitHub rejects files of 100 MB or more in a normal repo. */
export const GITHUB_FILE_LIMIT_BYTES = 100 * 1024 * 1024;
/** Warn (and ask) before pushing a vault this large: the Contents API
 *  base64-inflates the payload by a third and every sync is a commit. */
export const SYNC_WARN_BYTES = 50 * 1024 * 1024;

const SETTINGS_KEY = "myvault-sync-settings-v1";
const TOKEN_KEY = "myvault-sync-token-v1";
const STATE_KEY = "myvault-sync-state-v1";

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

export function saveSyncState(state: SyncState): void {
  try {
    storage()?.setItem(STATE_KEY, JSON.stringify(state));
  } catch {
    /* storage unavailable: next sync treats it as no baseline (conflict-safe) */
  }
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
   *  The JSON contents response omits content for larger files, so fall
   *  back to the raw media type in that case. */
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
      if (typeof data.content === "string" && data.content.length > 0) {
        text = base64ToText(data.content);
      } else if (size > 0) {
        const raw = await this.request(url, { method: "GET" }, "application/vnd.github.raw+json");
        if (!raw.ok)
          throw apiError(raw.status, raw.headers, await raw.text());
        text = await raw.text();
      } else {
        text = "";
      }
    }
    return { sha: data.sha, size, text };
  }

  /** Create or update the remote file. `sha` is required by GitHub when
   *  updating; omitting it on an existing file fails rather than
   *  silently overwriting, which is the behaviour we want. */
  async putRemoteFile(text: string, sha: string | null): Promise<string> {
    const bytes = new TextEncoder().encode(text).length;
    if (bytes >= GITHUB_FILE_LIMIT_BYTES)
      throw new GitHubSyncError(
        `Your encrypted vault is ${(bytes / (1024 * 1024)).toFixed(1)} MB, at or over GitHub's 100 MB file limit. It cannot sync through the Contents API — remove large files or transfer an encrypted backup manually.`,
      );
    const { branch, path } = this.settings;
    const encodedPath = path.split("/").map(encodeURIComponent).join("/");
    const body: Record<string, string> = {
      message: "MyVault sync",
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
    const data = (await response.json()) as { content?: { sha?: string } };
    const newSha = data.content?.sha;
    if (typeof newSha !== "string")
      throw new GitHubSyncError("GitHub accepted the upload but returned no file SHA.");
    return newSha;
  }
}

// ---- Orchestration ----------------------------------------------------------

export type ConflictChoice = "keep-mine" | "use-remote" | "download-remote" | "cancel";

export interface SyncDeps {
  client: GitHubSyncClient;
  settings: SyncSettings;
  /** Current local encrypted vault text, or null if none exists yet. */
  getLocalVaultText: () => Promise<string | null>;
  /** Validate + back up current local vault + replace + lock. */
  replaceLocalVaultText: (text: string) => Promise<void>;
  /** Save the remote vault as a backup file without replacing local. */
  downloadRemoteBackup: (text: string) => Promise<void>;
  /** Ask before overwriting the local vault with the remote one. */
  confirmPullOverwrite: () => Promise<boolean>;
  /** Ask before force-pushing over a remote that changed since baseline. */
  confirmForcePush: () => Promise<boolean>;
  /** Ask before pushing a very large vault. */
  confirmLargePush: (bytes: number) => Promise<boolean>;
  onConflict: () => Promise<ConflictChoice>;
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
}

function validateRemoteVaultText(text: string): void {
  try {
    parseVaultFile(text);
  } catch {
    throw new GitHubSyncError(
      "The file downloaded from GitHub is not a valid MyVault vault. Local vault was not changed.",
    );
  }
}

async function pushLocal(
  deps: SyncDeps,
  localText: string,
  remoteSha: string | null,
): Promise<SyncOutcome> {
  parseVaultFile(localText); // never push a corrupt local vault over a good remote
  const bytes = new TextEncoder().encode(localText).length;
  if (bytes >= SYNC_WARN_BYTES && !(await deps.confirmLargePush(bytes))) {
    return { action: "cancelled", message: "Push cancelled.", replacedLocal: false };
  }
  const newSha = await deps.client.putRemoteFile(localText, remoteSha);
  saveSyncState({
    target: targetOf(deps.settings),
    remoteSha: newSha,
    localHash: await sha256Hex(localText),
    lastSyncAt: Date.now(),
    lastAction: "pushed",
  });
  return {
    action: "pushed",
    message: "Encrypted vault pushed to GitHub.",
    replacedLocal: false,
  };
}

async function pullRemote(
  deps: SyncDeps,
  remote: RemoteFile,
): Promise<SyncOutcome> {
  if (remote.text === null) throw new GitHubSyncError("Remote vault was not downloaded.");
  validateRemoteVaultText(remote.text);
  await deps.replaceLocalVaultText(remote.text);
  saveSyncState({
    target: targetOf(deps.settings),
    remoteSha: remote.sha,
    localHash: await sha256Hex(remote.text),
    lastSyncAt: Date.now(),
    lastAction: "pulled",
  });
  return {
    action: "pulled",
    message: "Encrypted vault pulled from GitHub. Unlock with your master password.",
    replacedLocal: true,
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
      (localHash !== state.localHash && remote.sha !== state.remoteSha));
  if (remote !== null && needContentToDecide) {
    remote = await deps.client.getRemoteFile(true);
    if (remote?.text != null) {
      validateRemoteVaultText(remote.text);
      remoteHash = await sha256Hex(remote.text);
    }
  }

  const decision = decideSync({
    localHash,
    remoteSha: remote?.sha ?? null,
    remoteHash,
    state,
  });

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
      return pullRemote(deps, remote!);
    }
    case "conflict": {
      if (remote!.text === null) remote = await deps.client.getRemoteFile(true);
      validateRemoteVaultText(remote!.text!);
      const choice = await deps.onConflict();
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
        return pullRemote(deps, remote!);
      }
      // keep-mine
      if (!(await deps.confirmForcePush()))
        return { action: "cancelled", message: "Push cancelled.", replacedLocal: false };
      return pushLocal(deps, localText!, remote!.sha);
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
      });
      return { action: "up-to-date", message: "Already in sync.", replacedLocal: false };
    }
    if (!(await deps.confirmPullOverwrite()))
      return { action: "cancelled", message: "Pull cancelled.", replacedLocal: false };
  }
  return pullRemote(deps, remote);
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
