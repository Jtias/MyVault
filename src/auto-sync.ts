// Auto-sync controller for GitHub private-repo sync.
//
// Safety model (same decision/conflict logic as manual sync):
// - Auto-push only while unlocked, debounced after vault changes.
// - Auto-pull only when the local vault is unchanged since the last
//   sync baseline (syncNow's "pull" decision), never while a note or
//   secret is open for editing, and the previous local vault is kept
//   as a backup by backend.replaceVaultText before replacing.
// - Both-sides-changed is a conflict: most-recent-wins resolves it
//   silently (status only, no notice) when timestamps are trustworthy
//   and clearly apart, keeping the losing version as a backup;
//   near-equal/unreliable timestamps or "ask" mode show the modal when
//   unlocked and not editing, otherwise defer with a visible status.
// - Locked: no auto-push. An auto-pull check before unlock may replace
//   the encrypted vault file (validated + local backup kept) and the
//   user is notified; decryption still needs the master password.
// - Auth failures (401 / non-rate-limit 403) pause auto-sync until the
//   user saves/tests settings again. Network/rate-limit failures back
//   off exponentially. One sync at a time per tab, and a storage lock
//   with expiry keeps multiple web tabs from syncing simultaneously.

import { backend } from "./backend";
import {
  GitHubSyncClient,
  classifySyncError,
  loadSavedToken,
  loadSettings,
  recordLocalVaultModified,
  loadSyncState,
  syncNow,
  validateSettings,
  type ConflictChoice,
  type ConflictReason,
  type SyncDeps,
  type SyncOutcome,
} from "./sync";

export const AUTO_PUSH_DEBOUNCE_MS = 1_000;
export const AUTO_CHECK_INTERVAL_MS = 3 * 60_000;
export const FOCUS_CHECK_THROTTLE_MS = 60_000;
export const LOCK_TTL_MS = 45_000;
const LOCK_HEARTBEAT_MS = 15_000;
const LOCK_KEY = "myvault-auto-sync-lock-v1";
const EDITING_KEY = "myvault-editing-tab-v1";

export type AutoSyncPhase =
  | "off" // toggle off, or sync not configured
  | "needs-token" // on, but token not remembered on this device
  | "idle"
  | "syncing"
  | "deferred" // remote update / conflict waiting for a safe moment
  | "conflict"
  | "paused-auth"
  | "error"; // backing off, will retry

export interface AutoSyncStatus {
  phase: AutoSyncPhase;
  message: string;
  lastAttemptAt: number | null;
  lastSuccessAt: number | null;
  lastAction: string | null;
  nextRetryAt: number | null;
}

/** Exponential backoff: 30s, 1m, 2m, 4m, 8m, capped at 15m. */
export function nextBackoffMs(attempt: number): number {
  return Math.min(30_000 * 2 ** Math.max(0, attempt), 15 * 60_000);
}

// ---- Cross-tab lock (pure decision, unit-tested) ---------------------------

export interface TabLock {
  owner: string;
  expiresAt: number;
}

/** Decide whether `owner` may take the lock at `now`. An expired lock,
 *  no lock, or our own lock may be taken/renewed; a live lock held by
 *  another tab may not. */
export function tryAcquireLock(
  existing: TabLock | null,
  owner: string,
  now: number,
  ttlMs: number = LOCK_TTL_MS,
): TabLock | null {
  if (existing && existing.owner !== owner && existing.expiresAt > now)
    return null;
  return { owner, expiresAt: now + ttlMs };
}

/** Another tab has a note/secret open: auto-pull must defer there too,
 *  or replacing the vault would lock that tab mid-edit. */
export function isOtherTabEditing(
  record: TabLock | null,
  owner: string,
  now: number,
): boolean {
  return !!record && record.owner !== owner && record.expiresAt > now;
}

function readTabLock(key: string = LOCK_KEY): TabLock | null {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as TabLock;
    if (typeof parsed.owner !== "string" || typeof parsed.expiresAt !== "number")
      return null;
    return parsed;
  } catch {
    return null;
  }
}

// ---- Scheduler: debounce + coalescing + one-at-a-time (unit-tested) -------

export interface SchedulerTimers {
  setTimeout: (fn: () => void, ms: number) => unknown;
  clearTimeout: (handle: unknown) => void;
}

const realTimers: SchedulerTimers = {
  setTimeout: (fn, ms) => window.setTimeout(fn, ms),
  clearTimeout: (handle) => window.clearTimeout(handle as number),
};

/**
 * Runs `run(reason)` with three guarantees:
 * - schedule() debounces: rapid calls coalesce into one run.
 * - trigger() never runs concurrently with itself; calls made while a
 *   run is in flight queue exactly one follow-up run.
 * - stop() cancels a pending debounced run (an in-flight run finishes).
 */
export class SyncScheduler {
  private timer: unknown = null;
  private running: Promise<void> | null = null;
  private queuedReason: string | null = null;
  private stopped = false;

  constructor(
    private run: (reason: string) => Promise<void>,
    private timers: SchedulerTimers = realTimers,
  ) {}

  get isRunning(): boolean {
    return this.running !== null;
  }

  schedule(reason: string, delayMs: number): void {
    if (this.stopped) return;
    if (this.timer !== null) this.timers.clearTimeout(this.timer);
    this.timer = this.timers.setTimeout(() => {
      this.timer = null;
      void this.trigger(reason);
    }, delayMs);
  }

  cancelScheduled(): void {
    if (this.timer !== null) this.timers.clearTimeout(this.timer);
    this.timer = null;
  }

  trigger(reason: string): Promise<void> {
    if (this.stopped) return Promise.resolve();
    this.cancelScheduled();
    if (this.running) {
      // Coalesce everything that arrives during a run into one more run.
      this.queuedReason = reason;
      return this.running;
    }
    const loop = async () => {
      let current: string | null = reason;
      while (current !== null && !this.stopped) {
        this.queuedReason = null;
        await this.run(current);
        current = this.queuedReason;
      }
    };
    this.running = loop().finally(() => {
      this.running = null;
    });
    return this.running;
  }

  /** Queue work behind any in-flight run and wait for it (manual sync). */
  async runExclusive<T>(fn: () => Promise<T>): Promise<T> {
    if (this.running) await this.running.catch(() => {});
    this.cancelScheduled();
    let result!: T;
    const task = (async () => {
      result = await fn();
    })();
    this.running = task.then(
      () => undefined,
      () => undefined,
    );
    try {
      await task;
      return result;
    } finally {
      this.running = null;
      if (this.queuedReason !== null && !this.stopped) {
        const reason = this.queuedReason;
        this.queuedReason = null;
        void this.trigger(reason);
      }
    }
  }

  stop(): void {
    this.stopped = true;
    this.cancelScheduled();
    this.queuedReason = null;
  }

  start(): void {
    this.stopped = false;
  }
}

// ---- Controller -------------------------------------------------------------

export interface AutoSyncContext {
  /** "main" screen: vault unlocked. */
  unlocked: boolean;
  /** A note/secret editor is open. Pulls/conflicts defer until closed. */
  editing: boolean;
}

export interface AutoSyncHooks {
  getContext: () => AutoSyncContext;
  /** Local vault was replaced by a pull: lock/reload UI. `silent` is
   *  true for most-recent-wins auto-resolution: lock without any
   *  notice/toast (status in Settings reflects it). */
  onVaultReplaced: (message: string, silent?: boolean) => void;
  /** Show the conflict modal (only called unlocked + not editing). */
  onConflict: (reason: ConflictReason) => Promise<ConflictChoice>;
  /** One-off user notice (pull done, conflict waiting, auth paused). */
  onNotice: (message: string) => void;
}

const tabId =
  typeof crypto !== "undefined" && "randomUUID" in crypto
    ? crypto.randomUUID()
    : `tab-${Date.now()}-${Math.random()}`;

class AutoSyncController {
  private hooks: AutoSyncHooks | null = null;
  private listeners = new Set<(s: AutoSyncStatus) => void>();
  private status: AutoSyncStatus = {
    phase: "off",
    message: "Auto-sync is off.",
    lastAttemptAt: null,
    lastSuccessAt: null,
    lastAction: null,
    nextRetryAt: null,
  };
  private scheduler = new SyncScheduler((reason) => this.performSync(reason));
  private interval: number | undefined;
  private retryTimer: number | undefined;
  private heartbeat: number | undefined;
  private failures = 0;
  private authPaused = false;
  private lastFocusCheckAt = 0;
  private started = false;
  private conflictDeferred = false;
  /** A local change is waiting to be pushed (debounce pending or a
   *  sync is owed). Flush triggers push it immediately. */
  private pendingPush = false;
  /** Flush (lock/hide/exit) captured while unlocked: allow that one
   *  run to push even though the UI locks/hides right after. */
  private flushAllowPush = false;
  private editingHeartbeat: number | undefined;

  subscribe(cb: (s: AutoSyncStatus) => void): () => void {
    this.listeners.add(cb);
    cb(this.status);
    return () => this.listeners.delete(cb);
  }

  getStatus(): AutoSyncStatus {
    return this.status;
  }

  private setStatus(patch: Partial<AutoSyncStatus>) {
    this.status = { ...this.status, ...patch };
    this.listeners.forEach((cb) => cb(this.status));
  }

  /** Why auto-sync can or cannot run right now. */
  private availability(): { ok: boolean; phase: AutoSyncPhase; message: string } {
    const settings = loadSettings();
    if (!settings.autoSync)
      return { ok: false, phase: "off", message: "Auto-sync is off. Sync is manual." };
    if (!settings.owner.trim())
      return {
        ok: false,
        phase: "off",
        message: "Auto-sync is on, but GitHub sync is not configured yet.",
      };
    try {
      validateSettings(settings);
    } catch {
      return {
        ok: false,
        phase: "off",
        message: "Auto-sync is on, but the sync settings are incomplete.",
      };
    }
    if (!settings.rememberToken || !loadSavedToken())
      return {
        ok: false,
        phase: "needs-token",
        message:
          "Auto-sync needs the token remembered on this device — without it there is no token available after lock or restart. Check “Remember token on this device” and save, or keep syncing manually.",
      };
    if (this.authPaused)
      return {
        ok: false,
        phase: "paused-auth",
        message:
          "Auto-sync paused: GitHub rejected the token. Fix the token in sync settings, then Test connection or Save settings to resume.",
      };
    return { ok: true, phase: "idle", message: "Auto-sync is on." };
  }

  private refreshIdleStatus() {
    if (this.scheduler.isRunning) return;
    const avail = this.availability();
    const state = loadSyncState(loadSettings());
    this.setStatus({
      phase: avail.ok
        ? this.conflictDeferred
          ? "conflict"
          : this.status.phase === "deferred"
            ? "deferred"
            : "idle"
        : avail.phase,
      message: avail.ok
        ? this.conflictDeferred
          ? "Sync conflict waiting — open Settings and run Sync now to resolve it. Nothing was overwritten."
          : this.status.phase === "deferred"
            ? this.status.message
            : "Auto-sync is on."
        : avail.message,
      lastSuccessAt: state?.lastSyncAt ?? this.status.lastSuccessAt,
      lastAction: state?.lastAction ?? this.status.lastAction,
      nextRetryAt: avail.ok ? this.status.nextRetryAt : null,
    });
  }

  start(hooks: AutoSyncHooks) {
    this.hooks = hooks;
    if (this.started) {
      this.refreshIdleStatus();
      return;
    }
    this.started = true;
    this.scheduler.start();
    this.refreshIdleStatus();
    // Check on app open (may auto-pull before unlock; never pushes locked).
    this.scheduler.schedule("open", 1_500);
    this.interval = window.setInterval(() => {
      const ctx = this.hooks?.getContext();
      if (ctx?.unlocked) void this.scheduler.trigger("periodic");
    }, AUTO_CHECK_INTERVAL_MS);
    window.addEventListener("focus", this.onFocus);
    document.addEventListener("visibilitychange", this.onVisibility);
    window.addEventListener("online", this.onOnline);
    // Near-immediate sync: flush a pending push when the user leaves
    // (window blur, tab hide, page exit) instead of waiting out the
    // debounce. Best effort on pagehide — the browser may not let the
    // request finish; anything missed syncs on next open/unlock.
    window.addEventListener("blur", this.onLeave);
    window.addEventListener("pagehide", this.onLeave);
  }

  private onFocus = () => this.focusCheck();
  private onVisibility = () => {
    if (document.visibilityState === "visible") this.focusCheck();
    else void this.flush("hide");
  };
  private onLeave = () => {
    void this.flush("leave");
  };

  /** Push a pending local change right now (lock, editor close,
   *  blur/hide/exit). No-op when nothing is pending or auto-sync
   *  cannot run. Captures push permission at call time so a flush
   *  started while unlocked still pushes as the UI locks. */
  flush(reason: string): Promise<void> {
    if (!this.pendingPush) return Promise.resolve();
    const ctx = this.hooks?.getContext();
    if (!ctx?.unlocked) return Promise.resolve();
    if (!this.availability().ok) return Promise.resolve();
    this.flushAllowPush = true;
    return this.scheduler.trigger(`flush-${reason}`);
  }

  get hasPendingPush(): boolean {
    return this.pendingPush;
  }
  private onOnline = () => {
    this.failures = 0;
    void this.scheduler.trigger("online");
  };

  private focusCheck() {
    const now = Date.now();
    if (now - this.lastFocusCheckAt < FOCUS_CHECK_THROTTLE_MS) return;
    this.lastFocusCheckAt = now;
    void this.scheduler.trigger("focus");
  }

  /** Vault content changed while unlocked: debounce an auto-push. */
  notifyVaultChanged() {
    const ctx = this.hooks?.getContext();
    if (!ctx?.unlocked) return; // never auto-push from locked state
    // Timestamp the local change for most-recent-wins, even if
    // auto-sync cannot run right now (off / token not remembered).
    recordLocalVaultModified();
    this.pendingPush = true;
    if (!this.availability().ok) {
      this.refreshIdleStatus();
      return;
    }
    this.scheduler.schedule("change", AUTO_PUSH_DEBOUNCE_MS);
  }

  /** Just unlocked: check for remote updates / push local changes. */
  notifyUnlocked() {
    void this.scheduler.trigger("unlock");
  }

  /** Publish/clear this tab's editing presence for other tabs. */
  setEditingPresence(editing: boolean) {
    window.clearInterval(this.editingHeartbeat);
    const write = () => {
      try {
        if (editing)
          localStorage.setItem(
            EDITING_KEY,
            JSON.stringify({ owner: tabId, expiresAt: Date.now() + 30_000 }),
          );
        else if (readTabLock(EDITING_KEY)?.owner === tabId)
          localStorage.removeItem(EDITING_KEY);
      } catch {
        /* storage unavailable */
      }
    };
    write();
    if (editing) this.editingHeartbeat = window.setInterval(write, 10_000);
  }

  /** Editor closed: a deferred pull/conflict can proceed now. */
  notifyEditingEnded() {
    if (this.status.phase === "deferred" || this.conflictDeferred)
      void this.scheduler.trigger("editing-ended");
  }

  /** Locking: cancel pending auto-push; an in-flight sync finishes but
   *  will not start another. Local changes sync after next unlock. */
  notifyLocked() {
    // A flush started just before locking keeps its captured push
    // permission; a merely-debounced push is cancelled and syncs
    // after next unlock instead.
    if (!this.flushAllowPush) this.scheduler.cancelScheduled();
    this.refreshIdleStatus();
  }

  /** Settings saved/tested/disconnected in the panel: re-evaluate,
   *  clear an auth pause, and check promptly if now able. */
  refreshSettings(kick = true) {
    this.authPaused = false;
    this.conflictDeferred = false;
    this.failures = 0;
    window.clearTimeout(this.retryTimer);
    this.setStatus({ nextRetryAt: null });
    this.refreshIdleStatus();
    if (kick && this.availability().ok)
      this.scheduler.schedule("settings", 500);
  }

  /** Manual sync from the panel, serialized with auto-sync. */
  async runManual<T>(fn: () => Promise<T>): Promise<T> {
    // Serialize with this tab's auto-sync first, then take the cross-tab
    // lock, so the two locks can never be released out from under a run.
    try {
      return await this.scheduler.runExclusive(async () => {
        const release = await this.acquireTabLock(true);
        try {
          return await fn();
        } finally {
          release?.();
        }
      });
    } finally {
      this.refreshIdleStatus();
    }
  }

  private async acquireTabLock(wait: boolean): Promise<(() => void) | null> {
    const deadline = Date.now() + (wait ? 60_000 : 0);
    for (;;) {
      const lock = tryAcquireLock(readTabLock(), tabId, Date.now());
      if (lock) {
        try {
          localStorage.setItem(LOCK_KEY, JSON.stringify(lock));
          // Re-read: if another tab wrote after us, it wins and we skip.
          if (readTabLock()?.owner === tabId) {
            window.clearInterval(this.heartbeat);
            this.heartbeat = window.setInterval(() => {
              const renewed = tryAcquireLock(readTabLock(), tabId, Date.now());
              if (renewed?.owner === tabId) {
                try {
                  localStorage.setItem(LOCK_KEY, JSON.stringify(renewed));
                } catch {
                  /* ignore */
                }
              }
            }, LOCK_HEARTBEAT_MS);
            return () => {
              window.clearInterval(this.heartbeat);
              try {
                if (readTabLock()?.owner === tabId)
                  localStorage.removeItem(LOCK_KEY);
              } catch {
                /* ignore */
              }
            };
          }
        } catch {
          return () => {}; // storage unavailable: proceed single-tab
        }
      }
      if (Date.now() >= deadline) return null;
      await new Promise((r) => window.setTimeout(r, 1_000));
    }
  }

  private async performSync(reason: string): Promise<void> {
    const avail = this.availability();
    if (!avail.ok) {
      this.refreshIdleStatus();
      return;
    }
    if (typeof navigator !== "undefined" && navigator.onLine === false) {
      this.setStatus({
        phase: "error",
        message: "Auto-sync waiting — this device appears to be offline.",
      });
      this.scheduleRetry();
      return;
    }
    const release = await this.acquireTabLock(false);
    if (!release) return; // another tab is syncing; it covers this device
    const ctx = this.hooks?.getContext() ?? { unlocked: false, editing: false };
    this.setStatus({
      phase: "syncing",
      message: "Auto-syncing with GitHub…",
      lastAttemptAt: Date.now(),
      nextRetryAt: null,
    });
    try {
      const settings = loadSettings();
      const deps: SyncDeps = {
        client: new GitHubSyncClient(settings, loadSavedToken()),
        settings,
        getLocalVaultText: () => backend.getVaultText(),
        replaceLocalVaultText: (text, opts) => backend.replaceVaultText(text, opts),
        downloadRemoteBackup: (text) =>
          backend.saveVaultBackupText(text, "vault-remote-backup.evault.json"),
        // syncNow only reaches "pull" when local is unchanged since the
        // baseline (or absent), so auto-confirming is safe — unless the
        // user started editing in the meantime.
        confirmPullOverwrite: async () =>
          !(this.hooks?.getContext().editing ?? false),
        // Auto-sync never force-pushes on a guess and never prompts
        // about size; both need an explicit manual sync. (Most-recent-
        // wins resolution does not use confirmForcePush: it only runs
        // with trustworthy, clearly-apart timestamps, and the losing
        // remote version stays in repo commit history.)
        confirmForcePush: async () => false,
        beforeReplaceLocal: async () =>
          !(this.hooks?.getContext().editing ?? false) &&
          !isOtherTabEditing(readTabLock(EDITING_KEY), tabId, Date.now()),
        confirmLargePush: async () => false,
        onConflict: async (reason) => {
          const now = this.hooks?.getContext();
          if (
            !now?.unlocked ||
            now.editing ||
            isOtherTabEditing(readTabLock(EDITING_KEY), tabId, Date.now()) ||
            !this.hooks
          ) {
            this.conflictDeferred = true;
            return "cancel";
          }
          // User already chose "decide later": do not re-pop the modal
          // on every periodic/focus check. Manual Sync now (or saving
          // settings) clears the snooze and offers resolution again.
          if (this.conflictDeferred) return "cancel";
          const choice = await this.hooks.onConflict(reason);
          if (choice === "cancel") this.conflictDeferred = true;
          return choice;
        },
        auto: {
          allowPush: ctx.unlocked || this.flushAllowPush,
          allowPull:
            !ctx.editing &&
            !isOtherTabEditing(readTabLock(EDITING_KEY), tabId, Date.now()),
        },
      };
      const outcome: SyncOutcome = await syncNow(deps);
      this.failures = 0;
      this.flushAllowPush = false;
      if (outcome.action === "pushed" || outcome.action === "up-to-date")
        this.pendingPush = false;
      if (outcome.action === "deferred") {
        this.setStatus({ phase: "deferred", message: outcome.message });
        return;
      }
      if (outcome.action === "cancelled") {
        // Conflict deferred (ask mode / timestamps too close to call),
        // pull declined due to editing, or a large vault needing
        // manual confirmation.
        this.setStatus({
          phase: this.conflictDeferred ? "conflict" : "deferred",
          message: this.conflictDeferred
            ? "Sync conflict waiting — open Settings and run Sync now to resolve it. Nothing was overwritten."
            : outcome.message,
        });
        if (this.conflictDeferred)
          this.hooks?.onNotice(
            "Sync conflict: both this device and GitHub changed. Nothing was overwritten — resolve it in Settings → Sync now.",
          );
        return;
      }
      this.conflictDeferred = false;
      const state = loadSyncState(settings);
      this.setStatus({
        phase: "idle",
        // Auto-resolution is reflected here (Settings status) only —
        // no notice/toast is shown for it.
        message: outcome.resolution
          ? `Auto-sync: ${outcome.message}`
          : outcome.action === "pushed"
            ? "Auto-sync: pushed to GitHub."
            : outcome.action === "pulled"
              ? "Auto-sync: pulled the newer vault from GitHub."
              : "Auto-sync: already in sync.",
        lastSuccessAt: state?.lastSyncAt ?? Date.now(),
        lastAction: state?.lastAction ?? outcome.action,
      });
      if (outcome.replacedLocal)
        this.hooks?.onVaultReplaced(outcome.message, !!outcome.resolution);
      void reason;
    } catch (e) {
      this.flushAllowPush = false;
      const kind = classifySyncError(e);
      const message = e instanceof Error ? e.message : String(e);
      if (kind === "auth") {
        this.authPaused = true;
        this.setStatus({
          phase: "paused-auth",
          message:
            "Auto-sync paused: GitHub rejected the token. Fix the token in sync settings, then Test connection or Save settings to resume.",
          nextRetryAt: null,
        });
        this.hooks?.onNotice(
          "Auto-sync paused — GitHub rejected the token. Update it in Settings.",
        );
        return;
      }
      this.failures += 1;
      this.setStatus({
        phase: "error",
        message: `Auto-sync failed (${message}) Retrying automatically.`,
      });
      this.scheduleRetry();
    } finally {
      release();
    }
  }

  private scheduleRetry() {
    window.clearTimeout(this.retryTimer);
    const delay = nextBackoffMs(this.failures - 1);
    this.setStatus({ nextRetryAt: Date.now() + delay });
    this.retryTimer = window.setTimeout(() => {
      void this.scheduler.trigger("retry");
    }, delay);
  }
}

export const autoSync = new AutoSyncController();
