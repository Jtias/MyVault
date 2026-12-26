import { useCallback, useEffect, useRef, useState } from "react";
import { backend } from "./backend";
import { autoSync, type AutoSyncStatus } from "./auto-sync";
import {
  GitHubSyncClient,
  clearSavedToken,
  loadSavedToken,
  loadSettings,
  loadSyncState,
  pullNow,
  pushNow,
  recordLocalVaultModified,
  saveSettings,
  syncNow,
  testConnection,
  validateSettings,
  type ConflictChoice,
  type SyncDeps,
  type SyncSettings,
} from "./sync";

/**
 * GitHub private-repo sync settings + actions. Used in Settings (main)
 * and, in compact form, on the setup/unlock screen so a new device can
 * pull the encrypted vault before unlocking it with the master password.
 *
 * Token handling: typed token lives in component state only. It is
 * persisted (browser / desktop-webview local storage — not the OS
 * credential store) only if the user explicitly checks "remember".
 * A saved token is never rendered back into the field; the field stays
 * empty with a placeholder, and typing replaces it.
 */
export default function SyncPanel({
  compact = false,
  onVaultReplaced,
}: {
  compact?: boolean;
  onVaultReplaced: (silent?: boolean) => void;
}) {
  const [settings, setSettings] = useState<SyncSettings>(() => loadSettings());
  const [tokenInput, setTokenInput] = useState("");
  const [hasSavedToken, setHasSavedToken] = useState(() => loadSavedToken() !== "");
  const [showToken, setShowToken] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [lastSync, setLastSync] = useState(() => loadSyncState(loadSettings()));
  const [conflictOpen, setConflictOpen] = useState(false);
  const [autoStatus, setAutoStatus] = useState<AutoSyncStatus>(() =>
    autoSync.getStatus(),
  );
  useEffect(() => autoSync.subscribe(setAutoStatus), []);
  const conflictResolve = useRef<((choice: ConflictChoice) => void) | null>(null);

  // If this panel unmounts mid-conflict (e.g. auto-lock), resolve as
  // cancel so no overwrite can proceed unattended.
  useEffect(
    () => () => {
      conflictResolve.current?.("cancel");
      conflictResolve.current = null;
    },
    [],
  );

  const effectiveToken = tokenInput.trim() || loadSavedToken();

  const refreshLastSync = useCallback(() => {
    setLastSync(loadSyncState(settings));
  }, [settings]);

  const buildDeps = useCallback((): SyncDeps => {
    validateSettings(settings);
    const client = new GitHubSyncClient(settings, effectiveToken);
    return {
      client,
      settings,
      getLocalVaultText: () => backend.getVaultText(),
      replaceLocalVaultText: (text) => backend.replaceVaultText(text),
      downloadRemoteBackup: (text) =>
        backend.saveVaultBackupText(text, "vault-remote-backup.evault.json"),
      confirmPullOverwrite: async () =>
        window.confirm(
          "Replace the vault on this device with the one from GitHub?\n\n" +
            "Your current local vault is kept as a local backup copy, and " +
            "you will unlock the downloaded vault with its master password.",
        ),
      confirmForcePush: async () =>
        window.confirm(
          "The vault on GitHub changed since your last sync. Push anyway " +
            "and overwrite the GitHub version with this device's vault?\n\n" +
            "The overwritten version stays in the repo's commit history.",
        ),
      confirmLargePush: async (bytes) =>
        window.confirm(
          `Your encrypted vault is ${(bytes / (1024 * 1024)).toFixed(1)} MB. ` +
            "GitHub sync will upload it as one file and keep a copy in " +
            "commit history on every sync. Continue?",
        ),
      onConflict: () =>
        new Promise<ConflictChoice>((resolve) => {
          conflictResolve.current = resolve;
          setConflictOpen(true);
        }),
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settings, tokenInput, hasSavedToken]);

  const run = async (fn: () => Promise<string>) => {
    setError("");
    setStatus("");
    setBusy(true);
    try {
      // Persist settings (and token only if explicitly remembered)
      // before acting, so a successful sync baseline matches them.
      validateSettings(settings);
      saveSettings(settings, effectiveToken);
      setHasSavedToken(loadSavedToken() !== "");
      const message = await autoSync.runManual(fn);
      // A successful manual action proves settings/token work: clear any
      // auth pause and let auto-sync resume/check.
      autoSync.refreshSettings(true);
      setStatus(message);
      refreshLastSync();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      setConflictOpen(false);
      conflictResolve.current = null;
    }
  };

  const doSync = () =>
    run(async () => {
      const outcome = await syncNow(buildDeps());
      // Most-recent-wins auto-resolution is silent: no notice, only
      // the status/last-sync text here reflects it.
      if (outcome.replacedLocal) onVaultReplaced(!!outcome.resolution);
      return outcome.message;
    });

  const doPull = () =>
    run(async () => {
      const outcome = await pullNow(buildDeps());
      if (outcome.replacedLocal) onVaultReplaced();
      return outcome.message;
    });

  const doPush = () =>
    run(async () => {
      const outcome = await pushNow(buildDeps());
      return outcome.message;
    });

  const doTest = () =>
    run(async () => {
      validateSettings(settings);
      return testConnection(new GitHubSyncClient(settings, effectiveToken));
    });

  const doSaveSettings = () =>
    run(async () => {
      validateSettings(settings);
      saveSettings(settings, effectiveToken);
      setHasSavedToken(loadSavedToken() !== "");
      return settings.rememberToken
        ? "Sync settings saved. Token remembered on this device."
        : "Sync settings saved. Token not stored — it stays in memory for this session only.";
    });

  const doRestorePrevious = () =>
    run(async () => {
      if (
        !window.confirm(
          "Restore the previous local vault backup kept before the last " +
            "pull/import on this device?\n\nThe current vault becomes " +
            "the new previous backup, so this is reversible. You will " +
            "unlock the restored vault with its master password, and it " +
            "will sync as the most recent version.",
        )
      )
        return "Restore cancelled.";
      await backend.restorePreviousVault();
      recordLocalVaultModified();
      onVaultReplaced();
      return "Previous local vault backup restored. Unlock with its master password.";
    });

  const doDisconnect = () => {
    clearSavedToken();
    setTokenInput("");
    setShowToken(false);
    setHasSavedToken(false);
    setSettings((s) => ({ ...s, rememberToken: false }));
    setError("");
    setStatus("Token cleared from this device. Sync settings kept.");
    autoSync.refreshSettings(false);
  };

  const chooseConflict = (choice: ConflictChoice) => {
    setConflictOpen(false);
    conflictResolve.current?.(choice);
    conflictResolve.current = null;
  };

  const field = (
    label: string,
    key: keyof SyncSettings,
    placeholder: string,
  ) => (
    <label className={`sync-field sync-field-${key}`}>
      {label}
      <input
        value={String(settings[key])}
        placeholder={placeholder}
        autoComplete="off"
        spellCheck={false}
        onChange={(e) => setSettings({ ...settings, [key]: e.target.value })}
      />
    </label>
  );

  return (
    <div className="sync-panel">
      <h3>{compact ? "Restore from GitHub sync" : "GitHub sync (private repo)"}</h3>
      <p className="muted small sync-desc">
        {compact
          ? "Syncs only the encrypted vault file to a private GitHub repo. Your master password and recovery key never leave this device; the token is sent only to api.github.com."
          : "Syncs only the encrypted vault file to a private GitHub repo. Master password and recovery key never leave this device."}
      </p>
      {error && <div className="error">{error}</div>}
      {status && <div className="notice">{status}</div>}
      <div className="sync-grid">
        {field("GitHub owner", "owner", "e.g. Jtias")}
        {field("Repository (private)", "repo", "MyVaultSync")}
        {!compact && field("Branch", "branch", "main")}
        {!compact && field("File path", "path", "vault.evault.json")}
      </div>
      <label className="sync-token-label">
        Personal access token
        <span className="token-row">
          <input
            type={showToken ? "text" : "password"}
            value={tokenInput}
            autoComplete="off"
            spellCheck={false}
            placeholder={
              hasSavedToken
                ? "Saved token on this device — type to replace"
                : "Fine-grained token, Contents read/write on the sync repo only"
            }
            onChange={(e) => setTokenInput(e.target.value)}
          />
          <button type="button" className="sync-show-token" onClick={() => setShowToken(!showToken)}>
            {showToken ? "Hide" : "Show"}
          </button>
        </span>
      </label>
      <label className="check sync-remember">
        <input
          type="checkbox"
          checked={settings.rememberToken}
          onChange={(e) =>
            setSettings({ ...settings, rememberToken: e.target.checked })
          }
        />
        Remember token on this device
      </label>
      <label className="check sync-autosync">
        <input
          type="checkbox"
          checked={settings.autoSync}
          onChange={(e) =>
            setSettings({ ...settings, autoSync: e.target.checked })
          }
        />
        Auto-sync {settings.autoSync ? "(on)" : "(off)"}
      </label>
      <label className="sync-conflict-label">
        When both sides changed
        <select
          value={settings.conflictMode}
          onChange={(e) =>
            setSettings({
              ...settings,
              conflictMode: e.target.value === "ask" ? "ask" : "recent",
            })
          }
        >
          <option value="recent">
            Most recent wins (automatic, no prompt)
          </option>
          <option value="ask">Ask me every time</option>
        </select>
      </label>
      <div className="row sync-actions-row">
        <button className="sync-btn sync-btn-save" disabled={busy} onClick={doSaveSettings}>
          Save settings
        </button>
        <button className="sync-btn sync-btn-test" disabled={busy} onClick={doTest}>
          Test connection
        </button>
        {!compact && (
          <>
            <button className="primary sync-btn sync-btn-now" disabled={busy} onClick={doSync}>
              {busy ? "Syncing…" : "Sync now"}
            </button>
            <button className="sync-btn sync-btn-push" disabled={busy} onClick={doPush}>
              Push to GitHub
            </button>
          </>
        )}
        <button
          className={compact ? "primary sync-btn sync-btn-pull" : "sync-btn sync-btn-pull"}
          disabled={busy}
          onClick={doPull}
        >
          {busy ? "Working…" : compact ? "Pull vault from GitHub" : "Pull from GitHub"}
        </button>
      </div>
      <p className="muted small sync-last">
        {lastSync
          ? `Last sync: ${new Date(lastSync.lastSyncAt).toLocaleDateString([], { month: "short", day: "numeric" })}, ${new Date(lastSync.lastSyncAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })} (${lastSync.lastAction}).` +
            (lastSync.lastResolution
              ? ` Last auto-resolution ${new Date(lastSync.lastResolution.at).toLocaleString()}: ${
                  lastSync.lastResolution.winner === "local"
                    ? "this device"
                    : "GitHub"
                } was newer; losing version kept in ${lastSync.lastResolution.backup}.`
              : "")
          : "No successful sync recorded on this device yet."}
      </p>

      <div className="sync-extras">
      <p className="muted small">
        Most-recent-wins compares when this device last changed the vault
        with when the GitHub version was made. If they are within a
        minute of each other, or a time is unknown, it asks instead of
        guessing. The losing version is kept: GitHub's in the repo commit
        history, this device's as the previous local vault backup below.
        Save settings to apply a change here.
      </p>
      {settings.autoSync && !settings.rememberToken && (
        <p className="muted small">
          Auto-sync cannot run after lock or restart unless the token is
          remembered on this device. Check “Remember token on this device”
          above and Save settings to enable it, or turn auto-sync off and
          keep syncing manually.
        </p>
      )}
      <p className="muted small">
        {settings.rememberToken
          ? backend.isDesktop
            ? "Remembered token is stored in this app's local webview storage on this PC — not the Windows credential store. Anyone with access to your PC profile could extract it; it can only read/write the sync repo's encrypted vault file."
            : "Remembered token is stored in this browser's local storage for this site. Anyone with access to this browser profile could extract it; it can only read/write the sync repo's encrypted vault file."
          : "Token is kept in memory only and cleared when the vault locks or the app closes. You will paste it again next time."}
      </p>
      <p className="muted small" aria-live="polite">
        {autoStatus.phase === "syncing" && "⟳ "}
        {autoStatus.message}
        {autoStatus.nextRetryAt
          ? ` Next retry ${new Date(autoStatus.nextRetryAt).toLocaleTimeString()}.`
          : ""}
      </p>
        <div className="row">
        <button disabled={busy} onClick={doDisconnect}>
          Clear token / disconnect
        </button>
        {!compact && (
          <button disabled={busy} onClick={doRestorePrevious}>
            Restore previous local vault backup
          </button>
        )}
        </div>
      </div>
      {conflictOpen && (
        <div className="modal-overlay">
          <div className="modal card" role="dialog" aria-modal="true">
            <h2>Sync conflict</h2>
            <p className="muted">
              Both this device and GitHub changed since the last sync (or
              this device has no sync history for that repo), and the
              most recent version could not be determined safely — the
              change times are too close together or unknown, or conflict
              mode is set to “Ask me”. Nothing has been overwritten.
              Choose what to do:
            </p>
            <div className="conflict-actions">
              <button onClick={() => chooseConflict("keep-mine")}>
                Keep mine — push this device's vault over GitHub's
              </button>
              <button onClick={() => chooseConflict("use-remote")}>
                Use GitHub's — replace this device's vault (local backup kept)
              </button>
              <button onClick={() => chooseConflict("download-remote")}>
                Download GitHub's vault as a backup file, change nothing
              </button>
              <button onClick={() => chooseConflict("cancel")}>Cancel sync</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
