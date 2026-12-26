import {
  Suspense,
  lazy,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { backend, isFilePickerOpen, onVaultChangedElsewhere, setFilePickerOpen } from "./backend";
import { confirmAction, promptAction } from "./confirm";
import { shouldAutoLock } from "./auto-lock";
import { validateNewPassword } from "./password-policy";
import type { FileItem, Item, NoteItem, SecretItem } from "./types";
import RichEditor from "./editor/RichEditor";
import SyncPanel from "./SyncPanel";
import { autoSync, type AutoSyncStatus } from "./auto-sync";
import { clearSyncState, recordLocalVaultModified, type ConflictChoice } from "./sync";
import { isDraftDirty, snapshotOfDraft } from "./draft-dirty";
import {
  createPinLock,
  requiresPinForSave,
  secretDisplayLabel,
  verifyPinLock,
  type PinLock,
} from "./pin-lock";
import myVaultLogo from "./assets/myvault-logo.png";
import {
  LockIcon,
  NoteIcon,
  SecretIcon,
  SettingsIcon,
  SyncIcon,
  UploadIcon,
} from "./icons";
import {
  PREVIEW_CAPS,
  previewKind,
  previewTooLarge,
} from "./preview/previewKind";

// Lazy: mammoth/read-excel-file/marked/DOMPurify stay out of the main
// bundle until a document preview is opened.
const DocumentPreview = lazy(() => import("./preview/DocumentPreview"));

const AUTO_LOCK_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 30 * 1000;
const MAX_FILE_BYTES = 100 * 1024 * 1024;

type Theme = "dark" | "light";
const THEME_KEY = "myvault-theme";

// Default is dark. A saved choice wins and persists across restart/lock
// (localStorage in both the web build and the Tauri webview). The early
// public/theme-init.js script applies it before first paint; this mirrors
// that state into React. Only the theme preference is stored — no vault data.
function initialTheme(): Theme {
  if (typeof document !== "undefined" &&
      document.documentElement.dataset.theme === "light") {
    return "light";
  }
  try {
    return localStorage.getItem(THEME_KEY) === "light" ? "light" : "dark";
  } catch {
    return "dark";
  }
}

function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
  document
    .querySelector('meta[name="theme-color"]')
    ?.setAttribute("content", theme === "light" ? "#eef1f6" : "#10131a");
  try {
    localStorage.setItem(THEME_KEY, theme);
  } catch {
    /* storage unavailable: theme still applies for this session */
  }
}

function ThemeToggle({
  theme,
  onToggle,
}: {
  theme: Theme;
  onToggle: () => void;
}) {
  const next = theme === "dark" ? "light" : "dark";
  return (
    <button
      className={`theme-switch ${theme}`}
      onClick={onToggle}
      role="switch"
      aria-checked={theme === "light"}
      aria-label={`Switch to ${next} mode`}
      title={`Switch to ${next} mode`}
    >
      <span className="theme-switch-icon sun" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round">
          <circle cx="12" cy="12" r="4" fill="currentColor" stroke="none" />
          <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
        </svg>
      </span>
      <span className="theme-switch-icon moon" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="14" height="14" fill="currentColor">
          <path d="M20.6 14.2A8.8 8.8 0 1 1 9.8 3.4a7.2 7.2 0 1 0 10.8 10.8z" />
        </svg>
      </span>
      <span className="theme-switch-knob" aria-hidden="true" />
    </button>
  );
}

type Screen = "loading" | "setup" | "unlock" | "recovery-show" | "main";
type Filter = "all" | "note" | "secret" | "file";
type Draft = NoteItem | SecretItem;
type SaveStatus = "" | "saving" | "saved" | "error";
type PendingExit = "close" | "lock" | null;

const now = () => Math.floor(Date.now() / 1000);
// Design date format: "2026-12-25, 2:41 PM" (no seconds).
function formatDate(tsSeconds: number): string {
  const d = new Date(tsSeconds * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  const time = d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}, ${time}`;
}
const parseTags = (s: string) =>
  s.split(",").map((t) => t.trim()).filter(Boolean);

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let v = bytes / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
}

function mimeIcon(mime: string, name = ""): string {
  const kind = previewKind(name, mime);
  if (kind === "image") return "🖼️";
  if (kind === "pdf") return "📕";
  if (kind === "docx") return "📘";
  if (kind === "xlsx" || kind === "csv") return "📗";
  if (kind === "markdown" || kind === "text") return "📄";
  if (mime.startsWith("audio/")) return "🎵";
  if (mime.startsWith("video/")) return "🎬";
  if (/(zip|tar|gzip|7z|rar)/.test(mime)) return "🗜️";
  return "📎";
}

const isFile = (i: Item): i is FileItem => i.kind === "file";

/** Blob type for previews is decided by preview kind, never by the stored
 *  MIME (which an imported vault controls). Trusting it let a file named
 *  x.pdf with mime text/html execute script in the app origin. */
const SAFE_IMAGE_MIMES = new Set([
  "image/png", "image/jpeg", "image/gif", "image/webp", "image/avif",
  "image/bmp", "image/svg+xml",
]);
function safePreviewMime(kind: string, storedMime: string): string {
  if (kind === "pdf") return "application/pdf";
  if (kind === "image") {
    const type = (storedMime || "").toLowerCase().split(";")[0].trim();
    return SAFE_IMAGE_MIMES.has(type) ? type : "application/octet-stream";
  }
  return "application/octet-stream";
}

/**
 * Optional compression for large inline images: downscale to max 2048px and
 * re-encode as WebP. The user chooses compress vs keep-original; any failure
 * falls back to the original file.
 */
async function maybeCompressInlineImage(file: File): Promise<File> {
  const compressible =
    file.type.startsWith("image/") &&
    file.type !== "image/gif" &&
    file.type !== "image/svg+xml" &&
    file.size > 1.5 * 1024 * 1024;
  if (!compressible) return file;
  const compress = await confirmAction(
    `This image is ${formatSize(file.size)}. Compress it before encrypting ` +
      `(max 2048px, WebP) to keep the vault smaller?\n\n` +
      `OK = compress, Cancel = keep original.`,
  );
  if (!compress) return file;
  try {
    const bitmap = await createImageBitmap(file);
    const scale = Math.min(1, 2048 / Math.max(bitmap.width, bitmap.height));
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(bitmap.width * scale);
    canvas.height = Math.round(bitmap.height * scale);
    const ctx = canvas.getContext("2d");
    if (!ctx) return file;
    ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    bitmap.close();
    const blob = await new Promise<Blob | null>((resolve) =>
      canvas.toBlob(resolve, "image/webp", 0.85),
    );
    if (!blob || blob.size >= file.size) return file;
    const name = (file.name || "image").replace(/\.[^.]+$/, "") + ".webp";
    return new File([blob], name, { type: "image/webp" });
  } catch {
    return file;
  }
}

function blankNote(): NoteItem {
  return {
    kind: "note", id: crypto.randomUUID(), title: "", body: "",
    doc: null, body_text: "", tags: [], attachment_ids: [],
    created_at: now(), updated_at: now(),
  };
}
function blankSecret(): SecretItem {
  return {
    kind: "secret", id: crypto.randomUUID(), title: "", username: "",
    password: "", website: "", notes: "", notes_doc: null, notes_text: "",
    tags: [], attachment_ids: [], created_at: now(), updated_at: now(),
  };
}

/** Fill in v2 fields that may be absent on legacy (v1) items. */
function normalizeDraft(item: Draft): Draft {
  if (item.kind === "note") {
    return {
      ...item,
      body: item.body ?? "",
      doc: item.doc ?? null,
      body_text: item.body_text ?? item.body ?? "",
      tags: item.tags ?? [],
      attachment_ids: item.attachment_ids ?? [],
    };
  }
  return {
    ...item,
    notes: item.notes ?? "",
    notes_doc: item.notes_doc ?? null,
    notes_text: item.notes_text ?? item.notes ?? "",
    tags: item.tags ?? [],
    attachment_ids: item.attachment_ids ?? [],
  };
}

/** Snapshot for dirty-checking (updated_at changes on every save). */
const snapshotOf = (d: Draft) => snapshotOfDraft(d);

function checkFileSize(file: File) {
  if (file.size > MAX_FILE_BYTES)
    throw new Error(
      `"${file.name}" is ${formatSize(file.size)} — files are limited to 100 MB.`,
    );
}

export default function App() {
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: Theme = prev === "dark" ? "light" : "dark";
      applyTheme(next);
      return next;
    });
  }, []);
  const themeToggle = <ThemeToggle theme={theme} onToggle={toggleTheme} />;
  const [screen, setScreen] = useState<Screen>("loading");
  const [items, setItems] = useState<Item[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [password, setPassword] = useState("");
  const [password2, setPassword2] = useState("");
  const [recoveryInput, setRecoveryInput] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [recoveryToShow, setRecoveryToShow] = useState("");
  const [savedRecovery, setSavedRecovery] = useState(false);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [draft, setDraft] = useState<Draft | null>(null);
  const [tagsText, setTagsText] = useState("");
  const [saveStatus, setSaveStatus] = useState<SaveStatus>("");
  const [savedAt, setSavedAt] = useState<number | null>(null);
  const [pendingExit, setPendingExit] = useState<PendingExit>(null);
  const [notice, setNotice] = useState("");
  const [showSettings, setShowSettings] = useState(false);
  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [regenPw, setRegenPw] = useState("");
  const [newRecovery, setNewRecovery] = useState("");
  const [savedNewRecovery, setSavedNewRecovery] = useState(false);
  const [genLen, setGenLen] = useState(20);
  const [genSymbols, setGenSymbols] = useState(true);
  const [preview, setPreview] = useState<FileItem | null>(null);
  const [showSecretPassword, setShowSecretPassword] = useState(false);
  const [showSyncRestore, setShowSyncRestore] = useState(false);
  const [autoStatus, setAutoStatus] = useState<AutoSyncStatus>(() =>
    autoSync.getStatus(),
  );
  const [autoConflictOpen, setAutoConflictOpen] = useState(false);
  const [autoConflictMessage, setAutoConflictMessage] = useState("");
  const [pinModal, setPinModal] = useState<{
    type: "open" | "set" | "change" | "remove";
    item: Item;
    action?: () => void;
  } | null>(null);
  const [pinInput, setPinInput] = useState("");
  const [pinInput2, setPinInput2] = useState("");
  const [pinError, setPinError] = useState("");
  const pinUnlocked = useRef<Set<string>>(new Set());
  const pinAttempts = useRef<Map<string, { count: number; until: number }>>(new Map());
  const [vaultBytes, setVaultBytes] = useState<number | null>(null);
  const [authBackups, setAuthBackups] = useState<
    { id: string; at: number; label: string; protected: boolean }[]
  >([]);
  useEffect(() => {
    if (screen === "unlock" || screen === "setup")
      backend.listVaultBackups().then(setAuthBackups).catch(() => setAuthBackups([]));
  }, [screen]);
  const autoConflictResolve = useRef<((c: ConflictChoice) => void) | null>(null);
  const screenRef = useRef<Screen>("loading");
  const lockTimer = useRef<number | undefined>(undefined);
  const lastActivityAt = useRef(0);
  const itemsRef = useRef<Item[]>([]);
  itemsRef.current = items;
  const draftRef = useRef<Draft | null>(null);
  draftRef.current = draft;
  screenRef.current = screen;
  const savedSnapshot = useRef<string>("");
  // Inline-image uploads in flight (explicit action; parent must be saved
  // first so backend GC cannot delete a just-uploaded image).
  const inlineUploads = useRef(0);

  const flash = (msg: string) => {
    setNotice(msg);
    window.setTimeout(() => setNotice(""), 3500);
  };

  const doLock = useCallback(async () => {
    // Preserve unsaved edits encrypted under the vault key so auto-lock
    // (idle/hidden/pull) never discards them. Plaintext is never stored.
    const draftToSave =
      draftRef.current && isDraftDirty(draftRef.current, savedSnapshot.current)
        ? JSON.stringify(draftRef.current)
        : null;
    // Flush any pending push before locking (best effort; captured
    // permission lets it finish as the UI locks).
    void autoSync.flush("lock");
    autoSync.notifyLocked();
    autoConflictResolve.current?.("cancel");
    autoConflictResolve.current = null;
    setAutoConflictOpen(false);
    // Clear every piece of plaintext-bearing UI state first; backend lock
    // in finally so a hang/throw cannot leave the UI unlocked.
    setItems([]);
    itemsRef.current = [];
    setDraft(null);
    draftRef.current = null;
    setPreview(null);
    setPassword("");
    setPassword2("");
    setRecoveryInput("");
    setRecoveryToShow("");
    setNewRecovery("");
    setRegenPw("");
    setSavedRecovery(false);
    setQuery("");
    setTagsText("");
    setCurPw("");
    setNewPw("");
    setShowSettings(false);
    setShowSecretPassword(false);
    setShowSyncRestore(false);
    setSaveStatus("");
    savedSnapshot.current = "";
    setPendingExit(null);
    setSavedAt(null);
    pinUnlocked.current.clear();
    pinAttempts.current.clear();
    setPinModal(null);
    setPinInput("");
    setPinInput2("");
    setVaultBytes(null);
    setScreen("unlock");
    try {
      if (draftToSave) await backend.saveEncryptedDraft(draftToSave);
      await backend.lock();
    } catch {
      /* UI is already locked; backend session drop is best effort here */
    }
  }, []);

  // Auto-sync: debounced push after changes, pull checks on
  // open/unlock/focus/periodically. Controller enforces locked/editing
  // safety; here we only supply context and UI reactions.
  useEffect(() => {
    const unsubscribe = autoSync.subscribe(setAutoStatus);
    autoSync.start({
      getContext: () => ({
        unlocked: screenRef.current === "main",
        editing: draftRef.current !== null,
      }),
      onVaultReplaced: (message, silent) => {
        if (screenRef.current === "main") void doLock();
        else setScreen("unlock");
        // Most-recent-wins auto-resolution: no notice/toast. The vault
        // simply locks; Settings sync status reflects what happened.
        if (!silent)
          flash(
            message.includes("Unlock")
              ? message
              : "Vault updated from GitHub. Unlock with your master password.",
          );
      },
      onConflict: (reason) =>
        new Promise<ConflictChoice>((resolve) => {
          autoConflictResolve.current = resolve;
          setAutoConflictMessage(reason.message);
          setAutoConflictOpen(true);
        }),
      onNotice: (message) => flash(message),
    });
    return unsubscribe;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [doLock]);

  // Tell other tabs an editor is open here so their auto-pull defers.
  useEffect(() => {
    autoSync.setEditingPresence(draft !== null && screen === "main");
  }, [draft, screen]);

  // Another tab changed/imported the vault: lock here rather than let a
  // stale whole-vault save overwrite newer state.
  useEffect(() => {
    return onVaultChangedElsewhere(() => {
      if (screen === "main") void doLock();
    });
  }, [screen, doLock]);

  // Lock when the tab/app is hidden, web and desktop alike (Settings
  // says so; background timers are throttled, so the 5-minute idle
  // lock alone can run very late). File-picker suppression keeps
  // attach/import dialogs from locking mid-pick.
  useEffect(() => {
    if (screen !== "main") return;
    const onVisibility = () => {
      if (document.visibilityState === "hidden" && !isFilePickerOpen())
        void doLock();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  }, [screen, doLock]);

  // Auto-lock after inactivity while unlocked. The timeout is backed
  // by a wall-clock check: timers pause during OS sleep and throttle
  // in hidden tabs, so on wake/focus/interval compare timestamps and
  // lock if the idle limit passed while the timer was asleep.
  useEffect(() => {
    if (screen !== "main") return;
    const reset = () => {
      lastActivityAt.current = Date.now();
      window.clearTimeout(lockTimer.current);
      lockTimer.current = window.setTimeout(doLock, AUTO_LOCK_MS);
    };
    const checkWallClock = () => {
      if (shouldAutoLock(lastActivityAt.current, Date.now(), AUTO_LOCK_MS))
        void doLock();
    };
    reset();
    const events = ["mousemove", "keydown", "click", "touchstart"] as const;
    events.forEach((e) => window.addEventListener(e, reset));
    window.addEventListener("focus", checkWallClock);
    document.addEventListener("visibilitychange", checkWallClock);
    const interval = window.setInterval(checkWallClock, 15_000);
    return () => {
      window.clearTimeout(lockTimer.current);
      window.clearInterval(interval);
      events.forEach((e) => window.removeEventListener(e, reset));
      window.removeEventListener("focus", checkWallClock);
      document.removeEventListener("visibilitychange", checkWallClock);
    };
  }, [screen, doLock]);

  useEffect(() => {
    if (screen !== "main" || !showSettings) return;
    backend.getVaultText().then((t) => setVaultBytes(t ? new Blob([t]).size : null)).catch(() => setVaultBytes(null));
  }, [screen, showSettings, items]);

  useEffect(() => {
    backend
      .vaultExists()
      .then((exists) => setScreen(exists ? "unlock" : "setup"))
      .catch((e) => {
        setError(String(e));
        setScreen("setup");
      });
  }, []);

  const run = async (fn: () => Promise<void>) => {
    setError("");
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const enterMain = async () => {
    const list = await backend.listItems();
    setItems(list);
    itemsRef.current = list;
    // Offer to restore an unsaved draft preserved at auto-lock.
    try {
      const savedDraft = await backend.loadEncryptedDraft();
      if (savedDraft) {
        const restore = await confirmAction(
          "You have unsaved edits from before the vault locked. Restore them?",
        );
        await backend.clearEncryptedDraft();
        if (restore) {
          const d = normalizeDraft(JSON.parse(savedDraft) as Draft);
          const existing = itemsRef.current.find((i) => i.id === d.id);
          savedSnapshot.current = existing
            ? snapshotOf(normalizeDraft(existing as Draft))
            : "";
          setTagsText(d.tags.join(", "));
          setDraft(d);
          draftRef.current = d;
        }
      }
    } catch {
      /* draft recovery is best effort; vault itself is unlocked */
    }
    setRecoveryToShow("");
    setSavedRecovery(false);
    setScreen("main");
    screenRef.current = "main";
    autoSync.notifyUnlocked();
  };

  const create = () =>
    run(async () => {
      const weakPw = validateNewPassword(password);
      if (weakPw) throw new Error(weakPw);
      if (password !== password2) throw new Error("Passwords do not match.");
      const recovery = await backend.createVault(password);
      recordLocalVaultModified();
      setRecoveryToShow(recovery);
      setPassword("");
      setPassword2("");
      setScreen("recovery-show");
    });

  const unlock = () =>
    run(async () => {
      if (useRecovery) await backend.unlockRecovery(recoveryInput);
      else await backend.unlock(password);
      setPassword("");
      setRecoveryInput("");
      await enterMain();
    });

  const copyWithTimeout = async (text: string, label: string) => {
    try {
      await backend.copyText(text);
    } catch {
      setError("Copy failed — clipboard unavailable.");
      return;
    }
    flash(`${label} copied. Clipboard clear attempted in 30 seconds.`);
    window.setTimeout(() => backend.clearClipboardIfMatches(text), CLIPBOARD_CLEAR_MS);
  };

  // ---- Draft lifecycle: save-only (no autosave) ---------------------------
  // Typing/editing only changes local draft state. Nothing is written to
  // the vault and no sync is triggered until the user presses Save (or a
  // discrete explicit action such as attaching a file, after confirming
  // the save). Save then syncs immediately.

  const isDirty = (d: Draft | null): boolean =>
    isDraftDirty(d, savedSnapshot.current);
  const draftDirty = isDirty(draft);

  const openDraft = (item: Draft) => {
    const d = normalizeDraft(item);
    savedSnapshot.current = snapshotOf(d);
    setTagsText(d.tags.join(", "));
    setSaveStatus("");
    setSavedAt(null);
    setPendingExit(null);
    setDraft(d);
  };

  /** Discrete explicit vault change: sync immediately, no debounce wait. */
  const vaultChangedImmediate = useCallback(() => {
    autoSync.notifyVaultChanged();
    void autoSync.flush("change");
  }, []);

  const requirePin = useCallback((item: Item, action: () => void) => {
    if (!item.pin_lock || pinUnlocked.current.has(item.id)) { action(); return; }
    setPinInput(""); setPinInput2(""); setPinError("");
    setPinModal({ type: "open", item, action });
  }, []);
  const guardedOpen = useCallback((item: Draft) => {
    requirePin(item, () => openDraft({ ...item }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [requirePin]);

  const applyPinLock = useCallback(async (item: Item, lock: PinLock | null) => {
    if (item.kind !== "file" && (draftRef.current?.id === item.id || !itemsRef.current.some((i) => i.id === item.id))) {
      setDraft((prev) => (prev && prev.id === item.id ? { ...prev, pin_lock: lock } : prev));
      if (lock) pinUnlocked.current.add(item.id); else pinUnlocked.current.delete(item.id);
      return;
    }
    const list = await backend.saveItem({ ...item, pin_lock: lock, updated_at: now() } as Item);
    setItems(list); itemsRef.current = list;
    if (lock) pinUnlocked.current.add(item.id); else pinUnlocked.current.delete(item.id);
    vaultChangedImmediate();
  }, [vaultChangedImmediate]);

  const submitPinModal = () => run(async () => {
    if (!pinModal) return;
    const { type, item, action } = pinModal;
    setPinError("");
    if (type === "open") {
      const rec = pinAttempts.current.get(item.id);
      if (rec && rec.until > Date.now())
        throw new Error(`Too many wrong PINs. Wait ${Math.ceil((rec.until - Date.now()) / 1000)}s.`);
      if (!item.pin_lock || !(await verifyPinLock(item.pin_lock, pinInput))) {
        const count = (rec?.count ?? 0) + 1;
        pinAttempts.current.set(item.id, { count, until: count >= 5 ? Date.now() + 30_000 : 0 });
        if (count >= 5) pinAttempts.current.set(item.id, { count: 0, until: Date.now() + 30_000 });
        throw new Error(count >= 5 ? "Wrong PIN. Locked out for 30 seconds." : "Wrong PIN.");
      }
      pinAttempts.current.delete(item.id);
      pinUnlocked.current.add(item.id);
      setPinModal(null); setPinInput("");
      action?.();
      return;
    }
    if (type === "set") {
      if (!/^\d{4}$/.test(pinInput)) throw new Error("PIN must be exactly 4 digits.");
      if (pinInput !== pinInput2) throw new Error("PINs do not match.");
      await applyPinLock(item, await createPinLock(pinInput));
      flash("Locked with PIN. Opening it will ask for the PIN.");
    } else {
      // change / remove: current PIN first
      if (!item.pin_lock || !(await verifyPinLock(item.pin_lock, pinInput)))
        throw new Error("Current PIN is wrong.");
      if (type === "remove") {
        await applyPinLock(item, null);
        flash("PIN lock removed.");
      } else {
        if (!/^\d{4}$/.test(pinInput2)) throw new Error("New PIN must be exactly 4 digits.");
        await applyPinLock(item, await createPinLock(pinInput2));
        flash("PIN changed.");
      }
    }
    setPinModal(null); setPinInput(""); setPinInput2("");
  });

  const openPinManage = (item: Item) => {
    setPinInput(""); setPinInput2(""); setPinError("");
    setPinModal({ type: item.pin_lock ? "change" : "set", item });
  };

  const persistDraft = useCallback(async (d: Draft): Promise<Draft> => {
    if (requiresPinForSave(d, itemsRef.current.some((i) => i.id === d.id)))
      throw new Error(
        "Set a 4-digit PIN before saving this locked item. A PIN is not encryption — it only gates opening the item inside your unlocked vault.",
      );
    setSaveStatus("saving");
    try {
      const attachment_ids = itemsRef.current
        .filter(isFile)
        .filter((f) => f.parent_id === d.id && !f.inline)
        .map((f) => f.id);
      const toSave: Draft = { ...d, attachment_ids, updated_at: now() };
      const list = await backend.saveItem(toSave);
      setItems(list);
      itemsRef.current = list;
      savedSnapshot.current = snapshotOf(d);
      setSaveStatus("saved");
      setSavedAt(Date.now());
      // Saved -> sync immediately (flush, no debounce).
      autoSync.notifyVaultChanged();
      void autoSync.flush("save");
      return toSave;
    } catch (e) {
      setSaveStatus("error");
      throw e;
    }
  }, []);

  /**
   * Attachments/inline images need the parent item to exist in the vault.
   * That is an explicit user action, but it must never silently save
   * unsaved edits: ask first, and abort the attach if they decline.
   */
  const ensureDraftSaved = useCallback(async (): Promise<Draft> => {
    let d = draftRef.current;
    if (!d) throw new Error("Open a note or secret first.");
    const exists = itemsRef.current.some((i) => i.id === d!.id);
    if (exists && snapshotOf(d) === savedSnapshot.current) return d;
    if (
      !(await confirmAction(
        "Save this " +
          (d.kind === "note" ? "note" : "secret") +
          " first? Attachments are stored with the saved item, and saving syncs immediately.",
      ))
    )
      throw new Error("Attachment cancelled — save the item first.");
    if (!d.title.trim()) {
      d = { ...d, title: "Untitled" };
      setDraft(d);
      draftRef.current = d;
    }
    return persistDraft(d);
  }, [persistDraft]);

  const saveDraft = () =>
    run(async () => {
      if (!draft) return;
      if (!draft.title.trim()) throw new Error("Title is required.");
      if (requiresPinForSave(draft, itemsRef.current.some((i) => i.id === draft.id))) {
        openPinManage(draft);
        return;
      }
      if (!isDirty(draft)) return;
      await persistDraft(draft);
      flash("Saved (encrypted). Syncing now.");
    });

  const finishCloseDraft = () => {
    // Closing an item re-locks its PIN gate: reopening asks again.
    if (draftRef.current) pinUnlocked.current.delete(draftRef.current.id);
    setDraft(null);
    draftRef.current = null;
    setPendingExit(null);
    autoSync.notifyEditingEnded();
    void autoSync.flush("editor-close");
  };

  /** Back to the list. Unsaved changes prompt Save / Discard / Cancel. */
  const closeDraft = () => {
    if (!draft) return;
    if (isDirty(draft)) {
      setPendingExit("close");
      return;
    }
    finishCloseDraft();
  };

  /** Manual lock. Unsaved editor changes prompt first. */
  const requestLock = () => {
    if (draftRef.current && isDirty(draftRef.current)) {
      setPendingExit("lock");
      return;
    }
    void doLock();
  };

  const resolvePendingExit = (choice: "save" | "discard" | "cancel") =>
    run(async () => {
      const exit = pendingExit;
      if (choice === "cancel" || !exit) {
        setPendingExit(null);
        return;
      }
      if (choice === "save") {
        const d = draftRef.current;
        if (!d) return;
        if (!d.title.trim()) throw new Error("Title is required to save.");
        await persistDraft(d);
      }
      // "discard" intentionally drops unsaved draft edits only; the saved
      // vault (and any already-saved unsynced changes) is untouched.
      setPendingExit(null);
      if (exit === "lock") {
        setDraft(null);
        draftRef.current = null;
        await doLock();
      } else {
        finishCloseDraft();
      }
    });

  // Warn before browser tab close/reload with unsaved editor changes.
  useEffect(() => {
    if (!draftDirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [draftDirty]);

  // Ctrl/Cmd+S saves (and therefore syncs) instead of browser save-page.
  useEffect(() => {
    if (!draft) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        saveDraft();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [draft, busy]);

  const remove = (item: Item) => {
    if (item.pin_lock && !pinUnlocked.current.has(item.id)) {
      requirePin(item, () => remove(item));
      return;
    }
    return run(async () => {
      const children = itemsRef.current
        .filter(isFile)
        .filter((f) => f.parent_id === item.id);
      const label = isFile(item) ? item.name : item.title;
      const extra =
        children.length > 0
          ? ` Its ${children.length} attachment(s)/embedded image(s) will also be deleted.`
          : "";
      if (!(await confirmAction(`Delete "${label}" permanently?${extra}`))) return;
      const list = await backend.deleteItem(item.id);
      setItems(list);
      itemsRef.current = list;
      vaultChangedImmediate();
      if (draft?.id === item.id) {
        setDraft(null);
        draftRef.current = null;
        autoSync.notifyEditingEnded();
      }
      if (preview?.id === item.id) setPreview(null);
    });
  };

  // ---- Files ----------------------------------------------------------------

  const uploadFiles = useCallback(
    async (files: File[], parentId: string | null, inline: boolean) => {
      let list = itemsRef.current;
      for (const file of files) {
        checkFileSize(file);
        const bytes = new Uint8Array(await file.arrayBuffer());
        list = await backend.uploadFile(
          {
            name: file.name || "file",
            mime: file.type || "application/octet-stream",
            tags: [],
            parent_id: parentId,
            inline,
          },
          bytes,
        );
        setItems(list);
        itemsRef.current = list;
      }
      if (files.length > 0) vaultChangedImmediate();
      return list;
    },
    [vaultChangedImmediate],
  );

  /** RichEditor: embed an image. Returns the new file item's id. */
  const uploadInlineImage = useCallback(
    async (file: File): Promise<string> => {
      checkFileSize(file);
      inlineUploads.current += 1;
      try {
        const prepared = await maybeCompressInlineImage(file);
        const parent = await ensureDraftSaved();
        const before = new Set(itemsRef.current.map((i) => i.id));
        const list = await uploadFiles([prepared], parent.id, true);
        const created = list
          .filter(isFile)
          .filter((f) => f.parent_id === parent.id && f.inline && !before.has(f.id))
          .sort((a, b) => b.updated_at - a.updated_at)[0];
        if (!created) throw new Error("Image upload did not return a file.");
        return created.id;
      } finally {
        inlineUploads.current -= 1;
      }
    },
    [ensureDraftSaved, uploadFiles],
  );

  const resolveImageUrl = useCallback(async (fileId: string) => {
    const data = await backend.getFileData(fileId);
    const item = itemsRef.current.filter(isFile).find((f) => f.id === fileId);
    // Copy into a fresh ArrayBuffer-backed view for Blob typing.
    const bytes = new Uint8Array(data);
    return URL.createObjectURL(
      new Blob([bytes.buffer], {
        type: safePreviewMime("image", item?.mime ?? ""),
      }),
    );
  }, []);

  const attachToDraft = useCallback(
    (files: File[]) => {
      run(async () => {
        const parent = await ensureDraftSaved();
        await uploadFiles(files, parent.id, false);
        flash(`${files.length} attachment(s) added (encrypted).`);
      });
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [ensureDraftSaved, uploadFiles],
  );

  const renameFile = (item: FileItem) =>
    run(async () => {
      const name = await promptAction("File name", item.name);
      if (name === null || !name.trim() || name.trim() === item.name) return;
      const list = await backend.saveItem({
        ...item, name: name.trim(), updated_at: now(),
      });
      setItems(list);
      itemsRef.current = list;
      vaultChangedImmediate();
    });

  const replaceFileWith = (item: FileItem, file: File) =>
    run(async () => {
      checkFileSize(file);
      const bytes = new Uint8Array(await file.arrayBuffer());
      const list = await backend.replaceFile(
        item.id,
        file.name || item.name,
        file.type || item.mime,
        bytes,
      );
      setItems(list);
      itemsRef.current = list;
      vaultChangedImmediate();
      flash(`Replaced "${item.name}".`);
    });

  const saveFileTags = (item: FileItem, text: string) =>
    run(async () => {
      const tags = parseTags(text);
      if (JSON.stringify(tags) === JSON.stringify(item.tags)) return;
      const list = await backend.saveItem({ ...item, tags, updated_at: now() });
      setItems(list);
      itemsRef.current = list;
      vaultChangedImmediate();
    });

  // ---- Listing / search ------------------------------------------------------

  const matches = useCallback(
    (i: Item, q: string) => {
      if (!q) return true;
      if (i.pin_lock) {
        const title = i.kind === "file" ? i.name : i.title;
        return [title, i.tags.join(" ")].join(" ").toLowerCase().includes(q);
      }
      const hay =
        i.kind === "note"
          ? [i.title, i.tags.join(" "), i.body_text ?? "", i.body ?? ""]
          : i.kind === "secret"
            ? [
                i.title, i.tags.join(" "), i.username, i.website,
                i.notes_text ?? "", i.notes ?? "",
              ]
            : [i.name, i.tags.join(" "), i.mime];
      return hay.join(" ").toLowerCase().includes(q);
    },
    [],
  );

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items
      .filter((i) => {
        if (filter === "all")
          // All = notes, secrets and standalone files (attachments and
          // embedded images live with their parent item).
          return i.kind !== "file" || i.parent_id === null;
        if (filter === "file") return i.kind === "file" && i.parent_id === null;
        return i.kind === filter;
      })
      .filter((i) => matches(i, q))
      .sort((a, b) => b.updated_at - a.updated_at);
  }, [items, query, filter, matches]);

  const attachedFiles = useMemo(() => {
    if (filter !== "file") return [];
    const q = query.trim().toLowerCase();
    return items
      .filter(isFile)
      .filter((f) => f.parent_id !== null && matches(f, q))
      .sort((a, b) => b.updated_at - a.updated_at);
  }, [items, query, filter, matches]);

  const draftAttachments = useMemo(
    () =>
      draft
        ? items
            .filter(isFile)
            .filter((f) => f.parent_id === draft.id && !f.inline)
            .sort((a, b) => a.created_at - b.created_at)
        : [],
    [items, draft],
  );

  // ---- Screens ---------------------------------------------------------------

  if (screen === "loading") return <div className="center">Loading…</div>;

  if (screen === "setup" || screen === "unlock") {
    const isSetup = screen === "setup";
    return (
      <div className="center auth-screen">
        <div className="screen-toggle">{themeToggle}</div>
        <div className="card auth">
          <img className="auth-logo" src={myVaultLogo} alt="MyVault" />
          <p className="muted auth-intro">
            {isSetup
              ? "Create your vault. Everything is encrypted on this device with your master password. No account is required"
              : "Enter your master password to unlock. Decryption happens only on this device."}
          </p>
          {error && <div className="error">{error}</div>}
          {!useRecovery ? (
            <>
              <label>
                Master password
                <input
                  type="password"
                  autoComplete={isSetup ? "new-password" : "current-password"}
                  value={password}
                  autoFocus
                  onChange={(e) => setPassword(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && (isSetup ? create() : unlock())}
                />
              </label>
              {isSetup && (
                <label>
                  Confirm master password
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={password2}
                    onChange={(e) => setPassword2(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && create()}
                  />
                </label>
              )}
              <button className="primary" disabled={busy} onClick={isSetup ? create : unlock}>
                {busy ? "Working…" : isSetup ? "Create vault" : "Unlock"}
              </button>
            </>
          ) : (
            <>
              <label>
                Recovery key
                <input
                  value={recoveryInput}
                  autoComplete="off"
                  spellCheck={false}
                  autoFocus
                  placeholder="XXXX-XXXX-XXXX-…"
                  onChange={(e) => setRecoveryInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && unlock()}
                />
              </label>
              <button className="primary" disabled={busy} onClick={unlock}>
                {busy ? "Working…" : "Unlock with recovery key"}
              </button>
            </>
          )}
          {!isSetup && (
            <button className="link" onClick={() => setUseRecovery(!useRecovery)}>
              {useRecovery ? "Use master password instead" : "Forgot password? Use recovery key"}
            </button>
          )}
          <button
            className="link auth-link-import"
            onClick={() =>
              run(async () => {
                if (
                  !(await confirmAction(
                    "Importing replaces the vault on this device. The previous vault is kept as a local backup copy, but you will need the imported vault's password to open it. Continue?",
                  ))
                )
                  return;
                if (!(await backend.importBackup())) return;
                clearSyncState();
                setScreen((await backend.vaultExists()) ? "unlock" : "setup");
                flash("Encrypted backup imported. Unlock to continue. Sync will ask before pushing it.");
              })
            }
          >
            Import encrypted backup…
          </button>
          {authBackups.length > 0 && (
            <div className="auth-backups">
              <p className="muted small">
                Local vault backups on this device:
              </p>
              {authBackups.map((b) => (
                <button
                  key={b.id}
                  className="link"
                  onClick={() =>
                    run(async () => {
                      if (
                        !(await confirmAction(
                          "Restore this local vault backup? The current vault is backed up first, and you will unlock with the restored vault's password.",
                        ))
                      )
                        return;
                      await backend.restoreVaultBackup(b.id);
                      clearSyncState();
                      setScreen("unlock");
                      setAuthBackups(await backend.listVaultBackups());
                      flash("Local backup restored. Unlock with its master password.");
                    })
                  }
                >
                  Restore backup — {b.at ? new Date(b.at).toLocaleString() : "older"} ({b.label})
                  {b.protected ? " protected" : ""}
                </button>
              ))}
            </div>
          )}
          <button
            className="link auth-link-restore"
            onClick={() => setShowSyncRestore(!showSyncRestore)}
          >
            {showSyncRestore
              ? "Hide GitHub sync restore"
              : "Restore from GitHub…(beta)"}
          </button>
          {showSyncRestore && (
            <SyncPanel
              compact
              onVaultReplaced={() => {
                setShowSyncRestore(false);
                setUseRecovery(false);
                setScreen("unlock");
                flash("Vault pulled from GitHub. Unlock with your master password.");
              }}
            />
          )}
          {notice && <div className="notice">{notice}</div>}
        </div>
      </div>
    );
  }

  if (screen === "recovery-show") {
    return (
      <div className="center auth-screen">
        <div className="screen-toggle">{themeToggle}</div>
        <div className="card auth">
          <img className="auth-logo auth-logo-small" src={myVaultLogo} alt="MyVault" />
          <h1>Save your recovery key</h1>
          <p className="muted">
            This is shown <strong>once</strong>. If you forget your master
            password, this key is the only way back in. Store it offline,
            somewhere safe — anyone with it can open your vault.
          </p>
          <div className="recovery">{recoveryToShow}</div>
          <button onClick={() => copyWithTimeout(recoveryToShow, "Recovery key")}>
            Copy recovery key
          </button>
          <label className="check">
            <input
              type="checkbox"
              checked={savedRecovery}
              onChange={(e) => setSavedRecovery(e.target.checked)}
            />
            I have saved this recovery key somewhere safe.
          </label>
          <button
            className="primary"
            disabled={!savedRecovery}
            onClick={() => run(enterMain)}
          >
            Open my vault
          </button>
          {notice && <div className="notice">{notice}</div>}
        </div>
      </div>
    );
  }

  const fileActions = (item: FileItem, full = true) => (
    <span className="file-actions">
      <button onClick={() => requirePin(item, () => setPreview(item))}>Preview</button>
      <button onClick={() => requirePin(item, () => run(() => backend.downloadFile(item)))}>
        Download
      </button>
      {full && (
        <>
          <button onClick={() => requirePin(item, () => renameFile(item))}>Rename</button>
          <ReplaceButton onPick={(f) => requirePin(item, () => replaceFileWith(item, f))} />
          <button className="danger" onClick={() => remove(item)}>
            Delete
          </button>
        </>
      )}
    </span>
  );

  const fileCard = (item: FileItem) => (
    <article key={item.id} className="card item item-file">
      <div className="item-head">
        <strong>
          {item.pin_lock ? "🔒 " : ""}{mimeIcon(item.mime, item.name)} {item.name}
        </strong>
        <span className="muted small">
          {formatDate(item.updated_at)}
        </span>
      </div>
      {item.tags.length > 0 && (
        <div className="tags">
          {item.tags.map((t) => (
            <span key={t} className="tag">{t}</span>
          ))}
        </div>
      )}
      <label className="small">
        Tags (comma separated)
        <input
          key={item.id + item.tags.join(",")}
          defaultValue={item.tags.join(", ")}
         
          onBlur={(e) => saveFileTags(item, e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") (e.target as HTMLInputElement).blur();
          }}
        />
      </label>
      <div className="row">{fileActions(item)}
        <button onClick={() => openPinManage(item)}>{item.pin_lock ? "Change PIN" : "Lock with PIN"}</button>
        {item.pin_lock && <button onClick={() => { setPinInput(""); setPinModal({ type: "remove", item }); }}>Remove PIN</button>}
      </div>
    </article>
  );

  return (
    <div className={draft ? "layout editor-open" : "layout"}>
      {!draft && !showSettings && (
      <header className="home-head">
        <div className="screen-toggle">{themeToggle}</div>
        <img className="brand-logo" src={myVaultLogo} alt="MyVault" />
        <nav className="tile-row" aria-label="Vault actions">
          <button className="tile tile-note" onClick={() => openDraft(blankNote())}>
            <NoteIcon size={43.78} />
            <span>New Note</span>
          </button>
          <button className="tile tile-secret" onClick={() => { const d = blankSecret(); openDraft(d); setPinInput(""); setPinInput2(""); setPinModal({ type: "set", item: d }); }}>
            <SecretIcon size={52.98} />
            <span>Locked Item</span>
          </button>
          <button className="tile tile-upload" onClick={() => setFilter("file")}>
            <UploadIcon size={38.9} />
            <span>Upload</span>
          </button>
          <button
            className="tile tile-sync"
            title={autoStatus.message}
            onClick={() => setShowSettings(true)}
          >
            <SyncIcon size={53.2} />
            <span className="tile-sync-label">
              {autoStatus.phase === "syncing"
                ? "Syncing…"
                : autoStatus.phase === "conflict"
                  ? "⚠ Conflict"
                  : autoStatus.phase === "paused-auth"
                    ? "⚠ Paused"
                    : autoStatus.phase === "error"
                      ? "⚠ Retrying"
                      : autoStatus.phase === "deferred"
                        ? "↓ Waiting"
                        : autoStatus.phase === "needs-token"
                          ? "Sync: manual"
                          : autoStatus.phase === "idle"
                            ? autoStatus.lastSuccessAt
                              ? `✓ Synced\n${new Date(autoStatus.lastSuccessAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`
                              : "✓ Auto-sync"
                            : "Sync: manual"}
            </span>
          </button>
          <button className="tile tile-settings" onClick={() => setShowSettings(true)}>
            <SettingsIcon size={51.3} />
            <span>Settings</span>
          </button>
          <button className="tile tile-exit" onClick={requestLock}>
            <LockIcon size={46.7} />
            <span>Exit</span>
          </button>
        </nav>
      </header>
      )}

      {error && <div className="error">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      {!draft && showSettings && (
        <>
        <header className="settings-head">
          <div className="screen-toggle">{themeToggle}</div>
          <img className="brand-logo settings-logo" src={myVaultLogo} alt="MyVault" />
          <div className="settings-head-actions">
            <button
              className="sync-indicator"
              title={autoStatus.message}
              onClick={() => setShowSettings(true)}
            >
              {autoStatus.phase === "syncing"
                ? "⟳ Syncing…"
                : autoStatus.phase === "idle" && autoStatus.lastSuccessAt
                  ? `✓ Synced ${new Date(autoStatus.lastSuccessAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`
                  : autoStatus.phase === "conflict"
                    ? "⚠ Sync conflict"
                    : "✓ Auto-sync"}
            </button>
            <button onClick={() => setShowSettings(false)}>Settings</button>
            <button className="icon-button" onClick={requestLock} aria-label="Lock" title="Lock">
              <LockIcon size={26.2} />
            </button>
          </div>
        </header>
        <section className="card settings-card">
          <div className="settings-title-row">
            <button className="back-arrow" onClick={() => setShowSettings(false)} aria-label="Back to list" title="Back to list">⬅</button>
            <h2>Settings</h2>
          </div>
          <div className="row settings-backup-row">
            <button
              className="settings-export"
              onClick={() =>
                run(async () => {
                  await backend.exportBackup();
                  flash("Encrypted backup exported.");
                })
              }
            >
              Export encrypted backup
            </button>
            <button
              className="settings-import"
              onClick={() =>
                run(async () => {
                  if (
                    !(await confirmAction(
                      "Importing replaces your current vault on this device. The previous vault is kept as a local backup copy, but you will need the imported vault's password to open it. Continue?",
                    ))
                  )
                    return;
                  if (!(await backend.importBackup())) return;
                  clearSyncState();
                  await doLock();
                  flash("Backup imported. Unlock with its password. Sync will ask before pushing it.");
                })
              }
            >
              Import encrypted backup
            </button>
          </div>
          <SyncPanel
            onVaultReplaced={(silent) => {
              void doLock();
              if (!silent)
                flash("Vault pulled from GitHub. Unlock with your master password.");
            }}
          />
          <div className="settings-extras">
          <div className="storage-tracker">
            <h3>Storage</h3>
            {(() => {
              const enc = new TextEncoder();
              const itemBytes = (i: Item) => i.kind === "file" ? i.size : enc.encode(JSON.stringify(i)).length;
              const notes = items.filter(i=>i.kind==="note").reduce((a,i)=>a+itemBytes(i),0);
              const secrets = items.filter(i=>i.kind==="secret").reduce((a,i)=>a+itemBytes(i),0);
              const files = items.filter(isFile).filter(f=>!f.inline && !f.mime.startsWith("image/")).reduce((a,f)=>a+f.size,0);
              const images = items.filter(isFile).filter(f=>f.inline || f.mime.startsWith("image/")).reduce((a,f)=>a+f.size,0);
              const content = notes+secrets+files+images;
              const total = vaultBytes ?? content;
              const limit = 100*1024*1024;
              const pct = Math.min(100, total/limit*100);
              const largest = items.filter(isFile).sort((a,b)=>b.size-a.size).slice(0,5);
              return (<>
                <p className="muted small">Vault size {formatSize(total)} of 100 MB sync limit ({pct.toFixed(1)}%){total>=50*1024*1024 ? " — over 50 MB, sync warns before pushing." : ""}</p>
                <div className="storage-bar" role="progressbar" aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100}>
                  <div className={total>=50*1024*1024?"storage-fill warn":"storage-fill"} style={{width:`${pct}%`}} />
                </div>
                <ul className="storage-breakdown muted small">
                  <li>Notes: {formatSize(notes)}</li>
                  <li>Locked items / secrets: {formatSize(secrets)}</li>
                  <li>Files: {formatSize(files)}</li>
                  <li>Images: {formatSize(images)}</li>
                </ul>
                {largest.length>0 && (<>
                  <p className="muted small">Largest files</p>
                  <ul className="storage-largest muted small">
                    {largest.map(f=><li key={f.id}>{f.pin_lock?"🔒 ":""}{f.name} — {formatSize(f.size)}</li>)}
                  </ul>
                </>)}
              </>);
            })()}
          </div>

          <h3>Change master password</h3>
          <div className="row">
            <input
              type="password" autoComplete="current-password" placeholder="Current password" value={curPw}
              onChange={(e) => setCurPw(e.target.value)}
            />
            <input
              type="password" autoComplete="new-password" placeholder="New password (min 10 chars)" value={newPw}
              onChange={(e) => setNewPw(e.target.value)}
            />
            <button
              disabled={busy}
              onClick={() =>
                run(async () => {
                  const weakNew = validateNewPassword(newPw);
                    if (weakNew) throw new Error(weakNew);
                  await backend.changePassword(curPw, newPw);
                  vaultChangedImmediate();
                  setCurPw("");
                  setNewPw("");
                  flash("Master password changed. Recovery key still works.");
                })
              }
            >
              Change password
            </button>
          </div>

          <h3>Recovery key</h3>
          <p className="muted small">
            Generate a new recovery key if yours was lost, shared, or
            created by an older web version. Your master password and
            items do not change. The old key stops working on this vault
            once the new one is saved and synced; older copies or backups
            of the vault file are unaffected and still open with the old
            key or password.
          </p>
          {!newRecovery ? (
            <div className="row">
              <input
                type="password" autoComplete="current-password" placeholder="Master password" value={regenPw}
                onChange={(e) => setRegenPw(e.target.value)}
              />
              <button
                disabled={busy || !regenPw}
                onClick={() =>
                  run(async () => {
                    const recovery = await backend.regenerateRecoveryKey(regenPw);
                    vaultChangedImmediate();
                    setRegenPw("");
                    setSavedNewRecovery(false);
                    setNewRecovery(recovery);
                  })
                }
              >
                Generate new recovery key
              </button>
            </div>
          ) : (
            <>
              <p className="muted small">
                This is shown <strong>once</strong>. Store it offline,
                somewhere safe — anyone with it can open your vault.
              </p>
              <div className="recovery">{newRecovery}</div>
              <div className="row">
                <button onClick={() => copyWithTimeout(newRecovery, "Recovery key")}>
                  Copy recovery key
                </button>
              </div>
              <label className="check">
                <input
                  type="checkbox"
                  checked={savedNewRecovery}
                  onChange={(e) => setSavedNewRecovery(e.target.checked)}
                />
                I have saved this recovery key somewhere safe.
              </label>
              <div className="row">
                <button
                  className="primary"
                  disabled={!savedNewRecovery}
                  onClick={() => {
                    setNewRecovery("");
                    flash("New recovery key saved. The old key no longer opens this vault.");
                  }}
                >
                  Done
                </button>
              </div>
            </>
          )}
          <p className="muted small">
            Auto-lock after 5 minutes idle or when the app is hidden. Copied
            passwords are cleared from the clipboard after 30 seconds when
            the browser/OS allows it. Files up to 100 MB each, encrypted
            like everything else.
          </p>
          </div>
        </section>
        </>
      )}

      {!draft && !showSettings && (
      <div className="toolbar">
        <div className="tabs">
        {(
          [
            ["all", "All"],
            ["note", "Notes"],
            ["secret", "Secrets"],
            ["file", "Files"],
          ] as [Filter, string][]
        ).map(([f, label]) => (
          <button
            key={f}
            className={filter === f ? "tab active" : "tab"}
            onClick={() => setFilter(f)}
          >
            {label}
          </button>
        ))}
        </div>
        <input
          className="search"
          autoComplete="off" spellCheck={false}
          placeholder="Search titles, tags, notes, usernames, file names…"
          value={query} onChange={(e) => setQuery(e.target.value)}
        />
      </div>
      )}

      <main className={draft ? "editor-main" : "columns"}>
        {!draft && !showSettings && (
        <section className="list">
          {filter === "file" && (
            <DropZone
              label="Drop files here to store them encrypted (max 100 MB each), or"
              onFiles={(files) =>
                run(async () => {
                  await uploadFiles(files, null, false);
                  flash(`${files.length} file(s) added (encrypted).`);
                })
              }
            />
          )}
          {visible.length === 0 && (
            <p className="muted">
              {filter === "file"
                ? "No standalone files yet. Drop files above to add some."
                : "Nothing here yet. Add a note, a secret, or a file."}
            </p>
          )}
          {visible.map((item) => {
            if (isFile(item)) return fileCard(item);
            // Privacy: list cards show the title only (plus date/tags).
            // Never preview note/secret contents here — opening the item
            // full-screen is the only place contents are shown.
            return (
              <article key={item.id} className="card item">
                <div className="item-head">
                  <button
                    className="item-title"
                    onClick={() => guardedOpen(item)}
                    title={item.kind === "note" ? "Open note full screen" : "Open secret full screen"}
                  >
                    {item.pin_lock ? "🔒 " : ""}{item.title}
                  </button>
                  <span className="muted small">
                    {formatDate(item.updated_at)}
                  </span>
                </div>
                {item.tags.length > 0 && (
                  <div className="tags">
                    {item.tags.map((t) => (
                      <span key={t} className="tag">{t}</span>
                    ))}
                  </div>
                )}
                <div className="row card-actions">
                  <button onClick={() => openPinManage(item)}>{item.pin_lock ? "Change PIN" : "Lock with PIN"}</button>
                  {item.pin_lock && <button onClick={() => { setPinInput(""); setPinModal({ type: "remove", item }); }}>Remove PIN</button>}
                  <button onClick={() => guardedOpen(item)}>Edit</button>
                  <button className="danger" onClick={() => remove(item)}>Delete</button>
                </div>
              </article>
            );
          })}

          {filter === "file" && attachedFiles.length > 0 && (
            <>
              <h3 className="muted">Attached &amp; embedded files</h3>
              {attachedFiles.map((f) => (
                <article key={f.id} className="card item">
                  <div className="item-head">
                    <strong>
                      {mimeIcon(f.mime, f.name)} {f.name}
                    </strong>
                  </div>
                  <div className="row">{fileActions(f, false)}</div>
                </article>
              ))}
            </>
          )}
        </section>
        )}

        {draft && (
          <section className={`card editor editor-fullscreen editor-${draft.kind}`} aria-label={draft.kind === "note" ? "Note editor" : "Secret editor"}>
            <div className="editor-topbar">
              <button className="back-button" onClick={closeDraft}>
                ← Back to list
              </button>
              <h2>
                {draft.title.trim() ||
                  `${items.some((i) => i.id === draft.id) ? "Edit" : "New"} ${draft.kind === "note" ? "note" : secretDisplayLabel(draft)}`}
              </h2>
              <span
                className={draftDirty ? "unsaved-indicator topbar-unsaved" : "muted small topbar-unsaved"}
                aria-live="polite"
              >
                {saveStatus === "saving"
                  ? "Saving…"
                  : saveStatus === "error"
                    ? "Save failed"
                    : draftDirty
                      ? "● Unsaved changes"
                      : savedAt
                        ? `Saved ${new Date(savedAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })} ✓`
                        : "Saved ✓"}
              </span>
              <span className="muted small sync-indicator topbar-synced" title={autoStatus.message}>
                {autoStatus.phase === "syncing"
                  ? "⟳ Syncing…"
                  : autoStatus.phase === "idle" && autoStatus.lastSuccessAt
                    ? `✓ Synced ${new Date(autoStatus.lastSuccessAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`
                    : ""}
              </span>
              {themeToggle}
            </div>
            <div className="editor-meta-row">
              <label className="editor-title-field">
                Title
                <input
                  value={draft.title} autoFocus
                  onChange={(e) => setDraft({ ...draft, title: e.target.value })}
                />
              </label>
              <label className="editor-tags-field">
                Tags (comma separated)
                <input
                  value={tagsText}
                 
                  onChange={(e) => {
                    setTagsText(e.target.value);
                    setDraft({ ...draft, tags: parseTags(e.target.value) });
                  }}
                />
              </label>
            </div>
            {draft.kind === "secret" && (
              <>
              <div className="secret-fields">
                <label>
                  Username
                  <input
                    autoComplete="off" spellCheck={false}
                    value={draft.username}
                    onChange={(e) => setDraft({ ...draft, username: e.target.value })}
                  />
                </label>
                <label>
                  Password
                  <input
                    type={showSecretPassword ? "text" : "password"}
                    autoComplete="off"
                    spellCheck={false}
                    value={draft.password}
                    onChange={(e) => setDraft({ ...draft, password: e.target.value })}
                  />
                </label>
                <label>
                  Website
                  <input
                    value={draft.website}
                    onChange={(e) => setDraft({ ...draft, website: e.target.value })}
                  />
                </label>
              </div>
                <div className="row secret-actions">
                  <button className="secret-show" onClick={() => setShowSecretPassword(!showSecretPassword)}>
                    {showSecretPassword ? "Hide" : "Show"}
                  </button>
                  <button
                    className="secret-copy-user"
                    onClick={() => copyWithTimeout(draft.username, "Username")}
                    disabled={!draft.username}
                  >
                    Copy username
                  </button>
                  <button
                    className="secret-copy-pass"
                    onClick={() => copyWithTimeout(draft.password, "Password")}
                    disabled={!draft.password}
                  >
                    Copy password
                  </button>
                  <button
                    className="secret-generate"
                    onClick={() =>
                      run(async () => {
                        const pw = await backend.generatePassword(genLen, genSymbols);
                        setDraft((prev) =>
                          prev && prev.kind === "secret"
                            ? { ...prev, password: pw }
                            : prev,
                        );
                      })
                    }
                  >
                    Generate
                  </button>
                  <label className="inline secret-gen-options">
                    Length
                    <input
                      type="number" min={8} max={64} value={genLen}
                      onChange={(e) => setGenLen(Number(e.target.value))}
                    />
                  </label>
                  <label className="check inline secret-gen-options">
                    <input
                      type="checkbox" checked={genSymbols}
                      onChange={(e) => setGenSymbols(e.target.checked)}
                    />
                    Symbols
                  </label>
                </div>
                <div className="editor-body-field">
                  <RichEditor
                    key={draft.id}
                    initialDoc={draft.notes_doc ?? null}
                    legacyText={draft.notes || draft.notes_text || ""}
                    onChange={(doc, plainText) =>
                      setDraft((prev) =>
                        prev && prev.kind === "secret" && prev.id === draft.id
                          ? { ...prev, notes_doc: doc, notes_text: plainText }
                          : prev,
                      )
                    }
                    onUploadInlineImage={uploadInlineImage}
                    resolveImageUrl={resolveImageUrl}
                    onAttachFiles={attachToDraft}
                  />
                </div>
              </>
            )}
            {draft.kind === "note" && (
              <div className="editor-body-field">
                <RichEditor
                  key={draft.id}
                  initialDoc={draft.doc ?? null}
                  legacyText={draft.body || draft.body_text || ""}
                  onChange={(doc, plainText) =>
                    setDraft((prev) =>
                      prev && prev.kind === "note" && prev.id === draft.id
                        ? { ...prev, doc, body_text: plainText }
                        : prev,
                    )
                  }
                  onUploadInlineImage={uploadInlineImage}
                  resolveImageUrl={resolveImageUrl}
                  onAttachFiles={attachToDraft}
                />
              </div>
            )}
            <AttachmentsPanel
              files={draftAttachments}
              onFiles={attachToDraft}
              renderActions={(f) => fileActions(f)}
            />

            <div className="row editor-save-row">
              <button
                className={draftDirty ? "primary save-dirty" : "primary"}
                disabled={busy || !draftDirty}
                onClick={saveDraft}
                title="Save encrypted and sync immediately (Ctrl+S)"
              >
                {saveStatus === "saving" ? "Saving…" : "Save"}
              </button>
              <span className={draftDirty ? "unsaved-indicator" : "muted small"}>
                {draftDirty
                  ? "● Unsaved changes"
                  : savedAt
                    ? `Saved ${new Date(savedAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`
                    : ""}
              </span>
              <button onClick={() => openPinManage(draft)}>{draft.pin_lock ? "🔒 Change PIN" : "Lock with PIN"}</button>
              {draft.pin_lock && <button onClick={() => { setPinInput(""); setPinModal({ type: "remove", item: draft }); }}>Remove PIN</button>}
              <span className="save-row-spacer" />
              <button className="danger" onClick={() => remove(draft)}>Delete</button>
            </div>
          </section>
        )}
      </main>


      {pinModal && (
        <div className="modal-overlay">
          <div className="modal card pin-modal" role="dialog" aria-modal="true">
            <h2>{pinModal.type === "open" ? "🔒 Enter PIN" : pinModal.type === "set" ? "Set 4-digit PIN" : pinModal.type === "change" ? "Change PIN" : "Remove PIN lock"}</h2>
            <p className="muted">
              {pinModal.type === "open"
                ? "This item is locked with a PIN. A PIN is not encryption — it only gates opening the item inside your unlocked vault."
                : "A PIN is not encryption. It is casual-access protection inside your unlocked vault; your master password remains the encryption lock."}
            </p>
            {(error || pinError) && <div className="error">{pinError || error}</div>}
            <label>
              {pinModal.type === "set" ? "New PIN" : pinModal.type === "open" ? "PIN" : "Current PIN"}
              <input type="password" inputMode="numeric" autoComplete="off" maxLength={4} autoFocus
                value={pinInput} onChange={(e)=>setPinInput(e.target.value.replace(/\D/g,"").slice(0,4))}
                onKeyDown={(e)=>e.key==="Enter"&&submitPinModal()} />
            </label>
            {(pinModal.type === "set" || pinModal.type === "change") && (
              <label>
                {pinModal.type === "set" ? "Confirm PIN" : "New PIN"}
                <input type="password" inputMode="numeric" autoComplete="off" maxLength={4}
                  value={pinInput2} onChange={(e)=>setPinInput2(e.target.value.replace(/\D/g,"").slice(0,4))}
                  onKeyDown={(e)=>e.key==="Enter"&&submitPinModal()} />
              </label>
            )}
            <div className="conflict-actions">
              <button className="primary" disabled={busy} onClick={submitPinModal}>
                {pinModal.type === "open" ? "Unlock item" : pinModal.type === "set" ? "Lock with PIN" : pinModal.type === "change" ? "Change PIN" : "Remove PIN"}
              </button>
              <button disabled={busy} onClick={()=>{setPinModal(null);setPinInput("");setPinInput2("");}}>Cancel</button>
            </div>
          </div>
        </div>
      )}

      {pendingExit && (
        <div className="modal-overlay">
          <div className="modal card" role="dialog" aria-modal="true">
            <h2>Unsaved changes</h2>
            <p className="muted">
              This {draft?.kind === "secret" ? "secret" : "note"} has changes
              that have not been saved or synced. Save them now, discard
              them, or cancel and keep editing?
            </p>
            <div className="conflict-actions">
              <button className="primary" disabled={busy} onClick={() => resolvePendingExit("save")}>
                Save and {pendingExit === "lock" ? "lock" : "close"}
              </button>
              <button className="danger" disabled={busy} onClick={() => resolvePendingExit("discard")}>
                Discard changes
              </button>
              <button disabled={busy} onClick={() => resolvePendingExit("cancel")}>
                Cancel — keep editing
              </button>
            </div>
          </div>
        </div>
      )}

      {autoConflictOpen && (
        <div className="modal-overlay">
          <div className="modal card" role="dialog" aria-modal="true">
            <h2>Sync conflict</h2>
            <p className="muted">{autoConflictMessage}</p>
            <div className="conflict-actions">
              <button
                onClick={() => {
                  setAutoConflictOpen(false);
                  autoConflictResolve.current?.("keep-mine");
                  autoConflictResolve.current = null;
                }}
              >
                Keep mine — push this device's vault over GitHub's
              </button>
              <button
                onClick={() => {
                  setAutoConflictOpen(false);
                  autoConflictResolve.current?.("use-remote");
                  autoConflictResolve.current = null;
                }}
              >
                Use GitHub's — replace this device's vault (local backup kept,
                then unlock again)
              </button>
              <button
                onClick={() => {
                  setAutoConflictOpen(false);
                  autoConflictResolve.current?.("download-remote");
                  autoConflictResolve.current = null;
                }}
              >
                Download GitHub's vault as a backup file, change nothing
              </button>
              <button
                autoFocus
                onClick={() => {
                  setAutoConflictOpen(false);
                  autoConflictResolve.current?.("cancel");
                  autoConflictResolve.current = null;
                }}
              >
                Decide later — pause auto-sync on this conflict
              </button>
            </div>
          </div>
        </div>
      )}

      {preview && (
        <PreviewModal
          item={preview}
          onClose={() => { pinUnlocked.current.delete(preview.id); setPreview(null); }}
          onDownload={() => run(() => backend.downloadFile(preview))}
        />
      )}
    </div>
  );
}

// ---- Shared pieces -----------------------------------------------------------

function ReplaceButton({ onPick }: { onPick: (file: File) => void }) {
  const inputRef = useRef<HTMLInputElement>(null);
  return (
    <>
      <button onClick={() => { setFilePickerOpen(true); inputRef.current?.click(); }}>Replace</button>
      <input
        ref={inputRef}
        type="file"
        hidden
        onChange={(e) => {
          setFilePickerOpen(false);
          const f = e.target.files?.[0];
          e.target.value = "";
          if (f) onPick(f);
        }}
      />
    </>
  );
}

function DropZone({
  label,
  onFiles,
}: {
  label: string;
  onFiles: (files: File[]) => void;
}) {
  const [over, setOver] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  return (
    <div
      className={over ? "dropzone over" : "dropzone"}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        const files = Array.from(e.dataTransfer.files);
        if (files.length) onFiles(files);
      }}
    >
      <span className="muted">{label}</span>
      <button onClick={() => { setFilePickerOpen(true); inputRef.current?.click(); }}>Choose files…</button>
      <input
        ref={inputRef}
        type="file"
        multiple
        hidden
        onChange={(e) => {
          setFilePickerOpen(false);
          const files = Array.from(e.target.files ?? []);
          e.target.value = "";
          if (files.length) onFiles(files);
        }}
      />
    </div>
  );
}

function AttachmentsPanel({
  files,
  onFiles,
  renderActions,
}: {
  files: FileItem[];
  onFiles: (files: File[]) => void;
  renderActions: (f: FileItem) => React.ReactNode;
}) {
  return (
    <details className="attachments" open={files.length > 0}>
      <summary className="field-label attachments-summary">
        <span>▸ Attachments{files.length > 0 ? ` (${files.length})` : ""}</span>
        <span className="attachments-drop-text">Drop files here or choose files</span>
      </summary>
      {files.length === 0 && (
        <p className="muted small">No attachments yet.</p>
      )}
      {files.map((f) => (
        <div key={f.id} className="attachment-row">
          <span className="attachment-name">
            {mimeIcon(f.mime, f.name)} {f.name}
          </span>
          <span className="muted small">{formatSize(f.size)}</span>
          {renderActions(f)}
        </div>
      ))}
      <DropZone
        label="Drop files to attach (max 100 MB each), or"
        onFiles={onFiles}
      />
    </details>
  );
}

function PreviewModal({
  item,
  onClose,
  onDownload,
}: {
  item: FileItem;
  onClose: () => void;
  onDownload: () => void;
}) {
  const kind = previewKind(item.name, item.mime);
  const tooLarge = previewTooLarge(kind, item.size);
  const isDocument =
    kind === "docx" || kind === "xlsx" || kind === "csv" ||
    kind === "markdown" || kind === "text";
  const [url, setUrl] = useState<string | null>(null);
  const [data, setData] = useState<Uint8Array | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    if (kind === "unsupported" || tooLarge) return;
    let cancelled = false;
    let objectUrl: string | null = null;
    backend
      .getFileData(item.id)
      .then((bytes) => {
        if (cancelled) return;
        // Caps use actual decrypted size, not attacker-controlled metadata.
        if (previewTooLarge(kind, bytes.length)) {
          setError("This file is too large to preview in the app.");
          return;
        }
        if (kind === "pdf") {
          const head = new TextDecoder().decode(bytes.slice(0, 5));
          if (head !== "%PDF-") {
            setError("This file is not a valid PDF, so it will not be previewed.");
            return;
          }
        }
        if (kind === "image" || kind === "pdf") {
          const copy = new Uint8Array(bytes);
          objectUrl = URL.createObjectURL(
            new Blob([copy.buffer], { type: safePreviewMime(kind, item.mime) }),
          );
          if (cancelled) URL.revokeObjectURL(objectUrl);
          else setUrl(objectUrl);
        } else {
          setData(new Uint8Array(bytes));
        }
      })
      .catch((e) => {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [item.id, item.mime, item.updated_at, kind, tooLarge]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const capMb = Math.round(
    (kind === "docx" || kind === "xlsx"
      ? PREVIEW_CAPS.officeBytes
      : PREVIEW_CAPS.textBytes) /
      (1024 * 1024),
  );

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div
        className={isDocument ? "modal modal-wide card" : "modal card"}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="item-head">
          <strong>
            {mimeIcon(item.mime, item.name)} {item.name}
          </strong>
          <span className="muted small">
            {formatSize(item.size)} · {item.mime}
          </span>
        </div>
        {error && <div className="error">{error}</div>}
        {kind === "unsupported" && (
          <p className="muted">
            No preview for this file type (legacy .doc/.xls, PowerPoint,
            archives, and similar are download-only) — download it to open
            it in its own app.
          </p>
        )}
        {tooLarge && (
          <p className="muted">
            This file is too large to preview in the app (preview limit{" "}
            {capMb} MB for this type) — download it to open it. The vault
            itself still stores files up to 100 MB.
          </p>
        )}
        {!error && !tooLarge && kind !== "unsupported" && !url && !data && (
          <p className="muted">Decrypting…</p>
        )}
        {url && kind === "image" && (
          <img className="preview-image" src={url} alt={item.name} />
        )}
        {url && kind === "pdf" && (
          <iframe
            className="preview-pdf"
            src={url}
            title={item.name}
            referrerPolicy="no-referrer"
          />
        )}
        {data && isDocument && (
          <Suspense fallback={<p className="muted">Loading preview…</p>}>
            <DocumentPreview item={item} data={data} />
          </Suspense>
        )}
        <div className="row">
          <button onClick={onDownload}>Download</button>
          <button onClick={onClose}>Close</button>
        </div>
      </div>
    </div>
  );
}
