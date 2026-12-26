import {
  MAX_FILE_BYTES,
  type FileItem,
  type FileUploadMeta,
  type Item,
  type ReplaceVaultOptions,
  type VaultBackupInfo,
  type VaultBackend,
} from "./types";
import {
  WebVault,
  parseVaultFile,
  generatePassword,
  idbGetVault,
  idbSetVault,
  idbSetVaultIfMatches,
  idbBackupCurrentVault,
  idbRestorePreviousVault,
  idbSetEncryptedDraft,
  idbGetEncryptedDraft,
  idbListVaultBackups,
  idbRestoreVaultBackup,
  idbDeleteVaultBackup,
  b64encode,
  b64decode,
} from "./vault-web";

/** Basename-only, control/reserved-name-safe filename for downloads. A
 *  stored name comes from an imported vault and must never steer the
 *  save dialog to another directory or a dangerous name. */
export function safeDownloadName(name: string): string {
  let base = (name || "file").split(/[\\/]/).pop() ?? "file";
  base = base.replace(/[\u0000-\u001f\u007f<>:"|?*]/g, "_");
  base = base.replace(/^\.+/, "").replace(/[. ]+$/, "").trim();
  if (!base) base = "file";
  if (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i.test(base)) {
    base = `_${base}`;
  }
  return base.slice(0, 200);
}

/** Notify other tabs that the vault changed so they lock instead of
 *  overwriting newer state with a stale whole-vault serialize. */
const vaultChannel =
  typeof BroadcastChannel !== "undefined"
    ? new BroadcastChannel("myvault-vault-changed")
    : null;
// Node (tests) only: do not keep the process alive for this channel.
(vaultChannel as { unref?: () => void } | null)?.unref?.();
export function onVaultChangedElsewhere(cb: () => void): () => void {
  if (!vaultChannel) return () => {};
  const handler = () => cb();
  vaultChannel.addEventListener("message", handler);
  return () => vaultChannel.removeEventListener("message", handler);
}
function broadcastVaultChanged() {
  try {
    vaultChannel?.postMessage("changed");
  } catch {
    /* best effort */
  }
}

function checkFileSize(data: Uint8Array) {
  if (data.length > MAX_FILE_BYTES) {
    throw new Error("file exceeds maximum size of 100 MB");
  }
}

/** True while a native file picker is open. Mobile browsers report the
 *  page hidden during picking; auto-lock must not fire then. */
let filePickerOpen = false;
export function setFilePickerOpen(open: boolean) { filePickerOpen = open; }
export function isFilePickerOpen() { return filePickerOpen; }

export const isTauri =
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

// ---------------- Desktop (Tauri) backend ----------------
class TauriBackend implements VaultBackend {
  readonly isDesktop = true;
  private async invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    const { invoke } = await import("@tauri-apps/api/core");
    return invoke<T>(cmd, args);
  }
  vaultExists() {
    return this.invoke<boolean>("vault_exists");
  }
  createVault(password: string) {
    return this.invoke<string>("create_vault", { password });
  }
  async unlock(password: string) {
    await this.invoke("unlock", { password });
  }
  async unlockRecovery(recoveryKey: string) {
    await this.invoke("unlock_recovery", { recoveryKey });
  }
  async lock() {
    await this.invoke("lock");
  }
  listItems() {
    return this.invoke<Item[]>("list_items");
  }
  saveItem(item: Item) {
    return this.invoke<Item[]>("save_item", { item });
  }
  deleteItem(id: string) {
    return this.invoke<Item[]>("delete_item", { id });
  }
  async changePassword(current: string, next: string) {
    await this.invoke("change_password", { current, new: next });
  }
  regenerateRecoveryKey(password: string) {
    return this.invoke<string>("regenerate_recovery_key", { password });
  }
  generatePassword(length: number, symbols: boolean) {
    return this.invoke<string>("generate", { length, symbols });
  }
  async exportBackup() {
    // Dialog opens on the Rust side; no path crosses from the frontend.
    await this.invoke("export_backup");
  }
  async importBackup() {
    return this.invoke<boolean>("import_backup");
  }
  uploadFile(meta: FileUploadMeta, data: Uint8Array) {
    checkFileSize(data);
    return this.invoke<Item[]>("upload_file", { meta, dataB64: b64encode(data) });
  }
  replaceFile(id: string, name: string, mime: string, data: Uint8Array) {
    checkFileSize(data);
    return this.invoke<Item[]>("replace_file", {
      id,
      name,
      mime,
      dataB64: b64encode(data),
    });
  }
  async getFileData(id: string) {
    return b64decode(await this.invoke<string>("get_file_data", { id }));
  }
  async downloadFile(item: FileItem) {
    // Plaintext is written by Rust only to the path picked in the
    // Rust-side save dialog.
    await this.invoke("download_file", { id: item.id });
  }
  async getVaultText() {
    return this.invoke<string | null>("get_vault_text");
  }
  async replaceVaultText(text: string, opts?: ReplaceVaultOptions) {
    await this.invoke("replace_vault_text", {
      text,
      protectedBackup: opts?.protectedBackup ?? false,
      backupLabel: opts?.backupLabel ?? "routine",
    });
  }
  listVaultBackups() {
    return this.invoke<VaultBackupInfo[]>("list_vault_backups");
  }
  async restoreVaultBackup(id: string) {
    await this.invoke("restore_vault_backup", { id });
  }
  async deleteVaultBackup(id: string) {
    await this.invoke("delete_vault_backup", { id });
  }
  async restorePreviousVault() {
    await this.invoke("restore_previous_vault");
  }
  async saveEncryptedDraft(draftJson: string) {
    await this.invoke("save_encrypted_draft", { draftJson });
  }
  loadEncryptedDraft() {
    return this.invoke<string | null>("load_encrypted_draft");
  }
  async clearEncryptedDraft() {
    await this.invoke("clear_encrypted_draft");
  }
  async saveVaultBackupText(text: string, suggestedName: string) {
    await this.invoke("save_vault_backup_text", { suggestedName, text });
  }
  async copyText(text: string) {
    const { writeText } = await import("@tauri-apps/plugin-clipboard-manager");
    await writeText(text);
  }
  async clearClipboardIfMatches(text: string) {
    const { readText, clear } = await import(
      "@tauri-apps/plugin-clipboard-manager"
    );
    try {
      if ((await readText()) === text) await clear();
    } catch {
      /* clipboard unavailable; nothing to clear */
    }
  }
}

// ---------------- Web / PWA backend ----------------
export class WebBackend implements VaultBackend {
  readonly isDesktop = false;
  private vault: WebVault | null = null;
  /** Exact stored text this session's in-memory vault is based on.
   *  Every persist compare-and-sets against it, so a vault replaced
   *  meanwhile (sync pull, other tab) is never overwritten stale. */
  private baseText: string | null = null;

  async vaultExists() {
    return (await idbGetVault()) !== null;
  }
  private async persist() {
    if (!this.vault) throw new Error("Vault is locked.");
    const text = this.vault.serialize();
    if (!(await idbSetVaultIfMatches(this.baseText, text))) {
      await this.lock();
      throw new Error(
        "The vault changed on this device (sync or another tab). Locked to avoid overwriting the newer copy — unlock again.",
      );
    }
    this.baseText = text;
    broadcastVaultChanged();
  }
  private requireVault(): WebVault {
    if (!this.vault) throw new Error("Vault is locked.");
    return this.vault;
  }
  async createVault(password: string) {
    if (await this.vaultExists()) {
      throw new Error("A vault already exists in this browser.");
    }
    const { vault, recovery } = await WebVault.create(password);
    this.vault = vault;
    this.baseText = null;
    await this.persist();
    // Ask the browser not to evict the encrypted vault under storage
    // pressure (best effort; export backups remain essential).
    try {
      await navigator.storage?.persist?.();
    } catch {
      /* ignore */
    }
    return recovery;
  }
  async unlock(password: string) {
    await this.unlockWith((text) =>
      WebVault.unlockPassword(parseVaultFile(text), password),
    );
  }
  async unlockRecovery(recoveryKey: string) {
    await this.unlockWith((text) =>
      WebVault.unlockRecovery(parseVaultFile(text), recoveryKey),
    );
  }
  /** Unlock, reloading if the stored vault is replaced while Argon2
   *  runs (e.g. the on-open sync pull lands mid-unlock). Without this,
   *  memory holds stale items and the next save overwrites the pull. */
  private async unlockWith(
    open: (text: string) => Promise<WebVault>,
  ): Promise<void> {
    for (let attempt = 0; attempt < 3; attempt++) {
      const text = await idbGetVault();
      if (!text) throw new Error("No vault found in this browser.");
      const vault = await open(text);
      if ((await idbGetVault()) === text) {
        this.vault = vault;
        this.baseText = text;
        return;
      }
      vault.wipe();
    }
    throw new Error("The vault kept changing while unlocking. Try again.");
  }
  async lock() {
    this.vault?.wipe();
    this.vault = null;
    this.baseText = null;
  }
  async listItems() {
    return [...this.requireVault().items];
  }
  async saveItem(item: Item) {
    const items = this.requireVault().upsert(item);
    await this.persist();
    return items;
  }
  async deleteItem(id: string) {
    const items = this.requireVault().delete(id);
    await this.persist();
    return items;
  }
  async changePassword(current: string, next: string) {
    await this.requireVault().changePassword(current, next);
    try {
      await this.persist();
    } catch (e) {
      await this.lock(); // memory ahead of disk: do not retry stale
      throw e;
    }
  }
  async regenerateRecoveryKey(password: string) {
    const { recovery, undo } =
      await this.requireVault().regenerateRecoveryKey(password);
    try {
      await this.persist();
    } catch (e) {
      // Never leave the in-memory wrap ahead of the saved file: the new
      // key was not shown yet, so rolling back loses nothing.
      undo();
      throw e;
    }
    return recovery;
  }
  async generatePassword(length: number, symbols: boolean) {
    return generatePassword(length, symbols);
  }
  async exportBackup() {
    const text = await idbGetVault();
    if (!text) throw new Error("No vault to export.");
    parseVaultFile(text);
    const url = URL.createObjectURL(
      new Blob([text], { type: "application/json" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = "vault-backup.evault.json";
    a.click();
    URL.revokeObjectURL(url);
  }
  async importBackup() {
    const text = await new Promise<string | null>((resolve) => {
      const input = document.createElement("input");
      input.type = "file";
      input.accept = ".json,application/json";
      setFilePickerOpen(true);
      input.oncancel = () => { setFilePickerOpen(false); resolve(null); };
      input.onchange = async () => {
        setFilePickerOpen(false);
        const file = input.files?.[0];
        if (file && file.size > 2 * 1024 * 1024 * 1024) {
          resolve(null);
          throw new Error("imported file is too large");
        }
        resolve(file ? await file.text() : null);
      };
      input.click();
    });
    if (!text) return false; // picker cancelled: nothing changed
    parseVaultFile(text); // validate before replacing
    await idbBackupCurrentVault("pre-import"); // keep pre-import vault recoverable
    await this.lock();
    await idbSetVault(text);
    broadcastVaultChanged();
    return true;
  }
  async uploadFile(meta: FileUploadMeta, data: Uint8Array) {
    checkFileSize(data);
    const items = this.requireVault().uploadFile(meta, data);
    await this.persist();
    return items;
  }
  async replaceFile(id: string, name: string, mime: string, data: Uint8Array) {
    checkFileSize(data);
    const items = this.requireVault().replaceFile(id, name, mime, data);
    await this.persist();
    return items;
  }
  async getFileData(id: string) {
    return this.requireVault().getFileData(id);
  }
  async downloadFile(item: FileItem) {
    const data = this.requireVault().getFileData(item.id);
    const url = URL.createObjectURL(
      new Blob([data as BlobPart], { type: "application/octet-stream" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = safeDownloadName(item.name);
    a.click();
    // Give the browser a moment to start the download before revoking,
    // which matters for large blobs.
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }
  async getVaultText() {
    return idbGetVault();
  }
  async replaceVaultText(text: string, opts?: ReplaceVaultOptions) {
    parseVaultFile(text); // validate before replacing
    await idbBackupCurrentVault(
      opts?.backupLabel ?? "pre-replace",
      opts?.protectedBackup ?? false,
    );
    await this.lock();
    await idbSetVault(text);
    broadcastVaultChanged();
  }
  async saveEncryptedDraft(draftJson: string) {
    await idbSetEncryptedDraft(this.requireVault().encryptDraft(draftJson));
  }
  async loadEncryptedDraft() {
    const text = await idbGetEncryptedDraft();
    if (!text) return null;
    try {
      return this.requireVault().decryptDraft(text);
    } catch {
      await idbSetEncryptedDraft(null); // undecryptable: discard
      return null;
    }
  }
  async clearEncryptedDraft() {
    await idbSetEncryptedDraft(null);
  }
  listVaultBackups() {
    return idbListVaultBackups();
  }
  async restoreVaultBackup(id: string) {
    await idbRestoreVaultBackup(id);
    await this.lock();
    broadcastVaultChanged();
  }
  async deleteVaultBackup(id: string) {
    await idbDeleteVaultBackup(id);
  }
  async restorePreviousVault() {
    await idbRestorePreviousVault();
    await this.lock();
    broadcastVaultChanged();
  }
  async saveVaultBackupText(text: string, suggestedName: string) {
    parseVaultFile(text);
    const url = URL.createObjectURL(
      new Blob([text], { type: "application/json" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = safeDownloadName(suggestedName);
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }
  async copyText(text: string) {
    await navigator.clipboard.writeText(text);
  }
  async clearClipboardIfMatches(text: string) {
    const attempt = async (): Promise<boolean> => {
      try {
        if ((await navigator.clipboard.readText()) === text) {
          await navigator.clipboard.writeText("");
        }
        return true; // cleared, or clipboard no longer holds the secret
      } catch {
        return false; // denied/backgrounded: retry when focus returns
      }
    };
    if (await attempt()) return;
    // Never blind-clear: that would erase whatever the user copied since.
    const retry = () => {
      void attempt().then((done) => {
        if (done) {
          window.removeEventListener("focus", retry);
          document.removeEventListener("visibilitychange", retry);
        }
      });
    };
    window.addEventListener("focus", retry);
    document.addEventListener("visibilitychange", retry);
  }
}

export const backend: VaultBackend = isTauri
  ? new TauriBackend()
  : new WebBackend();
