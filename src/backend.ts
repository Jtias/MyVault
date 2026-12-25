import {
  MAX_FILE_BYTES,
  type FileItem,
  type FileUploadMeta,
  type Item,
  type VaultBackend,
} from "./types";
import {
  WebVault,
  parseVaultFile,
  generatePassword,
  idbGetVault,
  idbSetVault,
  idbBackupCurrentVault,
  idbRestorePreviousVault,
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
  generatePassword(length: number, symbols: boolean) {
    return this.invoke<string>("generate", { length, symbols });
  }
  async exportBackup() {
    const { save } = await import("@tauri-apps/plugin-dialog");
    const dest = await save({
      defaultPath: "vault-backup.evault.json",
      filters: [{ name: "MyVault", extensions: ["json"] }],
    });
    if (dest) await this.invoke("export_backup", { dest });
  }
  async importBackup() {
    const { open } = await import("@tauri-apps/plugin-dialog");
    const src = await open({
      multiple: false,
      filters: [{ name: "MyVault", extensions: ["json"] }],
    });
    if (typeof src === "string") await this.invoke("import_backup", { src });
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
    const { save } = await import("@tauri-apps/plugin-dialog");
    const dest = await save({ defaultPath: safeDownloadName(item.name) });
    // Plaintext is written by Rust only to this user-chosen path.
    if (dest) await this.invoke("download_file", { id: item.id, dest });
  }
  async getVaultText() {
    return this.invoke<string | null>("get_vault_text");
  }
  async replaceVaultText(text: string) {
    await this.invoke("replace_vault_text", { text });
  }
  async restorePreviousVault() {
    await this.invoke("restore_previous_vault");
  }
  async saveVaultBackupText(text: string, suggestedName: string) {
    const { save } = await import("@tauri-apps/plugin-dialog");
    const dest = await save({
      defaultPath: safeDownloadName(suggestedName),
      filters: [{ name: "MyVault", extensions: ["json"] }],
    });
    if (dest) await this.invoke("save_vault_backup_text", { dest, text });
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
class WebBackend implements VaultBackend {
  readonly isDesktop = false;
  private vault: WebVault | null = null;

  async vaultExists() {
    return (await idbGetVault()) !== null;
  }
  private async persist() {
    if (!this.vault) throw new Error("Vault is locked.");
    await idbSetVault(this.vault.serialize());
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
    const text = await idbGetVault();
    if (!text) throw new Error("No vault found in this browser.");
    this.vault = await WebVault.unlockPassword(parseVaultFile(text), password);
  }
  async unlockRecovery(recoveryKey: string) {
    const text = await idbGetVault();
    if (!text) throw new Error("No vault found in this browser.");
    this.vault = await WebVault.unlockRecovery(parseVaultFile(text), recoveryKey);
  }
  async lock() {
    this.vault?.wipe();
    this.vault = null;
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
    await this.persist();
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
      input.onchange = async () => {
        const file = input.files?.[0];
        if (file && file.size > 2 * 1024 * 1024 * 1024) {
          resolve(null);
          throw new Error("imported file is too large");
        }
        resolve(file ? await file.text() : null);
      };
      input.click();
    });
    if (!text) return;
    parseVaultFile(text); // validate before replacing
    await idbBackupCurrentVault(); // keep pre-import vault recoverable
    await this.lock();
    await idbSetVault(text);
    broadcastVaultChanged();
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
  async replaceVaultText(text: string) {
    parseVaultFile(text); // validate before replacing
    await idbBackupCurrentVault(); // keep pre-replace vault recoverable
    await this.lock();
    await idbSetVault(text);
    broadcastVaultChanged();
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
