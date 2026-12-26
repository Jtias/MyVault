import type { PinLock } from "./pin-lock";
export type { PinLock };

export interface NoteItem {
  kind: "note";
  id: string;
  title: string;
  /** Legacy plain-text body (version 1 items); rich text lives in `doc`. */
  body?: string;
  /** TipTap/ProseMirror JSON document, or null for legacy notes. */
  doc?: object | null;
  /** Plain-text projection of `doc` (search/list previews). */
  body_text?: string;
  tags: string[];
  /** Ids of File items attached to this note (inline images excluded). */
  attachment_ids?: string[];
  /** Optional 4-digit PIN gate (salted hash only). */
  pin_lock?: PinLock | null;
  created_at: number;
  updated_at: number;
}

export interface SecretItem {
  kind: "secret";
  id: string;
  title: string;
  username: string;
  password: string;
  website: string;
  /** Legacy plain-text notes (version 1 items); rich text lives in `notes_doc`. */
  notes?: string;
  /** TipTap/ProseMirror JSON document, or null for legacy secrets. */
  notes_doc?: object | null;
  /** Plain-text projection of `notes_doc`. */
  notes_text?: string;
  tags: string[];
  /** Ids of File items attached to this secret (inline images excluded). */
  attachment_ids?: string[];
  /** Optional 4-digit PIN gate (salted hash only). */
  pin_lock?: PinLock | null;
  created_at: number;
  updated_at: number;
}

export interface FileItem {
  kind: "file";
  id: string;
  name: string;
  mime: string;
  size: number;
  tags: string[];
  /** Owning note/secret for attachments and inline images; null if standalone. */
  parent_id: string | null;
  /** True for images embedded in a note/secret doc (GC'd when unreferenced). */
  inline: boolean;
  /** Optional 4-digit PIN gate (salted hash only). */
  pin_lock?: PinLock | null;
  created_at: number;
  updated_at: number;
}

export type Item = NoteItem | SecretItem | FileItem;

/** Maximum size of a single stored file (100 MiB), enforced at every layer. */
export const MAX_FILE_BYTES = 100 * 1024 * 1024;

export interface FileUploadMeta {
  name: string;
  mime: string;
  tags: string[];
  parent_id: string | null;
  inline: boolean;
}

export interface VaultBackend {
  readonly isDesktop: boolean;
  vaultExists(): Promise<boolean>;
  /** Returns recovery key to show once. */
  createVault(password: string): Promise<string>;
  unlock(password: string): Promise<void>;
  unlockRecovery(recoveryKey: string): Promise<void>;
  lock(): Promise<void>;
  listItems(): Promise<Item[]>;
  saveItem(item: Item): Promise<Item[]>;
  deleteItem(id: string): Promise<Item[]>;
  changePassword(current: string, next: string): Promise<void>;
  generatePassword(length: number, symbols: boolean): Promise<string>;
  exportBackup(): Promise<void>;
  importBackup(): Promise<void>;
  copyText(text: string): Promise<void>;
  clearClipboardIfMatches(text: string): Promise<void>;
  /** Encrypt and store a new file; returns the updated item list. */
  uploadFile(meta: FileUploadMeta, data: Uint8Array): Promise<Item[]>;
  /** Replace a file's contents/name/mime; returns the updated item list. */
  replaceFile(
    id: string,
    name: string,
    mime: string,
    data: Uint8Array,
  ): Promise<Item[]>;
  /** Decrypt and return a file's bytes. */
  getFileData(id: string): Promise<Uint8Array>;
  /** Decrypt a file and save it to a user-chosen destination. */
  downloadFile(item: FileItem): Promise<void>;
  /** Raw encrypted vault text, or null if no vault exists yet.
   *  Used by GitHub sync; contains ciphertext only. */
  getVaultText(): Promise<string | null>;
  /** Validate, back up the current local vault, replace it with the
   *  given encrypted vault text, and lock. Used by sync pull/import. */
  replaceVaultText(text: string): Promise<void>;
  /** Save encrypted vault text as a backup file (user-chosen path on
   *  desktop, browser download on web) without replacing the local vault. */
  saveVaultBackupText(text: string, suggestedName: string): Promise<void>;
  /** Swap the current local vault with the previous-vault backup kept
   *  before the last pull/import/replace, and lock. Reversible: the
   *  vault being replaced becomes the new previous backup. Throws when
   *  no previous backup exists. */
  restorePreviousVault(): Promise<void>;
}
