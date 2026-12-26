// Browser implementation of the exact same vault format as the Rust core
// (crates/vault-core). Files exported here open in the desktop app and
// vice versa. All crypto runs locally: Argon2id (hash-wasm) for the master
// password, XChaCha20-Poly1305 (@noble/ciphers) per record. Nothing is
// sent to any server; the encrypted vault lives in IndexedDB.

import { validateNewPassword } from "./password-policy";
import { argon2id } from "hash-wasm";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { MAX_FILE_BYTES, type FileItem, type FileUploadMeta, type Item } from "./types";

export { MAX_FILE_BYTES };

const MAGIC = "EVAULT";
// Written format version; readers accept 1 and 2. v2 adds encrypted file
// blobs (raw file bytes under the vault key, AAD `evault-v2 blob {id}`,
// blob id == File item id). Records are unchanged from v1.
const VERSION = 2;
const AAD_PASSWORD = new TextEncoder().encode("evault-v1 wrapped-key password");
const AAD_RECOVERY = new TextEncoder().encode("evault-v1 wrapped-key recovery");
const recordAad = (id: string) =>
  new TextEncoder().encode(`evault-v1 record ${id}`);
const blobAad = (id: string) =>
  new TextEncoder().encode(`evault-v2 blob ${id}`);
const AAD_DRAFT = new TextEncoder().encode("evault-v1 unsaved-draft");

interface KdfParams {
  algorithm: string;
  m_cost_kib: number;
  t_cost: number;
  p_cost: number;
  salt_b64: string;
}
interface WrappedKey {
  nonce_b64: string;
  ciphertext_b64: string;
}
interface BlobRecord {
  id: string;
  nonce_b64: string;
  ciphertext_b64: string;
}
interface VaultFile {
  magic: string;
  version: number;
  kdf: KdfParams;
  wrapped_key_password: WrappedKey;
  wrapped_key_recovery: WrappedKey;
  records: { id: string; nonce_b64: string; ciphertext_b64: string }[];
  /** Absent in version 1 files. */
  blobs?: BlobRecord[];
}

// Chunked base64 so multi-MB file blobs don't blow the call stack or
// degrade into quadratic string concatenation.
export const b64encode = (bytes: Uint8Array): string => {
  const parts: string[] = [];
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    parts.push(String.fromCharCode(...bytes.subarray(i, i + CHUNK)));
  }
  return btoa(parts.join(""));
};
export const b64decode = (text: string): Uint8Array => {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
};

const randomBytes = (n: number) => crypto.getRandomValues(new Uint8Array(n));

function productionKdf(): KdfParams {
  return {
    algorithm: "argon2id",
    m_cost_kib: 65536,
    t_cost: 3,
    p_cost: 1,
    salt_b64: b64encode(randomBytes(16)),
  };
}

async function derivePasswordKey(
  password: string,
  kdf: KdfParams,
): Promise<Uint8Array> {
  return argon2id({
    password,
    salt: b64decode(kdf.salt_b64),
    parallelism: kdf.p_cost,
    iterations: kdf.t_cost,
    memorySize: kdf.m_cost_kib,
    hashLength: 32,
    outputType: "binary",
  });
}

async function deriveRecoveryKey(recoveryBytes: Uint8Array): Promise<Uint8Array> {
  const prefix = new TextEncoder().encode("evault-v1 recovery-key wrap");
  const data = new Uint8Array(prefix.length + recoveryBytes.length);
  data.set(prefix);
  data.set(recoveryBytes, prefix.length);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

function encrypt(key: Uint8Array, aad: Uint8Array, plaintext: Uint8Array) {
  const nonce = randomBytes(24);
  const ct = xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
  return { nonce_b64: b64encode(nonce), ciphertext_b64: b64encode(ct) };
}

function decrypt(
  key: Uint8Array,
  aad: Uint8Array,
  wrapped: WrappedKey,
): Uint8Array {
  return xchacha20poly1305(key, b64decode(wrapped.nonce_b64), aad).decrypt(
    b64decode(wrapped.ciphertext_b64),
  );
}

// Crockford base32 recovery key, identical to the Rust implementation.
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export function encodeRecoveryKey(bytes: Uint8Array): string {
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const b of bytes) {
    buffer = (buffer << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CROCKFORD[(buffer >> bits) & 31];
    }
  }
  if (bits > 0) out += CROCKFORD[(buffer << (5 - bits)) & 31];
  return out.match(/.{1,4}/g)!.join("-");
}
export function decodeRecoveryKey(text: string): Uint8Array {
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const raw of text) {
    if (raw === "-" || /\s/.test(raw)) continue;
    let ch = raw.toUpperCase();
    if (ch === "O") ch = "0";
    if (ch === "I" || ch === "L") ch = "1";
    const val = CROCKFORD.indexOf(ch);
    if (val < 0) throw new Error("wrong password or recovery key");
    buffer = (buffer << 5) | val;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  if (out.length !== 32) throw new Error("wrong password or recovery key");
  return new Uint8Array(out);
}

const MAX_RECORDS = 100_000;
const MAX_RECORD_CIPHERTEXT_B64 = Math.floor((32 * 1024 * 1024) / 3) * 4 + 4;
const MAX_BLOB_CIPHERTEXT_B64 =
  Math.floor((MAX_FILE_BYTES + 16) / 3) * 4 + 4;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function parseVaultFile(text: string): VaultFile {
  const f = JSON.parse(text) as VaultFile;
  if (
    !f || typeof f !== "object" ||
    f.magic !== MAGIC ||
    (f.version !== 1 && f.version !== VERSION) ||
    f.kdf?.algorithm !== "argon2id" ||
    !Array.isArray(f.records) ||
    (f.blobs !== undefined && !Array.isArray(f.blobs))
  ) {
    throw new Error("invalid vault file");
  }
  // Ceilings are a small multiple of production (64 MiB, t=3, p=1) so a
  // hostile file cannot memory/CPU-DoS the unlock attempt.
  if (
    !(f.kdf.m_cost_kib >= 8192 && f.kdf.m_cost_kib <= 262144) ||
    !(f.kdf.t_cost >= 1 && f.kdf.t_cost <= 6) ||
    !(f.kdf.p_cost >= 1 && f.kdf.p_cost <= 8) ||
    f.kdf.m_cost_kib * f.kdf.t_cost > 786432
  ) {
    throw new Error("invalid vault file: kdf parameters out of range");
  }
  const bad = () => new Error("invalid vault file");
  const b64Len = (s: unknown): number => {
    if (typeof s !== "string") throw bad();
    try {
      return b64decode(s).length;
    } catch {
      throw bad();
    }
  };
  if (b64Len(f.kdf.salt_b64) !== 16) throw bad();
  for (const wrapped of [f.wrapped_key_password, f.wrapped_key_recovery]) {
    if (!wrapped || b64Len(wrapped.nonce_b64) !== 24) throw bad();
    if (b64Len(wrapped.ciphertext_b64) !== 48) throw bad();
  }
  if (f.records.length > MAX_RECORDS || (f.blobs?.length ?? 0) > MAX_RECORDS) {
    throw bad();
  }
  const recordIds = new Set<string>();
  for (const r of f.records) {
    if (!r || !UUID_RE.test(r.id ?? "") || recordIds.has(r.id)) throw bad();
    recordIds.add(r.id);
    if (
      typeof r.nonce_b64 !== "string" ||
      typeof r.ciphertext_b64 !== "string" ||
      r.ciphertext_b64.length > MAX_RECORD_CIPHERTEXT_B64
    ) throw bad();
  }
  const blobIds = new Set<string>();
  for (const b of f.blobs ?? []) {
    if (!b || !UUID_RE.test(b.id ?? "") || blobIds.has(b.id)) throw bad();
    blobIds.add(b.id);
    if (
      typeof b.nonce_b64 !== "string" ||
      typeof b.ciphertext_b64 !== "string" ||
      b.ciphertext_b64.length > MAX_BLOB_CIPHERTEXT_B64
    ) throw bad();
  }
  return f;
}

/** Fill in fields added in format v2 so legacy (v1) items match the
 *  current schema, mirroring the Rust core's serde defaults. */
function normalizeItem(item: Item): Item {
  if (item.kind === "note") {
    return {
      ...item,
      body: item.body ?? "",
      doc: item.doc ?? null,
      body_text: item.body_text ?? "",
      tags: item.tags ?? [],
      attachment_ids: item.attachment_ids ?? [],
    };
  }
  if (item.kind === "secret") {
    return {
      ...item,
      notes: item.notes ?? "",
      notes_doc: item.notes_doc ?? null,
      notes_text: item.notes_text ?? "",
      tags: item.tags ?? [],
      attachment_ids: item.attachment_ids ?? [],
    };
  }
  return {
    ...item,
    tags: item.tags ?? [],
    parent_id: item.parent_id ?? null,
    inline: item.inline ?? false,
  };
}

/** Collect file ids referenced by inline-image nodes anywhere in a rich
 *  text document: any object whose `attrs.fileId` is a string. */
function collectReferencedFileIds(doc: unknown, out: Set<string>): void {
  if (Array.isArray(doc)) {
    for (const value of doc) collectReferencedFileIds(value, out);
    return;
  }
  if (doc !== null && typeof doc === "object") {
    const record = doc as Record<string, unknown>;
    const attrs = record.attrs;
    if (attrs !== null && typeof attrs === "object") {
      const fileId = (attrs as Record<string, unknown>).fileId;
      if (typeof fileId === "string") out.add(fileId);
    }
    for (const value of Object.values(record)) {
      collectReferencedFileIds(value, out);
    }
  }
}

export class WebVault {
  items: Item[];
  private vaultKey: Uint8Array;
  private kdf: KdfParams;
  private wrappedPassword: WrappedKey;
  private wrappedRecovery: WrappedKey;
  /** Blob ciphertexts by file item id; decrypted only on demand. */
  private blobs: Map<string, BlobRecord>;
  private constructor(
    vaultKey: Uint8Array,
    kdf: KdfParams,
    wrappedPassword: WrappedKey,
    wrappedRecovery: WrappedKey,
    items: Item[],
    blobs: Map<string, BlobRecord> = new Map(),
  ) {
    this.vaultKey = vaultKey;
    this.kdf = kdf;
    this.wrappedPassword = wrappedPassword;
    this.wrappedRecovery = wrappedRecovery;
    this.items = items;
    this.blobs = blobs;
  }

  static async create(password: string): Promise<{ vault: WebVault; recovery: string }> {
    const weak = validateNewPassword(password);
    if (weak) throw new Error(weak);
    const vaultKey = randomBytes(32);
    const recoveryBytes = randomBytes(32);
    const kdf = productionKdf();
    const pwKey = await derivePasswordKey(password, kdf);
    const wrappedPassword = encrypt(pwKey, AAD_PASSWORD, vaultKey);
    pwKey.fill(0);
    const recKey = await deriveRecoveryKey(recoveryBytes);
    const wrappedRecovery = encrypt(recKey, AAD_RECOVERY, vaultKey);
    recKey.fill(0);
    // Encode BEFORE wiping: encoding after fill(0) handed every web user
    // an all-zeros recovery key that could never unlock anything.
    const recovery = encodeRecoveryKey(recoveryBytes);
    recoveryBytes.fill(0);
    return {
      vault: new WebVault(vaultKey, kdf, wrappedPassword, wrappedRecovery, []),
      recovery,
    };
  }

  static async unlockPassword(file: VaultFile, password: string): Promise<WebVault> {
    const pwKey = await derivePasswordKey(password, file.kdf);
    let vaultKey: Uint8Array;
    try {
      vaultKey = decrypt(pwKey, AAD_PASSWORD, file.wrapped_key_password);
    } catch {
      throw new Error("wrong password or recovery key");
    } finally {
      pwKey.fill(0);
    }
    if (vaultKey.length !== 32) {
      vaultKey.fill(0);
      throw new Error("wrong password or recovery key");
    }
    return WebVault.fromKey(file, vaultKey);
  }

  static async unlockRecovery(file: VaultFile, recoveryText: string): Promise<WebVault> {
    const recoveryBytes = decodeRecoveryKey(recoveryText);
    const recKey = await deriveRecoveryKey(recoveryBytes);
    recoveryBytes.fill(0);
    let vaultKey: Uint8Array;
    try {
      vaultKey = decrypt(recKey, AAD_RECOVERY, file.wrapped_key_recovery);
    } catch {
      throw new Error("wrong password or recovery key");
    } finally {
      recKey.fill(0);
    }
    if (vaultKey.length !== 32) {
      vaultKey.fill(0);
      throw new Error("wrong password or recovery key");
    }
    return WebVault.fromKey(file, vaultKey);
  }

  private static fromKey(file: VaultFile, vaultKey: Uint8Array): WebVault {
    const items: Item[] = [];
    for (const record of file.records) {
      let pt: Uint8Array;
      try {
        pt = decrypt(vaultKey, recordAad(record.id), record);
      } catch {
        throw new Error("vault data failed authentication (tampered or corrupted)");
      }
      const item = JSON.parse(new TextDecoder().decode(pt)) as Item;
      if (item.id !== record.id) {
        throw new Error("vault data failed authentication (tampered or corrupted)");
      }
      items.push(normalizeItem(item));
    }
    // Every blob must belong to exactly one File item and vice versa.
    const fileIds = new Set(
      items.filter((i) => i.kind === "file").map((i) => i.id),
    );
    if (
      fileIds.size !== (file.blobs?.length ?? 0) ||
      (file.blobs ?? []).some((b) => !fileIds.has(b.id))
    ) {
      throw new Error("invalid vault file: file blob mismatch");
    }
    // Ciphertexts only; blobs are decrypted on demand, never at unlock.
    const blobs = new Map((file.blobs ?? []).map((b) => [b.id, b]));
    return new WebVault(
      vaultKey,
      file.kdf,
      file.wrapped_key_password,
      file.wrapped_key_recovery,
      items,
      blobs,
    );
  }

  serialize(): string {
    const file: VaultFile = {
      magic: MAGIC,
      version: VERSION,
      kdf: this.kdf,
      wrapped_key_password: this.wrappedPassword,
      wrapped_key_recovery: this.wrappedRecovery,
      records: this.items.map((item) => ({
        id: item.id,
        ...encrypt(
          this.vaultKey,
          recordAad(item.id),
          new TextEncoder().encode(JSON.stringify(item)),
        ),
      })),
      // Existing blob ciphertexts are preserved as-is; only new or
      // replaced blobs (encrypted at upload time) get fresh nonces.
      blobs: [...this.blobs.values()],
    };
    return JSON.stringify(file, null, 2);
  }

  upsert(item: Item): Item[] {
    item.updated_at = Math.floor(Date.now() / 1000);
    const i = this.items.findIndex((x) => x.id === item.id);
    if (i >= 0) this.items[i] = item;
    else this.items.push(item);
    // GC: inline file items of a note/secret that NO item references
    // anymore are deleted (item and blob). An image shared with
    // another note/locked item must survive removal from this one.
    if (item.kind === "note" || item.kind === "secret") {
      const referenced = new Set<string>();
      for (const x of this.items) {
        const doc =
          x.kind === "note" ? x.doc : x.kind === "secret" ? x.notes_doc : null;
        if (doc) collectReferencedFileIds(doc, referenced);
      }
      const doomed = this.items
        .filter(
          (x): x is FileItem =>
            x.kind === "file" &&
            x.parent_id === item.id &&
            x.inline &&
            !referenced.has(x.id),
        )
        .map((x) => x.id);
      if (doomed.length > 0) {
        const doomedSet = new Set(doomed);
        this.items = this.items.filter((x) => !doomedSet.has(x.id));
        for (const id of doomed) this.blobs.delete(id);
      }
    }
    return [...this.items];
  }

  delete(id: string): Item[] {
    const target = this.items.find((x) => x.id === id);
    if (!target) throw new Error("item not found");
    // Which items reference which inline files (shared images)?
    const referencedBy = new Map<string, string[]>();
    for (const x of this.items) {
      const doc =
        x.kind === "note" ? x.doc : x.kind === "secret" ? x.notes_doc : null;
      if (!doc) continue;
      const refs = new Set<string>();
      collectReferencedFileIds(doc, refs);
      for (const ref of refs) {
        referencedBy.set(ref, [...(referencedBy.get(ref) ?? []), x.id]);
      }
    }
    if (target.kind === "file" && target.inline) {
      const users = (referencedBy.get(id) ?? []).filter((u) => u !== id);
      if (users.length > 0)
        throw new Error("This image is still used in another note or locked item.");
    }
    // Deleting a note/secret cascades to its file items, except inline
    // images still referenced by a surviving item (reparented to it).
    const doomed = new Set<string>([id]);
    if (target.kind !== "file") {
      for (const x of this.items) {
        if (x.kind === "file" && x.parent_id === id) {
          const survivors = (referencedBy.get(x.id) ?? []).filter(
            (u) => u !== id,
          );
          if (x.inline && survivors.length > 0) {
            x.parent_id = survivors[0];
          } else {
            doomed.add(x.id);
          }
        }
      }
    }
    this.items = this.items.filter((x) => !doomed.has(x.id));
    for (const doomedId of doomed) this.blobs.delete(doomedId);
    for (const x of this.items) {
      if (x.kind !== "file" && x.attachment_ids) {
        x.attachment_ids = x.attachment_ids.filter((a) => !doomed.has(a));
      }
    }
    return [...this.items];
  }

  /** Encrypt and store a new file. A non-inline file whose parent already
   *  exists is added to the parent's `attachment_ids`. The parent need not
   *  exist yet (e.g. an inline image uploaded mid-composition). */
  uploadFile(meta: FileUploadMeta, data: Uint8Array): Item[] {
    if (data.length > MAX_FILE_BYTES) {
      throw new Error("file exceeds maximum size of 100 MB");
    }
    const id = crypto.randomUUID();
    const now = Math.floor(Date.now() / 1000);
    this.blobs.set(id, { id, ...encrypt(this.vaultKey, blobAad(id), data) });
    this.items.push({
      kind: "file",
      id,
      name: meta.name,
      mime: meta.mime,
      size: data.length,
      tags: meta.tags,
      parent_id: meta.parent_id,
      inline: meta.inline,
      created_at: now,
      updated_at: now,
    });
    if (!meta.inline && meta.parent_id) {
      const parent = this.items.find((x) => x.id === meta.parent_id);
      if (parent && parent.kind !== "file") {
        parent.attachment_ids = parent.attachment_ids ?? [];
        if (!parent.attachment_ids.includes(id)) parent.attachment_ids.push(id);
      }
    }
    return [...this.items];
  }

  /** Replace a file's contents (and name/mime), re-encrypting its blob
   *  under a fresh nonce. Parent, inline flag and tags are unchanged. */
  replaceFile(id: string, name: string, mime: string, data: Uint8Array): Item[] {
    if (data.length > MAX_FILE_BYTES) {
      throw new Error("file exceeds maximum size of 100 MB");
    }
    const item = this.items.find(
      (x): x is FileItem => x.kind === "file" && x.id === id,
    );
    if (!item) throw new Error("item not found");
    this.blobs.set(id, { id, ...encrypt(this.vaultKey, blobAad(id), data) });
    item.name = name;
    item.mime = mime;
    item.size = data.length;
    item.updated_at = Math.floor(Date.now() / 1000);
    return [...this.items];
  }

  /** Decrypt and return a file's bytes — the only place blob plaintext
   *  is produced. */
  getFileData(id: string): Uint8Array {
    const item = this.items.find(
      (x): x is FileItem => x.kind === "file" && x.id === id,
    );
    if (!item) throw new Error("item not found");
    const blob = this.blobs.get(id);
    if (!blob) throw new Error("invalid vault file: missing file blob");
    let data: Uint8Array;
    try {
      data = decrypt(this.vaultKey, blobAad(id), blob);
    } catch {
      throw new Error("vault data failed authentication (tampered or corrupted)");
    }
    if (data.length > MAX_FILE_BYTES || data.length !== item.size) {
      throw new Error("invalid vault file: file size mismatch");
    }
    return data;
  }

  async changePassword(current: string, next: string): Promise<void> {
    const weak = validateNewPassword(next);
    if (weak) throw new Error(weak);
    const curKey = await derivePasswordKey(current, this.kdf);
    let unwrapped: Uint8Array;
    try {
      unwrapped = decrypt(curKey, AAD_PASSWORD, this.wrappedPassword);
    } catch {
      throw new Error("wrong password or recovery key");
    } finally {
      curKey.fill(0);
    }
    const matches =
      unwrapped.length === this.vaultKey.length &&
      unwrapped.every((b, i) => b === this.vaultKey[i]);
    unwrapped.fill(0);
    if (!matches) {
      throw new Error("wrong password or recovery key");
    }
    // Upgrade weak imported parameters to production; never downgrade.
    // Build in locals and assign together: assigning kdf before the
    // await let a concurrent serialize() write new salt + old wrap,
    // which neither password could open.
    const meetsProduction =
      this.kdf.m_cost_kib >= 65536 && this.kdf.t_cost >= 3;
    const newKdf = meetsProduction
      ? { ...this.kdf, salt_b64: b64encode(randomBytes(16)) }
      : productionKdf();
    const newKey = await derivePasswordKey(next, newKdf);
    const newWrapped = encrypt(newKey, AAD_PASSWORD, this.vaultKey);
    newKey.fill(0);
    this.kdf = newKdf;
    this.wrappedPassword = newWrapped;
  }

  /** Re-wrap the existing vault key under a fresh recovery key.
   *  Requires the master password (verified against the password wrap).
   *  Nothing is mutated until the new wrap is fully computed; the
   *  returned undo() restores the previous wrap if persisting fails, so
   *  a half-saved regeneration can never strand the vault. The old
   *  recovery key stops working on files saved after this; older copies
   *  of the vault file are unaffected. */
  async regenerateRecoveryKey(
    password: string,
  ): Promise<{ recovery: string; undo: () => void }> {
    const pwKey = await derivePasswordKey(password, this.kdf);
    let unwrapped: Uint8Array;
    try {
      unwrapped = decrypt(pwKey, AAD_PASSWORD, this.wrappedPassword);
    } catch {
      throw new Error("wrong password or recovery key");
    } finally {
      pwKey.fill(0);
    }
    const matches =
      unwrapped.length === this.vaultKey.length &&
      unwrapped.every((b, i) => b === this.vaultKey[i]);
    unwrapped.fill(0);
    if (!matches) throw new Error("wrong password or recovery key");

    const recoveryBytes = randomBytes(32);
    const recKey = await deriveRecoveryKey(recoveryBytes);
    const wrappedRecovery = encrypt(recKey, AAD_RECOVERY, this.vaultKey);
    recKey.fill(0);
    const recovery = encodeRecoveryKey(recoveryBytes);
    recoveryBytes.fill(0);

    const previous = this.wrappedRecovery;
    this.wrappedRecovery = wrappedRecovery;
    return {
      recovery,
      undo: () => {
        this.wrappedRecovery = previous;
      },
    };
  }

  /** Encrypt an unsaved draft under the vault key for auto-lock
   *  recovery. Stored ciphertext only; never plaintext. */
  encryptDraft(text: string): string {
    return JSON.stringify(
      encrypt(this.vaultKey, AAD_DRAFT, new TextEncoder().encode(text)),
    );
  }
  decryptDraft(ciphertext: string): string {
    const wrapped = JSON.parse(ciphertext) as WrappedKey;
    return new TextDecoder().decode(decrypt(this.vaultKey, AAD_DRAFT, wrapped));
  }

  wipe() {
    this.vaultKey.fill(0);
    this.items = [];
    this.blobs.clear();
  }
}

export function generatePassword(length: number, symbols: boolean): string {
  let alphabet =
    "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
  if (symbols) alphabet += "!@#$%^&*()-_=+[]{}<>?";
  const n = alphabet.length;
  const limit = 2 ** 32 - (2 ** 32 % n);
  let out = "";
  while (out.length < length) {
    const v = crypto.getRandomValues(new Uint32Array(1))[0];
    if (v >= limit) continue;
    out += alphabet[v % n];
  }
  return out;
}

// ---- IndexedDB storage for the encrypted vault text ----
const DB_NAME = "encrypted-vault";
const STORE = "vault";
const KEY = "vault-file";

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function idbGetVault(): Promise<string | null> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE);
    const req = tx.objectStore(STORE).get(KEY);
    req.onsuccess = () => resolve((req.result as string) ?? null);
    req.onerror = () => reject(req.error);
    tx.onabort = () => reject(tx.error ?? new Error("storage aborted"));
  });
}

/** Compare-and-set in a single transaction: write `text` only if the
 *  stored vault is still exactly `expected` (null = no vault). Returns
 *  false on mismatch, leaving the stored vault untouched. This stops a
 *  stale tab/session from overwriting a newer vault pulled meanwhile. */
export async function idbSetVaultIfMatches(
  expected: string | null,
  text: string,
): Promise<boolean> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    const store = tx.objectStore(STORE);
    const req = store.get(KEY);
    let matched = false;
    req.onsuccess = () => {
      const current = (req.result as string) ?? null;
      matched = current === expected;
      if (matched) store.put(text, KEY);
    };
    req.onerror = () => reject(req.error);
    tx.oncomplete = () => resolve(matched);
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error("storage aborted"));
  });
}

export async function idbSetVault(text: string): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(text, KEY);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error("storage aborted"));
  });
}

const PREVIOUS_KEY = "vault-file-previous";
const BACKUP_PREFIX = "vault-backup:";
const MAX_ROUTINE_BACKUPS = 5;

export interface VaultBackupInfo {
  id: string;
  at: number;
  label: string;
  /** Conflict losers: never auto-rotated away. */
  protected: boolean;
}

function backupInfoFromKey(key: string): VaultBackupInfo | null {
  if (key === PREVIOUS_KEY)
    return { id: key, at: 0, label: "previous", protected: false };
  if (!key.startsWith(BACKUP_PREFIX)) return null;
  const parts = key.slice(BACKUP_PREFIX.length).split(":");
  const at = Number(parts[0]);
  if (!Number.isFinite(at)) return null;
  return {
    id: key,
    at,
    protected: parts[2] === "protected",
    label: parts.slice(3).join(":") || "backup",
  };
}

async function idbAllKeys(): Promise<string[]> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const req = db.transaction(STORE).objectStore(STORE).getAllKeys();
    req.onsuccess = () => resolve((req.result as string[]) ?? []);
    req.onerror = () => reject(req.error);
  });
}

export async function idbListVaultBackups(): Promise<VaultBackupInfo[]> {
  const keys = await idbAllKeys();
  return keys
    .map(backupInfoFromKey)
    .filter((b): b is VaultBackupInfo => b !== null)
    .sort((a, b) => b.at - a.at);
}

async function idbGetKey(key: string): Promise<string | null> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const req = db.transaction(STORE).objectStore(STORE).get(key);
    req.onsuccess = () => resolve((req.result as string) ?? null);
    req.onerror = () => reject(req.error);
  });
}
async function idbPutKey(key: string, value: string | null): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    if (value === null) tx.objectStore(STORE).delete(key);
    else tx.objectStore(STORE).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error("storage aborted"));
  });
}

/** Keep a timestamped backup of the current vault. Routine backups
 *  rotate (newest 5); protected conflict losers are never auto-deleted. */
export async function idbBackupCurrentVault(
  label = "routine",
  protectedBackup = false,
): Promise<void> {
  const current = await idbGetVault();
  if (!current) return;
  const at = Date.now();
  const rand = Math.random().toString(36).slice(2, 8);
  const key = `${BACKUP_PREFIX}${at}:${rand}:${protectedBackup ? "protected" : "routine"}:${label}`;
  await idbPutKey(key, current);
  const backups = await idbListVaultBackups();
  const routine = backups.filter((b) => !b.protected);
  for (const old of routine.slice(MAX_ROUTINE_BACKUPS)) {
    await idbPutKey(old.id, null);
  }
}

export async function idbRestoreVaultBackup(id: string): Promise<void> {
  const backup = await idbGetKey(id);
  if (!backup) throw new Error("That local vault backup no longer exists.");
  parseVaultFile(backup);
  await idbBackupCurrentVault("pre-restore", false);
  await idbSetVault(backup);
}

export async function idbDeleteVaultBackup(id: string): Promise<void> {
  await idbPutKey(id, null);
}

/** Restore the newest local backup (legacy single-slot included). */
export async function idbRestorePreviousVault(): Promise<void> {
  const backups = await idbListVaultBackups();
  if (backups.length === 0)
    throw new Error("No previous local vault backup found on this device.");
  await idbRestoreVaultBackup(backups[0].id);
}

const DRAFT_KEY = "vault-unsaved-draft-encrypted";

export async function idbSetEncryptedDraft(text: string | null): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    if (text === null) tx.objectStore(STORE).delete(DRAFT_KEY);
    else tx.objectStore(STORE).put(text, DRAFT_KEY);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error("storage aborted"));
  });
}
export async function idbGetEncryptedDraft(): Promise<string | null> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const req = db.transaction(STORE).objectStore(STORE).get(DRAFT_KEY);
    req.onsuccess = () => resolve((req.result as string) ?? null);
    req.onerror = () => reject(req.error);
  });
}
