// Browser implementation of the exact same vault format as the Rust core
// (crates/vault-core). Files exported here open in the desktop app and
// vice versa. All crypto runs locally: Argon2id (hash-wasm) for the master
// password, XChaCha20-Poly1305 (@noble/ciphers) per record. Nothing is
// sent to any server; the encrypted vault lives in IndexedDB.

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

export function parseVaultFile(text: string): VaultFile {
  const f = JSON.parse(text) as VaultFile;
  if (
    f.magic !== MAGIC ||
    (f.version !== 1 && f.version !== VERSION) ||
    f.kdf?.algorithm !== "argon2id"
  ) {
    throw new Error("invalid vault file");
  }
  if (
    !(f.kdf.m_cost_kib >= 8192 && f.kdf.m_cost_kib <= 1048576) ||
    !(f.kdf.t_cost >= 1 && f.kdf.t_cost <= 10) ||
    !(f.kdf.p_cost >= 1 && f.kdf.p_cost <= 8)
  ) {
    throw new Error("invalid vault file: kdf parameters out of range");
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
    if (!password) throw new Error("password must not be empty");
    const vaultKey = randomBytes(32);
    const recoveryBytes = randomBytes(32);
    const kdf = productionKdf();
    const pwKey = await derivePasswordKey(password, kdf);
    const wrappedPassword = encrypt(pwKey, AAD_PASSWORD, vaultKey);
    const recKey = await deriveRecoveryKey(recoveryBytes);
    const wrappedRecovery = encrypt(recKey, AAD_RECOVERY, vaultKey);
    return {
      vault: new WebVault(vaultKey, kdf, wrappedPassword, wrappedRecovery, []),
      recovery: encodeRecoveryKey(recoveryBytes),
    };
  }

  static async unlockPassword(file: VaultFile, password: string): Promise<WebVault> {
    const pwKey = await derivePasswordKey(password, file.kdf);
    let vaultKey: Uint8Array;
    try {
      vaultKey = decrypt(pwKey, AAD_PASSWORD, file.wrapped_key_password);
    } catch {
      throw new Error("wrong password or recovery key");
    }
    return WebVault.fromKey(file, vaultKey);
  }

  static async unlockRecovery(file: VaultFile, recoveryText: string): Promise<WebVault> {
    const recKey = await deriveRecoveryKey(decodeRecoveryKey(recoveryText));
    let vaultKey: Uint8Array;
    try {
      vaultKey = decrypt(recKey, AAD_RECOVERY, file.wrapped_key_recovery);
    } catch {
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
    // GC: inline file items of a note/secret that its doc no longer
    // references are deleted (item and blob). Mirrors the Rust core.
    if (item.kind === "note" || item.kind === "secret") {
      const referenced = new Set<string>();
      const doc = item.kind === "note" ? item.doc : item.notes_doc;
      if (doc) collectReferencedFileIds(doc, referenced);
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
    // Deleting a note/secret cascades to its file items; deleting a file
    // deletes its blob. Either way blobs and attachment links are cleaned.
    const doomed = new Set<string>([id]);
    if (target.kind !== "file") {
      for (const x of this.items) {
        if (x.kind === "file" && x.parent_id === id) doomed.add(x.id);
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
    const item = this.items.find((x) => x.kind === "file" && x.id === id);
    if (!item) throw new Error("item not found");
    const blob = this.blobs.get(id);
    if (!blob) throw new Error("invalid vault file: missing file blob");
    try {
      return decrypt(this.vaultKey, blobAad(id), blob);
    } catch {
      throw new Error("vault data failed authentication (tampered or corrupted)");
    }
  }

  async changePassword(current: string, next: string): Promise<void> {
    if (!next) throw new Error("password must not be empty");
    const curKey = await derivePasswordKey(current, this.kdf);
    let unwrapped: Uint8Array;
    try {
      unwrapped = decrypt(curKey, AAD_PASSWORD, this.wrappedPassword);
    } catch {
      throw new Error("wrong password or recovery key");
    }
    if (!unwrapped.every((b, i) => b === this.vaultKey[i])) {
      throw new Error("wrong password or recovery key");
    }
    this.kdf = { ...this.kdf, salt_b64: b64encode(randomBytes(16)) };
    const newKey = await derivePasswordKey(next, this.kdf);
    this.wrappedPassword = encrypt(newKey, AAD_PASSWORD, this.vaultKey);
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
    const req = db.transaction(STORE).objectStore(STORE).get(KEY);
    req.onsuccess = () => resolve((req.result as string) ?? null);
    req.onerror = () => reject(req.error);
  });
}

export async function idbSetVault(text: string): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(text, KEY);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}
