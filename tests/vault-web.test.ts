// Web vault crypto tests. Dummy data only; no real vaults or secrets.
// Run: npm run test:vault

import {
  WebVault,
  parseVaultFile,
  idbGetVault,
  idbSetVault,
} from "../src/vault-web";
import { confirmAction, promptAction } from "../src/confirm";
import { WebBackend } from "../src/backend";
import { requiresPinForSave, secretDisplayLabel } from "../src/pin-lock";
import { shouldAutoLock } from "../src/auto-lock";
import { validateNewPassword } from "../src/password-policy";

// Minimal fake IndexedDB (single store, async requests) for backend tests.
function installFakeIdb() {
  const data = new Map<string, string>();
  const later = (fn: () => void) => setTimeout(fn, 0);
  const makeStore = (tx: Record<string, unknown>) => ({
    get(key: string) {
      const req: Record<string, unknown> = {};
      later(() => {
        req.result = data.get(key);
        (req.onsuccess as (() => void) | undefined)?.();
        // Real IDB completes the transaction even with no writes.
        later(() => (tx.oncomplete as (() => void) | undefined)?.());
      });
      return req;
    },
    put(value: string, key: string) {
      data.set(key, value);
      later(() => (tx.oncomplete as (() => void) | undefined)?.());
      return {};
    },
    getAllKeys() {
      const req: Record<string, unknown> = {};
      later(() => {
        req.result = [...data.keys()];
        (req.onsuccess as (() => void) | undefined)?.();
      });
      return req;
    },
    delete(key: string) {
      data.delete(key);
      later(() => (tx.oncomplete as (() => void) | undefined)?.());
      return {};
    },
  });
  const db = {
    createObjectStore: () => ({}),
    transaction: () => {
      const tx: Record<string, unknown> = {};
      tx.objectStore = () => makeStore(tx);
      return tx;
    },
  };
  (globalThis as Record<string, unknown>).indexedDB = {
    open: () => {
      const req: Record<string, unknown> = { result: db };
      later(() => (req.onsuccess as (() => void) | undefined)?.());
      return req;
    },
  };
  return data;
}

let passed = 0;
let failed = 0;
function check(name: string, cond: boolean) {
  if (cond) {
    passed++;
    console.log(`ok - ${name}`);
  } else {
    failed++;
    console.error(`FAIL - ${name}`);
  }
}

async function main() {
  const keepAlive = setInterval(() => {}, 1000);
  // Item 1: recovery key returned by create must actually unlock.
  const a = await WebVault.create("dummy-password-1");
  const zeroKey = a.recovery.replace(/[^A-Za-z0-9]/g, "");
  check("recovery key is not all zeros", !/^0+$/.test(zeroKey));
  let unlocked: WebVault | null = null;
  try {
    unlocked = await WebVault.unlockRecovery(
      parseVaultFile(a.vault.serialize()),
      a.recovery,
    );
  } catch {
    unlocked = null;
  }
  check("returned recovery key unlocks the vault", unlocked !== null);

  const b = await WebVault.create("dummy-password-2");
  check("two vaults get different recovery keys", a.recovery !== b.recovery);

  // Password unlock still works on the same file.
  let byPassword: WebVault | null = null;
  try {
    byPassword = await WebVault.unlockPassword(
      parseVaultFile(a.vault.serialize()),
      "dummy-password-1",
    );
  } catch {
    byPassword = null;
  }
  check("master password unlocks the vault", byPassword !== null);

  // Item 2: regenerate recovery key (existing web vaults have a dead key).
  const c = await WebVault.create("dummy-password-3");
  c.vault.upsert({
    kind: "note",
    id: "11111111-1111-4111-8111-111111111111",
    title: "Keep me",
    body: "",
    doc: null,
    tags: [],
    attachment_ids: [],
    created_at: 1,
    updated_at: 1,
  } as never);
  let wrongPwThrew = false;
  try {
    await c.vault.regenerateRecoveryKey("wrong-password");
  } catch {
    wrongPwThrew = true;
  }
  check("regenerate with wrong password is refused", wrongPwThrew);
  let oldStillWorks = false;
  try {
    await WebVault.unlockRecovery(parseVaultFile(c.vault.serialize()), c.recovery);
    oldStillWorks = true;
  } catch { /* stays false */ }
  check("failed regenerate leaves old key working", oldStillWorks);

  const regen = await c.vault.regenerateRecoveryKey("dummy-password-3");
  check("new recovery key differs from old", regen.recovery !== c.recovery);
  let newWorks = false;
  try {
    const v = await WebVault.unlockRecovery(
      parseVaultFile(c.vault.serialize()),
      regen.recovery,
    );
    newWorks = v.items.length === 1;
  } catch { /* stays false */ }
  check("new recovery key unlocks, items unchanged", newWorks);
  let oldWorks = false;
  try {
    await WebVault.unlockRecovery(parseVaultFile(c.vault.serialize()), c.recovery);
    oldWorks = true;
  } catch { /* stays false */ }
  check("old recovery key no longer unlocks new file", !oldWorks);
  let pwWorks = false;
  try {
    await WebVault.unlockPassword(
      parseVaultFile(c.vault.serialize()),
      "dummy-password-3",
    );
    pwWorks = true;
  } catch { /* stays false */ }
  check("master password unchanged by regenerate", pwWorks);
  // Undo (persist-failure rollback) restores the previous wrapping.
  regen.undo();
  let undoWorks = false;
  try {
    await WebVault.unlockRecovery(parseVaultFile(c.vault.serialize()), c.recovery);
    undoWorks = true;
  } catch { /* stays false */ }
  check("undo restores previous recovery wrapping", undoWorks);

  // Item 4: a false confirm answer must block the action, on both
  // desktop (async Tauri dialog) and web (sync window.confirm). A
  // Promise is always truthy, so callers must await the helper.
  const desktopNo = await confirmAction("Delete?", {
    isDesktop: true,
    desktopConfirm: async () => false,
    webConfirm: () => true,
  });
  check("desktop Cancel returns false (blocks delete/import/restore)", desktopNo === false);
  const desktopYes = await confirmAction("Delete?", {
    isDesktop: true,
    desktopConfirm: async () => true,
    webConfirm: () => false,
  });
  check("desktop OK returns true", desktopYes === true);
  const webNo = await confirmAction("Delete?", {
    isDesktop: false,
    desktopConfirm: async () => true,
    webConfirm: () => false,
  });
  check("web Cancel returns false", webNo === false);
  const cancelledPrompt = await promptAction("File name", "a.txt", {
    webPrompt: () => null,
  });
  check("prompt Cancel returns null", cancelledPrompt === null);

  // Item 5: stale in-memory vault must not overwrite a newer stored one.
  installFakeIdb();
  const backend5 = new WebBackend();
  await backend5.createVault("dummy-password-5");
  const emptyText = await idbGetVault();
  await backend5.saveItem({
    kind: "note", id: "22222222-2222-4222-8222-222222222222",
    title: "Newer", body: "", doc: null, tags: [], attachment_ids: [],
    created_at: 1, updated_at: 1,
  } as never);
  const newerText = await idbGetVault();
  // Rewind storage, unlock the old copy, then a pull lands the newer one.
  await idbSetVault(emptyText!);
  const staleBackend = new WebBackend();
  await staleBackend.unlock("dummy-password-5");
  await idbSetVault(newerText!);
  let staleThrew = false;
  try {
    await staleBackend.saveItem({
      kind: "note", id: "33333333-3333-4333-8333-333333333333",
      title: "Stale", body: "", doc: null, tags: [], attachment_ids: [],
      created_at: 1, updated_at: 1,
    } as never);
  } catch { staleThrew = true; }
  check("stale save is refused", staleThrew);
  check("newer stored vault not overwritten", (await idbGetVault()) === newerText);

  // Item 5: pull landing while unlock (Argon2) is in flight -> the
  // unlocked items must be the newer vault's, not the stale read.
  await idbSetVault(emptyText!);
  const backend5b = new WebBackend();
  const unlocking = backend5b.unlock("dummy-password-5");
  await idbSetVault(newerText!);
  await unlocking;
  const items5 = await backend5b.listItems();
  check(
    "unlock during pull loads newer items",
    items5.length === 1 && items5[0].title === "Newer",
  );

  // Item 6: unsaved draft stored encrypted only, round-trips.
  await backend5b.saveEncryptedDraft(JSON.stringify({ title: "Secret draft title" }));
  const storedDraft = (await import("../src/vault-web")).idbGetEncryptedDraft;
  const rawDraft = await storedDraft();
  check("stored draft is ciphertext", !!rawDraft && !rawDraft.includes("Secret draft"));
  const loadedDraft = await backend5b.loadEncryptedDraft();
  check("encrypted draft round-trips", !!loadedDraft && loadedDraft.includes("Secret draft title"));
  await backend5b.clearEncryptedDraft();
  check("draft cleared", (await backend5b.loadEncryptedDraft()) === null);

  // Item 7: several timestamped backups; protected conflict loser
  // survives routine rotation.
  await backend5b.replaceVaultText(emptyText!, {
    protectedBackup: true,
    backupLabel: "conflict-loser",
  });
  for (let i = 0; i < 7; i++) {
    await backend5b.replaceVaultText(i % 2 ? emptyText! : newerText!);
  }
  const backups7 = await backend5b.listVaultBackups();
  check("multiple local backups kept", backups7.length >= 2);
  check(
    "protected conflict loser not rotated out",
    backups7.some((b) => b.protected && b.label === "conflict-loser"),
  );
  check(
    "routine backups capped",
    backups7.filter((b) => !b.protected).length <= 5,
  );

  // Item 8: inline image shared by notes A and B survives removal from A.
  {
    const v = c.vault;
    const noteA = { kind: "note", id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", title: "A", body: "", doc: null, tags: [], attachment_ids: [], created_at: 1, updated_at: 1 } as never;
    const noteB = { kind: "note", id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", title: "B", body: "", doc: null, tags: [], attachment_ids: [], created_at: 1, updated_at: 1 } as never;
    v.upsert(noteA); v.upsert(noteB);
    const withFile = v.uploadFile(
      { name: "shared.png", mime: "image/png", tags: [], parent_id: (noteA as {id:string}).id, inline: true },
      new Uint8Array([1, 2, 3]),
    );
    const fileId = withFile.find((i) => i.kind === "file")!.id;
    const docWith = { type: "doc", content: [{ type: "vaultImage", attrs: { fileId } }] };
    v.upsert({ ...(noteA as object), doc: docWith } as never);
    v.upsert({ ...(noteB as object), doc: docWith } as never);
    v.upsert({ ...(noteA as object), doc: { type: "doc", content: [] } } as never);
    check("shared inline image survives removal from A", v.items.some((i) => i.id === fileId));
    v.delete((noteA as {id:string}).id);
    check("shared inline image survives deleting A", v.items.some((i) => i.id === fileId));
    let deleteThrew = false;
    try { v.delete(fileId); } catch { deleteThrew = true; }
    check("deleting in-use inline image refused", deleteThrew && v.items.some((i) => i.id === fileId));
    v.delete((noteB as {id:string}).id);
    check("inline image gone after last referencing note deleted", !v.items.some((i) => i.id === fileId));
  }

  // Item 9: serialize during changePassword must open with old or new.
  {
    const saltBefore = parseVaultFile(c.vault.serialize()).kdf.salt_b64;
    let done9 = false;
    const changing = c.vault
      .changePassword("dummy-password-3", "dummy-password-9")
      .then(() => { done9 = true; });
    // Capture the first serialized state with the new salt: if the
    // wrapped key has not been swapped yet, neither password opens it.
    let midText = c.vault.serialize();
    while (!done9 && parseVaultFile(midText).kdf.salt_b64 === saltBefore) {
      await new Promise((r) => setTimeout(r, 10));
      midText = c.vault.serialize();
    }
    let midOpens = false;
    for (const pw of ["dummy-password-3", "dummy-password-9"]) {
      try {
        await WebVault.unlockPassword(parseVaultFile(midText), pw);
        midOpens = true;
      } catch { /* try next */ }
    }
    await changing;
    check("vault serialized mid-password-change still opens", midOpens);
    let newOpens = false;
    try {
      await WebVault.unlockPassword(parseVaultFile(c.vault.serialize()), "dummy-password-9");
      newOpens = true;
    } catch { /* stays false */ }
    check("new password opens after change", newOpens);
  }

  // Item 13: new locked items require a PIN; legacy secrets without
  // one are not presented as locked.
  {
    const lock = { v: 1 as const, salt: "00", hash: "00", iterations: 1 };
    check("new secret without PIN cannot save", requiresPinForSave({ kind: "secret", pin_lock: null }, false));
    check("new secret with PIN can save", !requiresPinForSave({ kind: "secret", pin_lock: lock }, false));
    check("existing secret without PIN can still save", !requiresPinForSave({ kind: "secret", pin_lock: null }, true));
    check("new note needs no PIN", !requiresPinForSave({ kind: "note", pin_lock: null }, false));
    check("secret without PIN not labelled locked", secretDisplayLabel({ pin_lock: null }) === "secret");
    check("secret with PIN labelled locked item", secretDisplayLabel({ pin_lock: lock }) === "locked item");
  }

  // Item 14: wall-clock auto-lock (sleep must not extend the session).
  check("auto-lock not before idle limit", !shouldAutoLock(1_000, 1_000 + 4 * 60_000, 5 * 60_000));
  check("auto-lock at idle limit", shouldAutoLock(1_000, 1_000 + 5 * 60_000, 5 * 60_000));
  check("auto-lock after long sleep", shouldAutoLock(1_000, 1_000 + 8 * 3600_000, 5 * 60_000));

  // Item 16: weak new passwords rejected; unlock path untouched.
  check("repeated-char password rejected", validateNewPassword("aaaaaaaaaaaa") !== null);
  check("repeated-pattern password rejected", validateNewPassword("abcabcabcabc") !== null);
  check("common password rejected", validateNewPassword("Password123") !== null);
  check("common password with digits rejected", validateNewPassword("qwerty12345") !== null);
  check("short password rejected", validateNewPassword("short") !== null);
  check("strong password accepted", validateNewPassword("dummy-password-1") === null);
  {
    let rejected = false;
    try { await WebVault.create("password123"); } catch { rejected = true; }
    check("create with common password refused", rejected);
  }

  clearInterval(keepAlive);
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}

void main();
