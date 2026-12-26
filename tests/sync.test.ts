// Sync logic tests with an in-memory mock of the GitHub Contents API.
// Run: npm run test:sync  (esbuild bundles to a temp file, node runs it)
// No real token or network is involved.

import {
  AUTO_PUSH_DEBOUNCE_MS,
  SyncScheduler,
  isOtherTabEditing,
  nextBackoffMs,
  tryAcquireLock,
} from "../src/auto-sync";
import {
  GitHubSyncClient,
  clearSyncState,
  GitHubSyncError,
  classifySyncError,
  base64ToText,
  decideSync,
  loadSyncState,
  pullNow,
  recordLocalVaultModified,
  resolveConflictByRecency,
  saveSyncState,
  pushNow,
  sha256Hex,
  syncNow,
  textToBase64,
  type ConflictChoice,
  type SyncDeps,
  type SyncSettings,
  type SyncState,
} from "../src/sync";
import { isDraftDirty, snapshotOfDraft } from "../src/draft-dirty";

// ---- tiny assert harness ---------------------------------------------------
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
async function checkThrows(name: string, fn: () => Promise<unknown>, match: RegExp) {
  try {
    await fn();
    check(name, false);
  } catch (e) {
    check(name, match.test(e instanceof Error ? e.message : String(e)));
  }
}

// ---- localStorage mock ------------------------------------------------------
const store = new Map<string, string>();
(globalThis as Record<string, unknown>).localStorage = {
  getItem: (k: string) => store.get(k) ?? null,
  setItem: (k: string, v: string) => void store.set(k, v),
  removeItem: (k: string) => void store.delete(k),
};

// ---- valid vault text fixture ------------------------------------------------
const b64 = (n: number, fill: number) =>
  Buffer.from(new Uint8Array(n).fill(fill)).toString("base64");
function makeVault(tag: number, wrapTag = 3): string {
  return JSON.stringify({
    magic: "EVAULT",
    version: 2,
    kdf: {
      algorithm: "argon2id",
      m_cost_kib: 65536,
      t_cost: 3,
      p_cost: 1,
      salt_b64: b64(16, tag),
    },
    wrapped_key_password: { nonce_b64: b64(24, 1), ciphertext_b64: b64(48, 2) },
    wrapped_key_recovery: { nonce_b64: b64(24, wrapTag), ciphertext_b64: b64(48, wrapTag + 1) },
    records: [],
    blobs: [],
  });
}

// ---- mock GitHub --------------------------------------------------------------
interface MockRepo {
  isPrivate: boolean;
  file: { text: string; sha: string } | null;
  counter: number;
  failStatus: number | null;
  /** Committer date of the latest commit touching the vault file. */
  commitDate?: string | null;
  /** Full commit message of that commit (may carry an edit timestamp). */
  commitMessage?: string;
  /** Previous remote texts, simulating repo commit history. */
  history?: string[];
  /** Simulate GitHub omitting inline content above ~1 MB. */
  omitInlineContent?: boolean;
}
function mockFetch(repo: MockRepo): typeof fetch {
  return (async (url: string, init: RequestInit = {}) => {
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json" },
      });
    if (repo.failStatus) return json(repo.failStatus, { message: "mock failure" });
    const u = new URL(url);
    if (u.pathname === "/repos/vaultuser/VaultSyncRepo" && init.method === "GET") {
      return json(200, { private: repo.isPrivate, default_branch: "main" });
    }
    if (u.pathname === "/repos/vaultuser/VaultSyncRepo/commits" && init.method === "GET") {
      if (!repo.file || repo.commitDate === null) return json(200, []);
      return json(200, [
        {
          commit: {
            message: repo.commitMessage ?? "MyVault sync",
            committer: { date: repo.commitDate ?? new Date().toISOString() },
            author: { date: repo.commitDate ?? new Date().toISOString() },
          },
        },
      ]);
    }
    if (u.pathname.startsWith("/repos/vaultuser/VaultSyncRepo/git/blobs/")) {
      if (!repo.file) return json(404, { message: "Not Found" });
      return json(200, {
        sha: repo.file.sha,
        size: new TextEncoder().encode(repo.file.text).length,
        encoding: "base64",
        content: textToBase64(repo.file.text),
      });
    }
    if (u.pathname === "/repos/vaultuser/VaultSyncRepo/contents/vault.evault.json") {
      if (init.method === "GET") {
        if (!repo.file) return json(404, { message: "Not Found" });
        if (repo.omitInlineContent)
          return json(200, {
            type: "file",
            sha: repo.file.sha,
            size: new TextEncoder().encode(repo.file.text).length,
            encoding: "none",
            content: "",
          });
        return json(200, {
          type: "file",
          sha: repo.file.sha,
          size: new TextEncoder().encode(repo.file.text).length,
          encoding: "base64",
          content: textToBase64(repo.file.text),
        });
      }
      if (init.method === "PUT") {
        const body = JSON.parse(String(init.body)) as {
          content: string;
          sha?: string;
          message?: string;
        };
        if (repo.file && body.sha !== repo.file.sha)
          return json(409, { message: "conflict" });
        if (repo.file) (repo.history ??= []).push(repo.file.text);
        repo.counter++;
        repo.file = {
          text: base64ToText(body.content),
          sha: `sha-${repo.counter}`,
        };
        repo.commitMessage = body.message ?? "MyVault sync";
        repo.commitDate = new Date().toISOString();
        return json(repo.counter === 1 ? 201 : 200, {
          content: { sha: repo.file.sha },
          commit: { committer: { date: repo.commitDate } },
        });
      }
    }
    return json(404, { message: "Not Found" });
  }) as typeof fetch;
}

const settings: SyncSettings = {
  owner: "vaultuser",
  repo: "VaultSyncRepo",
  branch: "main",
  path: "vault.evault.json",
  rememberToken: false,
  autoSync: true,
  // Existing conflict tests exercise ask mode; recent-wins tests opt in.
  conflictMode: "ask",
};

function makeDeps(
  repo: MockRepo,
  local: { text: string | null; backup?: string | null },
  choices: {
    conflict?: ConflictChoice;
    confirm?: boolean;
    conflictMode?: "recent" | "ask";
    onConflictCalled?: (reason?: { noBaseline: boolean; recoveryWrapDiffers: boolean; message: string }) => void;
    confirmCalled?: () => void;
    beforeReplaceLocal?: () => Promise<boolean>;
    confirmForce?: boolean;
  } = {},
): SyncDeps & { downloaded: string[] } {
  const downloaded: string[] = [];
  const depsSettings: SyncSettings = {
    ...settings,
    conflictMode: choices.conflictMode ?? settings.conflictMode,
  };
  return {
    client: new GitHubSyncClient(depsSettings, "test-token", mockFetch(repo)),
    settings: depsSettings,
    getLocalVaultText: async () => local.text,
    replaceLocalVaultText: async (text) => {
      // Simulate backend.replaceVaultText keeping the previous vault.
      local.backup = local.text;
      local.text = text;
    },
    downloadRemoteBackup: async (text) => {
      downloaded.push(text);
    },
    confirmPullOverwrite: async () => {
      choices.confirmCalled?.();
      return choices.confirm ?? true;
    },
    confirmForcePush: async () => {
      choices.confirmCalled?.();
      return choices.confirmForce ?? choices.confirm ?? true;
    },
    confirmLargePush: async () => true,
    onConflict: async (reason) => {
      choices.onConflictCalled?.(reason);
      return choices.conflict ?? "cancel";
    },
    beforeReplaceLocal: choices.beforeReplaceLocal,
    downloaded,
  };
}

async function main() {
  // base64 helpers: unicode + large
  const big = "héllo 🔐 ".repeat(50_000);
  check("base64 roundtrip large unicode", base64ToText(textToBase64(big)) === big);
  check(
    "base64 tolerates GitHub newlines",
    base64ToText(textToBase64("abc").replace(/(.{2})/g, "$1\n")) === "abc",
  );

  // vault over ~1 MB: Contents API omits inline content, Blob API serves it
  {
    const largeText = makeVault(9) + " ".repeat(1_151_500);
    const largeRepo: MockRepo = {
      isPrivate: true,
      file: { text: largeText, sha: "sha-large" },
      counter: 0,
      failStatus: null,
      omitInlineContent: true,
    };
    const client = new GitHubSyncClient(settings, "test-token", mockFetch(largeRepo));
    const remote = await client.getRemoteFile(true);
    check(
      "large remote vault downloads via Blob API",
      remote?.text === largeText && remote.size > 1_048_576,
    );
  }

  // decideSync matrix
  const state: SyncState = {
    target: "vaultuser/VaultSyncRepo@main:vault.evault.json",
    remoteSha: "sha-1",
    localHash: "h1",
    lastSyncAt: 0,
    lastAction: "pushed",
  };
  check("decide: nothing", decideSync({ localHash: null, remoteSha: null, remoteHash: null, state: null }) === "nothing-to-sync");
  check("decide: first push", decideSync({ localHash: "h1", remoteSha: null, remoteHash: null, state: null }) === "push");
  check("decide: bootstrap pull", decideSync({ localHash: null, remoteSha: "s", remoteHash: null, state: null }) === "pull");
  check("decide: identical", decideSync({ localHash: "h1", remoteSha: "s", remoteHash: "h1", state: null }) === "up-to-date");
  check("decide: no baseline differs", decideSync({ localHash: "h1", remoteSha: "s", remoteHash: "h2", state: null }) === "conflict");
  check("decide: unchanged", decideSync({ localHash: "h1", remoteSha: "sha-1", remoteHash: null, state }) === "up-to-date");
  check("decide: local changed", decideSync({ localHash: "h2", remoteSha: "sha-1", remoteHash: null, state }) === "push");
  check("decide: remote changed", decideSync({ localHash: "h1", remoteSha: "sha-2", remoteHash: null, state }) === "pull");
  check("decide: both changed", decideSync({ localHash: "h2", remoteSha: "sha-2", remoteHash: "h3", state }) === "conflict");

  // first push -> up-to-date -> local change pushes
  store.clear();
  const repo: MockRepo = { isPrivate: true, file: null, counter: 0, failStatus: null };
  const local = { text: makeVault(1) as string | null };
  let outcome = await syncNow(makeDeps(repo, local));
  check("first sync pushes", outcome.action === "pushed" && repo.file?.text === local.text);
  outcome = await syncNow(makeDeps(repo, local));
  check("second sync up-to-date", outcome.action === "up-to-date");
  local.text = makeVault(2);
  outcome = await syncNow(makeDeps(repo, local));
  check("local change pushes", outcome.action === "pushed" && repo.file?.text === makeVault(2));

  // remote change pulls (baseline known)
  repo.file = { text: makeVault(3), sha: "sha-remote" };
  outcome = await syncNow(makeDeps(repo, local));
  check("remote change pulls", outcome.action === "pulled" && local.text === makeVault(3) && outcome.replacedLocal);

  // Item 6: editing starts / local changes while pull is in flight ->
  // recheck immediately before replacing; nothing is overwritten.
  repo.file = { text: makeVault(6), sha: "sha-remote-6" };
  outcome = await syncNow(makeDeps(repo, local, {
    beforeReplaceLocal: async () => false,
  }));
  check("pull deferred when editing began", outcome.action === "deferred" && local.text === makeVault(3));
  outcome = await syncNow(makeDeps(repo, local, {
    confirmCalled: () => { local.text = makeVault(7); },
  }));
  check("pull aborted when local changed mid-sync", outcome.action === "deferred" && local.text === makeVault(7));
  local.text = makeVault(3);

  // both changed -> conflict cancel overwrites nothing
  local.text = makeVault(4);
  repo.file = { text: makeVault(5), sha: "sha-remote-2" };
  outcome = await syncNow(makeDeps(repo, local, { conflict: "cancel" }));
  check("conflict cancel keeps both", outcome.action === "cancelled" && local.text === makeVault(4) && repo.file.text === makeVault(5));

  // conflict download-remote
  const depsDl = makeDeps(repo, local, { conflict: "download-remote" });
  outcome = await syncNow(depsDl);
  check("conflict download remote", outcome.action === "downloaded-remote" && depsDl.downloaded[0] === makeVault(5) && local.text === makeVault(4));

  // conflict keep-mine (confirmed)
  outcome = await syncNow(makeDeps(repo, local, { conflict: "keep-mine", confirm: true }));
  check("conflict keep mine pushes", outcome.action === "pushed" && repo.file.text === makeVault(4));

  // Item 10: explicit keep-mine is the confirmation (auto-sync's
  // confirmForcePush returns false and must not cancel it).
  local.text = makeVault(41);
  repo.file = { text: makeVault(42), sha: "sha-remote-42" };
  outcome = await syncNow(makeDeps(repo, local, { conflict: "keep-mine", confirmForce: false }));
  check("keep-mine pushes despite confirmForcePush false", outcome.action === "pushed" && repo.file.text === makeVault(41));

  // Item 10: remote changes again during the dialog -> ask again.
  local.text = makeVault(43);
  repo.file = { text: makeVault(44), sha: "sha-remote-44" };
  let conflictAsks = 0;
  outcome = await syncNow(makeDeps(repo, local, {
    conflict: "keep-mine",
    confirmForce: false,
    onConflictCalled: () => {
      conflictAsks++;
      if (conflictAsks === 1) repo.file = { text: makeVault(45), sha: "sha-remote-45" };
    },
  }));
  check("remote changed during dialog asks again", conflictAsks === 2 && outcome.action === "pushed" && repo.file.text === makeVault(43));

  // conflict use-remote
  local.text = makeVault(6);
  repo.file = { text: makeVault(7), sha: "sha-remote-3" };
  outcome = await syncNow(makeDeps(repo, local, { conflict: "use-remote", confirm: true }));
  check("conflict use remote pulls", outcome.action === "pulled" && local.text === makeVault(7));

  // bootstrap: no local vault, pull without overwrite confirmation needed
  store.clear();
  const fresh = { text: null as string | null };
  outcome = await pullNow(makeDeps(repo, fresh, { confirm: false }));
  check("bootstrap pull", outcome.action === "pulled" && fresh.text === makeVault(7));

  // explicit push refuses silent overwrite when confirm denied
  // (no sync baseline on this device, remote already exists)
  store.clear();
  const other = { text: makeVault(8) as string | null };
  outcome = await pushNow(makeDeps(repo, other, { confirm: false }));
  check("push overwrite denied", outcome.action === "cancelled" && repo.file.text === makeVault(7));

  // public repo refused
  const pubRepo: MockRepo = { isPrivate: false, file: null, counter: 0, failStatus: null };
  await checkThrows("public repo refused", () => syncNow(makeDeps(pubRepo, other)), /public/);

  // 401 message
  const badRepo: MockRepo = { isPrivate: true, file: null, counter: 0, failStatus: 401 };
  await checkThrows("401 explained", () => syncNow(makeDeps(badRepo, other)), /401/);

  // invalid remote vault rejected, local untouched
  const corruptRepo: MockRepo = {
    isPrivate: true,
    file: { text: "not a vault", sha: "sha-x" },
    counter: 1,
    failStatus: null,
  };
  const keepLocal = { text: makeVault(9) as string | null };
  await checkThrows("corrupt remote rejected", () => pullNow(makeDeps(corruptRepo, keepLocal)), /not a valid/);
  check("corrupt remote left local intact", keepLocal.text === makeVault(9));

  // regression: default fetch must keep its global receiver.
  // Browsers/webviews throw "Illegal invocation" when window.fetch is
  // stored unbound and called as a method; simulate that here.
  const realFetch = globalThis.fetch;
  const repo2: MockRepo = { isPrivate: true, file: null, counter: 0, failStatus: null };
  const inner = mockFetch(repo2);
  globalThis.fetch = function (this: unknown, ...args: Parameters<typeof fetch>) {
    if (this !== globalThis)
      throw new TypeError(
        "Failed to execute 'fetch' on 'Window': Illegal invocation",
      );
    return inner(...args);
  } as typeof fetch;
  try {
    const client = new GitHubSyncClient(
      { ...settings },
      "test-token",
    );
    const info = await client.checkRepo();
    check("default fetch keeps global receiver", info.private === true);
  } finally {
    globalThis.fetch = realFetch;
  }

  // non-network fetch errors are not mislabeled as connection failures
  const illegalClient = new GitHubSyncClient(
    { ...settings },
    "test-token",
    (() => {
      throw new TypeError("Illegal invocation");
    }) as typeof fetch,
  );
  await checkThrows(
    "illegal invocation not mislabeled",
    () => illegalClient.checkRepo(),
    /before reaching GitHub.*Illegal invocation/,
  );


  // ---- auto-sync: scheduler debounce/coalescing/concurrency --------------
  {
    const timers = new Map<number, () => void>();
    let nextId = 1;
    const fakeTimers = {
      setTimeout: (fn: () => void) => {
        const id = nextId++;
        timers.set(id, fn);
        return id;
      },
      clearTimeout: (h: unknown) => void timers.delete(h as number),
    };
    const flushTimers = () => {
      const fns = [...timers.values()];
      timers.clear();
      fns.forEach((f) => f());
    };
    const tick = () => new Promise((r) => setTimeout(r, 0));

    const runs: string[] = [];
    const sched = new SyncScheduler(async (reason) => {
      runs.push(reason);
    }, fakeTimers);
    sched.schedule("change", 4000);
    sched.schedule("change", 4000);
    sched.schedule("change", 4000);
    check("debounce coalesces rapid edits", timers.size === 1 && runs.length === 0);
    flushTimers();
    await tick();
    check("debounced run fires once", runs.length === 1 && runs[0] === "change");

    // concurrent triggers queue exactly one follow-up
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const runs2: string[] = [];
    let first = true;
    const sched2 = new SyncScheduler(async (reason) => {
      runs2.push(reason);
      if (first) {
        first = false;
        await gate;
      }
    }, fakeTimers);
    const p1 = sched2.trigger("change");
    void sched2.trigger("periodic");
    void sched2.trigger("focus");
    void sched2.trigger("change");
    check("no concurrent run while busy", runs2.length === 1);
    release();
    await p1;
    await tick();
    check("queued triggers coalesce to one follow-up", runs2.length === 2);

    // manual runExclusive waits for auto run
    let release2!: () => void;
    const gate2 = new Promise<void>((r) => (release2 = r));
    const order: string[] = [];
    const sched3 = new SyncScheduler(async () => {
      order.push("auto-start");
      await gate2;
      order.push("auto-end");
    }, fakeTimers);
    void sched3.trigger("change");
    const manual = sched3.runExclusive(async () => {
      order.push("manual");
      return 42;
    });
    await tick();
    check("manual waits for auto", order.join() === "auto-start");
    release2();
    check("manual runs after auto", (await manual) === 42 && order.join() === "auto-start,auto-end,manual");

    // near-immediate sync: 1s debounce, flush trigger pre-empts it
    check("auto-push debounce is ~1s", AUTO_PUSH_DEBOUNCE_MS === 1000);
    const runs4: string[] = [];
    const sched4 = new SyncScheduler(async (reason) => {
      runs4.push(reason);
    }, fakeTimers);
    sched4.schedule("change", AUTO_PUSH_DEBOUNCE_MS);
    check("flush waits for debounce timer", timers.size === 1 && runs4.length === 0);
    await sched4.trigger("flush-editor-close");
    check("flush runs immediately, cancelling debounce",
      runs4.length === 1 && runs4[0] === "flush-editor-close" && timers.size === 0);
    flushTimers();
    await tick();
    check("cancelled debounce does not run again", runs4.length === 1);
  }

  // ---- auto-sync: backoff, tab lock, error classification -----------------
  check("backoff grows and caps",
    nextBackoffMs(0) === 30_000 && nextBackoffMs(1) === 60_000 &&
    nextBackoffMs(3) === 240_000 && nextBackoffMs(20) === 15 * 60_000);
  check("tab lock free", tryAcquireLock(null, "a", 1000)?.owner === "a");
  check("tab lock held by other", tryAcquireLock({ owner: "b", expiresAt: 5000 }, "a", 1000) === null);
  check("tab lock expired can be taken", tryAcquireLock({ owner: "b", expiresAt: 500 }, "a", 1000)?.owner === "a");
  check("tab lock own renews", tryAcquireLock({ owner: "a", expiresAt: 5000 }, "a", 1000)?.expiresAt === 1000 + 45_000);
  check("other tab editing defers pull",
    isOtherTabEditing({ owner: "b", expiresAt: 5000 }, "a", 1000) &&
    !isOtherTabEditing({ owner: "a", expiresAt: 5000 }, "a", 1000) &&
    !isOtherTabEditing({ owner: "b", expiresAt: 500 }, "a", 1000) &&
    !isOtherTabEditing(null, "a", 1000));
  check("classify auth", classifySyncError(new GitHubSyncError("x", "auth", 401)) === "auth");
  check("classify rate-limit", classifySyncError(new GitHubSyncError("x", "rate-limit", 403)) === "rate-limit");
  check("classify network", classifySyncError(new TypeError("Failed to fetch")) === "network");

  // ---- auto-sync restrictions: no push while locked, no pull while editing
  {
    store.clear();
    const repoA: MockRepo = { isPrivate: true, file: null, counter: 0, failStatus: null };
    const localA = { text: makeVault(11) as string | null };
    outcome = await syncNow(makeDeps(repoA, localA));
    check("auto setup push", outcome.action === "pushed");
    localA.text = makeVault(12);
    const lockedDeps = makeDeps(repoA, localA);
    lockedDeps.auto = { allowPush: false, allowPull: true };
    outcome = await syncNow(lockedDeps);
    check("auto-push deferred while locked",
      outcome.action === "deferred" && repoA.file?.text === makeVault(11));
    outcome = await syncNow(makeDeps(repoA, localA));
    check("push proceeds after unlock", outcome.action === "pushed" && repoA.file?.text === makeVault(12));
    repoA.file = { text: makeVault(13), sha: "sha-auto-remote" };
    const editingDeps = makeDeps(repoA, localA);
    editingDeps.auto = { allowPush: true, allowPull: false };
    outcome = await syncNow(editingDeps);
    check("auto-pull deferred while editing",
      outcome.action === "deferred" && localA.text === makeVault(12));
    const pullDeps = makeDeps(repoA, localA);
    pullDeps.auto = { allowPush: true, allowPull: true };
    outcome = await syncNow(pullDeps);
    check("auto-pull proceeds when safe",
      outcome.action === "pulled" && localA.text === makeVault(13) && outcome.replacedLocal);
  }


  // ---- most-recent-wins conflict resolution -------------------------------
  check("recency: local newer", resolveConflictByRecency(200_000, 100_000) === "local");
  check("recency: remote newer", resolveConflictByRecency(100_000, 200_000) === "remote");
  check("recency: within 60s asks", resolveConflictByRecency(130_000, 100_000) === null);
  check("recency: exactly 60s asks", resolveConflictByRecency(160_000, 100_000) === null);
  check("recency: missing local asks", resolveConflictByRecency(null, 100_000) === null);
  check("recency: missing remote asks", resolveConflictByRecency(100_000, null) === null);
  check("recency: invalid asks", resolveConflictByRecency(NaN, 100_000) === null);

  // Establish a baseline, then change both sides with known timestamps.
  async function conflictScenario(opts: {
    localAt: number | null;
    remoteAt: number | null;
    remoteViaMessage?: boolean;
    conflictMode?: "recent" | "ask";
    tag: number;
  }) {
    store.clear();
    const base = Date.now() - 10 * 60_000;
    const repoR: MockRepo = { isPrivate: true, file: null, counter: 0, failStatus: null, history: [] };
    const localR: { text: string | null; backup?: string | null } = { text: makeVault(opts.tag) };
    await syncNow(makeDeps(repoR, localR));
    const baseline = loadSyncState(settings)!;
    saveSyncState({ ...baseline, lastSyncAt: base });
    // Both sides change since baseline.
    localR.text = makeVault(opts.tag + 1);
    repoR.file = { text: makeVault(opts.tag + 2), sha: `sha-conflict-${opts.tag}` };
    if (opts.localAt !== null) recordLocalVaultModified(base + opts.localAt);
    if (opts.remoteAt === null) {
      repoR.commitDate = null;
      repoR.commitMessage = "MyVault sync";
    } else if (opts.remoteViaMessage) {
      // Edit time in commit message wins over an older committer date.
      repoR.commitMessage = `MyVault sync ${new Date(base + opts.remoteAt).toISOString()}`;
      repoR.commitDate = new Date(base + 60_000).toISOString();
    } else {
      repoR.commitMessage = "MyVault sync";
      repoR.commitDate = new Date(base + opts.remoteAt).toISOString();
    }
    let conflictCalls = 0;
    let confirmCalls = 0;
    const deps = makeDeps(repoR, localR, {
      conflict: "cancel",
      conflictMode: opts.conflictMode ?? "recent",
      onConflictCalled: () => conflictCalls++,
      confirmCalled: () => confirmCalls++,
    });
    return { repoR, localR, deps, base, calls: () => ({ conflictCalls, confirmCalls }) };
  }

  {
    // Local edited 5m after baseline, remote 2m after: local wins silently.
    const sc = await conflictScenario({ localAt: 5 * 60_000, remoteAt: 2 * 60_000, tag: 20 });
    outcome = await syncNow(sc.deps);
    check("recent-wins: local newer pushes",
      outcome.action === "pushed" && sc.repoR.file?.text === makeVault(21));
    check("recent-wins: local win asks nothing",
      sc.calls().conflictCalls === 0 && sc.calls().confirmCalls === 0);
    check("recent-wins: losing remote kept in history",
      sc.repoR.history?.includes(makeVault(22)) === true);
    check("recent-wins: resolution recorded in state",
      loadSyncState(settings)?.lastResolution?.winner === "local" &&
      outcome.resolution?.winner === "local");
    check("recent-wins: push commit carries edit time",
      sc.repoR.commitMessage === `MyVault sync ${new Date(sc.base + 5 * 60_000).toISOString()}`);
  }
  {
    // Remote edited later (via commit-message time): remote wins, local
    // losing version kept as previous-vault backup, no prompts.
    const sc = await conflictScenario({ localAt: 2 * 60_000, remoteAt: 5 * 60_000, remoteViaMessage: true, tag: 30 });
    outcome = await syncNow(sc.deps);
    check("recent-wins: remote newer pulls",
      outcome.action === "pulled" && sc.localR.text === makeVault(32) && outcome.replacedLocal);
    check("recent-wins: remote win asks nothing",
      sc.calls().conflictCalls === 0 && sc.calls().confirmCalls === 0);
    check("recent-wins: losing local kept as backup",
      sc.localR.backup === makeVault(31));
    check("recent-wins: remote resolution recorded",
      loadSyncState(settings)?.lastResolution?.winner === "remote" &&
      outcome.resolution?.winner === "remote");
  }
  {
    // 30s apart: too close to call, falls back to asking.
    const sc = await conflictScenario({ localAt: 150_000, remoteAt: 120_000, tag: 40 });
    outcome = await syncNow(sc.deps);
    check("recent-wins: near-equal falls back to ask",
      outcome.action === "cancelled" && sc.calls().conflictCalls === 1 &&
      sc.localR.text === makeVault(41) && sc.repoR.file?.text === makeVault(42));
  }
  {
    // No local timestamp recorded: falls back to asking.
    const sc = await conflictScenario({ localAt: null, remoteAt: 2 * 60_000, tag: 50 });
    outcome = await syncNow(sc.deps);
    check("recent-wins: missing local time falls back to ask",
      outcome.action === "cancelled" && sc.calls().conflictCalls === 1);
  }
  {
    // No remote commit time: falls back to asking.
    const sc = await conflictScenario({ localAt: 5 * 60_000, remoteAt: null, tag: 60 });
    outcome = await syncNow(sc.deps);
    check("recent-wins: missing remote time falls back to ask",
      outcome.action === "cancelled" && sc.calls().conflictCalls === 1);
  }
  {
    // Ask mode: even a clearly newer local version prompts.
    const sc = await conflictScenario({ localAt: 5 * 60_000, remoteAt: 2 * 60_000, conflictMode: "ask", tag: 70 });
    outcome = await syncNow(sc.deps);
    check("ask mode unchanged: modal shown",
      outcome.action === "cancelled" && sc.calls().conflictCalls === 1 &&
      sc.repoR.file?.text === makeVault(72));
  }
  {
    // Auto restrictions still defer resolution until safe.
    const sc = await conflictScenario({ localAt: 2 * 60_000, remoteAt: 5 * 60_000, tag: 80 });
    sc.deps.auto = { allowPush: true, allowPull: false };
    outcome = await syncNow(sc.deps);
    check("recent-wins: remote win deferred while editing",
      outcome.action === "deferred" && sc.localR.text === makeVault(81));
    const sc2 = await conflictScenario({ localAt: 5 * 60_000, remoteAt: 2 * 60_000, tag: 90 });
    sc2.deps.auto = { allowPush: false, allowPull: true };
    outcome = await syncNow(sc2.deps);
    check("recent-wins: local win deferred while locked",
      outcome.action === "deferred" && sc2.repoR.file?.text === makeVault(92));
  }

  // ---- item 3: no baseline / recovery-wrap change always asks ----------
  {
    // New device, brand-new empty vault, real vault already on GitHub.
    // Local timestamp is newest, but recency must NOT resolve this.
    store.clear();
    const repoN: MockRepo = {
      isPrivate: true,
      file: { text: makeVault(101), sha: "sha-real" },
      counter: 0, failStatus: null, history: [],
      commitDate: new Date(Date.now() - 60 * 60_000).toISOString(),
      commitMessage: "MyVault sync",
    };
    const localN = { text: makeVault(102) as string | null };
    recordLocalVaultModified(Date.now());
    let reason: { noBaseline: boolean; recoveryWrapDiffers: boolean; message: string } | undefined;
    let conflictCalls = 0;
    outcome = await syncNow(makeDeps(repoN, localN, {
      conflict: "cancel", conflictMode: "recent",
      onConflictCalled: (r) => { conflictCalls++; reason = r; },
    }));
    check("no-baseline: asks instead of recency push",
      outcome.action === "cancelled" && conflictCalls === 1);
    check("no-baseline: remote unchanged until user chooses",
      repoN.file?.text === makeVault(101) && localN.text === makeVault(102));
    check("no-baseline: dialog reason says no sync history",
      reason?.noBaseline === true && /no sync history/i.test(reason.message));

    // Same via auto-sync deps (save-settings path triggers auto check).
    const autoDeps = makeDeps(repoN, localN, {
      conflict: "cancel", conflictMode: "recent",
      onConflictCalled: () => conflictCalls++,
    });
    autoDeps.auto = { allowPush: true, allowPull: true };
    outcome = await syncNow(autoDeps);
    check("no-baseline auto-sync: asks, remote unchanged",
      outcome.action === "cancelled" && conflictCalls === 2 &&
      repoN.file?.text === makeVault(101));
  }
  {
    // Baseline exists, both changed, local newer — but recovery wrap
    // differs (e.g. regenerated on the other device): must ask.
    const sc = await conflictScenario({ localAt: 5 * 60_000, remoteAt: 2 * 60_000, tag: 110 });
    sc.localR.text = makeVault(111, 40);
    sc.repoR.file = { text: makeVault(112, 50), sha: "sha-wrap-diff" };
    let reason: { recoveryWrapDiffers: boolean; message: string } | undefined;
    const deps = makeDeps(sc.repoR, sc.localR, {
      conflict: "cancel", conflictMode: "recent",
      onConflictCalled: (r) => { reason = r; },
    });
    outcome = await syncNow(deps);
    check("recovery-wrap differs: asks instead of recency",
      outcome.action === "cancelled" && sc.repoR.file?.text === makeVault(112, 50));
    check("recovery-wrap differs: dialog says recovery key changed",
      reason?.recoveryWrapDiffers === true && /recovery key/i.test(reason.message));
  }
  {
    // Baseline exists, only local changed (regenerated recovery key on
    // this device): pushing would kill the old key on GitHub — ask first.
    store.clear();
    const repoW: MockRepo = { isPrivate: true, file: null, counter: 0, failStatus: null, history: [] };
    const localW = { text: makeVault(120) as string | null };
    await syncNow(makeDeps(repoW, localW));
    localW.text = makeVault(121, 60);
    recordLocalVaultModified(Date.now());
    let conflictCalls = 0;
    outcome = await syncNow(makeDeps(repoW, localW, {
      conflict: "cancel", conflictMode: "recent",
      onConflictCalled: () => conflictCalls++,
    }));
    check("local-only recovery-wrap change: asks before push",
      outcome.action === "cancelled" && conflictCalls === 1 &&
      repoW.file?.text === makeVault(120));
  }

  // ---- save-only editing: dirty logic ----------------------------------
  {
    const saved = { kind: "note", id: "1", title: "T", body_text: "a", tags: [], updated_at: 100, attachment_ids: ["x"] };
    const snap = snapshotOfDraft(saved);
    check("save-only: unchanged draft is clean", !isDraftDirty({ ...saved }, snap));
    check("save-only: typing makes draft dirty (no save/sync until Save)",
      isDraftDirty({ ...saved, body_text: "ab" }, snap));
    check("save-only: title edit is dirty", isDraftDirty({ ...saved, title: "T2" }, snap));
    check("save-only: tag edit is dirty", isDraftDirty({ ...saved, tags: ["n"] }, snap));
    check("save-only: updated_at/attachments alone are not dirty",
      !isDraftDirty({ ...saved, updated_at: 999, attachment_ids: [] }, snap));
    check("save-only: no draft is not dirty", !isDraftDirty(null, snap));
    // Save path: notify + flush runs immediately, not after debounce.
    let runs = 0;
    const sched = new SyncScheduler(async () => { runs++; }, {
      setTimeout: (fn, ms) => setTimeout(fn, ms),
      clearTimeout: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
    });
    sched.schedule("change", AUTO_PUSH_DEBOUNCE_MS);
    await sched.trigger("flush-save");
    check("save-only: Save flush syncs immediately", runs === 1);
  }

  // hash sanity
  check("sha256 hex length", (await sha256Hex("x")).length === 64);

    // Item 11: clearing baseline (after import) forces ask next sync.
  clearSyncState();
  check("clearSyncState drops baseline", loadSyncState(settings) === null);

console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}

void main();
