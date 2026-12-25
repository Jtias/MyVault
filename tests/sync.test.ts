// Sync logic tests with an in-memory mock of the GitHub Contents API.
// Run: npm run test:sync  (esbuild bundles to a temp file, node runs it)
// No real token or network is involved.

import {
  GitHubSyncClient,
  base64ToText,
  decideSync,
  pullNow,
  pushNow,
  sha256Hex,
  syncNow,
  textToBase64,
  type ConflictChoice,
  type SyncDeps,
  type SyncSettings,
  type SyncState,
} from "../src/sync";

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
function makeVault(tag: number): string {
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
    wrapped_key_recovery: { nonce_b64: b64(24, 3), ciphertext_b64: b64(48, 4) },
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
    if (u.pathname === "/repos/Jtias/MyVaultSync" && init.method === "GET") {
      return json(200, { private: repo.isPrivate, default_branch: "main" });
    }
    if (u.pathname === "/repos/Jtias/MyVaultSync/contents/vault.evault.json") {
      if (init.method === "GET") {
        if (!repo.file) return json(404, { message: "Not Found" });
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
        };
        if (repo.file && body.sha !== repo.file.sha)
          return json(409, { message: "conflict" });
        repo.counter++;
        repo.file = {
          text: base64ToText(body.content),
          sha: `sha-${repo.counter}`,
        };
        return json(repo.counter === 1 ? 201 : 200, {
          content: { sha: repo.file.sha },
        });
      }
    }
    return json(404, { message: "Not Found" });
  }) as typeof fetch;
}

const settings: SyncSettings = {
  owner: "Jtias",
  repo: "MyVaultSync",
  branch: "main",
  path: "vault.evault.json",
  rememberToken: false,
};

function makeDeps(
  repo: MockRepo,
  local: { text: string | null },
  choices: { conflict?: ConflictChoice; confirm?: boolean } = {},
): SyncDeps & { downloaded: string[] } {
  const downloaded: string[] = [];
  return {
    client: new GitHubSyncClient(settings, "test-token", mockFetch(repo)),
    settings,
    getLocalVaultText: async () => local.text,
    replaceLocalVaultText: async (text) => {
      local.text = text;
    },
    downloadRemoteBackup: async (text) => {
      downloaded.push(text);
    },
    confirmPullOverwrite: async () => choices.confirm ?? true,
    confirmForcePush: async () => choices.confirm ?? true,
    confirmLargePush: async () => true,
    onConflict: async () => choices.conflict ?? "cancel",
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

  // decideSync matrix
  const state: SyncState = {
    target: "Jtias/MyVaultSync@main:vault.evault.json",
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
      { owner: "Jtias", repo: "MyVaultSync", branch: "main", path: "vault.evault.json" },
      "test-token",
    );
    const info = await client.checkRepo();
    check("default fetch keeps global receiver", info.private === true);
  } finally {
    globalThis.fetch = realFetch;
  }

  // non-network fetch errors are not mislabeled as connection failures
  const illegalClient = new GitHubSyncClient(
    { owner: "Jtias", repo: "MyVaultSync", branch: "main", path: "vault.evault.json" },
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

  // hash sanity
  check("sha256 hex length", (await sha256Hex("x")).length === 64);

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}

void main();
