/** Per-item 4-digit PIN gate inside the encrypted vault.
 *  Only a salted, iterated SHA-256 hash is stored, inside the item's
 *  encrypted record. This is casual-access protection on an unlocked
 *  screen — the master password remains the encryption lock. */
export interface PinLock {
  v: 1;
  salt: string;
  hash: string;
  iterations: number;
}

const ITERATIONS = 100_000;
const toHex = (b: Uint8Array) =>
  [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h: string) =>
  new Uint8Array(h.match(/.{2}/g)?.map((x) => parseInt(x, 16)) ?? []);

async function hashPin(pin: string, salt: Uint8Array, iterations: number) {
  let data: Uint8Array = new Uint8Array([...salt, ...new TextEncoder().encode(pin)]);
  for (let i = 0; i < iterations; i++) {
    data = new Uint8Array(await crypto.subtle.digest("SHA-256", data as BufferSource));
  }
  return toHex(data);
}

export async function createPinLock(pin: string): Promise<PinLock> {
  if (!/^\d{4}$/.test(pin)) throw new Error("PIN must be exactly 4 digits.");
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return {
    v: 1,
    salt: toHex(salt),
    hash: await hashPin(pin, salt, ITERATIONS),
    iterations: ITERATIONS,
  };
}

export async function verifyPinLock(lock: PinLock, pin: string): Promise<boolean> {
  if (!/^\d{4}$/.test(pin) || lock?.v !== 1) return false;
  const iterations = Math.min(Math.max(lock.iterations || ITERATIONS, 1), 1_000_000);
  const candidate = await hashPin(pin, fromHex(lock.salt), iterations);
  let diff = candidate.length ^ lock.hash.length;
  for (let i = 0; i < Math.min(candidate.length, lock.hash.length); i++)
    diff |= candidate.charCodeAt(i) ^ lock.hash.charCodeAt(i);
  return diff === 0;
}

/** A brand-new secret ("Locked Item") must have a PIN before it can be
 *  saved — cancelling the PIN prompt must not silently create an
 *  unlocked item presented as locked. Existing items (including legacy
 *  secrets created before PINs) may still be saved without one. */
export function requiresPinForSave(
  item: { kind: string; pin_lock?: PinLock | null },
  existsInVault: boolean,
): boolean {
  return item.kind === "secret" && !existsInVault && !item.pin_lock;
}

/** Honest label: a secret is only a "locked item" when it has a PIN. */
export function secretDisplayLabel(item: {
  pin_lock?: PinLock | null;
}): "locked item" | "secret" {
  return item.pin_lock ? "locked item" : "secret";
}
