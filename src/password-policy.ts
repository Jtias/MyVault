/** New-password policy, applied only when creating a vault or changing
 *  the master password. Unlocking is never gated by this, so existing
 *  passwords keep working. Mirrored in crates/vault-core. */

const COMMON = new Set([
  "password", "passw0rd", "qwerty", "letmein", "welcome", "admin",
  "iloveyou", "monkey", "dragon", "football", "baseball", "sunshine",
  "princess", "superman", "trustno1", "starwars", "whatever", "freedom",
  "computer", "internet", "samsung", "killer", "hunter", "charlie",
  "jordan", "michael", "shadow", "master", "secret", "vault",
  "myvault", "changeme", "default", "login", "abc123", "123456",
  "123456789", "12345678", "1234567", "111111", "000000", "654321",
]);

/** Returns an error message, or null when the password is acceptable. */
export function validateNewPassword(password: string): string | null {
  const chars = [...password];
  if (chars.length < 10)
    return "Use a master password of at least 10 characters.";
  // One repeated character, or a short unit repeated ("abcabcabcabc").
  for (let unit = 1; unit <= 4; unit++) {
    if (chars.length < unit * 3) continue;
    const head = chars.slice(0, unit).join("");
    if (chars.every((c, i) => c === head[i % unit]))
      return "That password is just a repeated pattern. Choose something less predictable.";
  }
  const lowered = password.toLowerCase();
  const stripped = lowered.replace(/[\d\W_]+$/u, "");
  if (COMMON.has(lowered) || COMMON.has(stripped))
    return "That password is too common. Choose something less predictable.";
  return null;
}
