/** Wall-clock idle check. setTimeout alone is not enough: timers are
 *  throttled in hidden tabs and paused during OS sleep, so a session
 *  could stay unlocked far past the idle limit. Comparing timestamps
 *  on wake/focus/interval closes that gap. */
export function shouldAutoLock(
  lastActivityAt: number,
  now: number,
  idleMs: number,
): boolean {
  return lastActivityAt > 0 && now - lastActivityAt >= idleMs;
}
