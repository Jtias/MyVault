/** Dirty-checking for save-only editing (unit-tested).
 *  Typing changes only local draft state; a draft is dirty when its
 *  snapshot differs from the last saved snapshot. Nothing saves or
 *  syncs until explicit Save. */
export const snapshotOfDraft = (d: object): string =>
  JSON.stringify({ ...d, updated_at: 0, attachment_ids: [] });

export const isDraftDirty = (
  draft: object | null,
  savedSnapshot: string,
): boolean => !!draft && snapshotOfDraft(draft) !== savedSnapshot;
