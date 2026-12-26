/** Dirty-checking for save-only editing (unit-tested).
 *  Semantic comparison only: editor normalization (TipTap default attrs,
 *  key order, empty-doc vs null, derived plain-text projections, legacy
 *  fields) must never report "Unsaved changes" for an edit the user
 *  did not make. */

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj =>
  !!v && typeof v === "object" && !Array.isArray(v);

/** Legacy plain text -> canonical doc shape (mirrors textToDoc). */
function legacyToCanonical(text: string): unknown {
  const paragraphs = (text ?? "").split(/\n{2,}/);
  return canonicalDoc({
    type: "doc",
    content: paragraphs.map((para) => {
      const content: object[] = [];
      para.split("\n").forEach((line, i) => {
        if (i > 0) content.push({ type: "hardBreak" });
        if (line) content.push({ type: "text", text: line });
      });
      return content.length ? { type: "paragraph", content } : { type: "paragraph" };
    }),
  });
}

const DEFAULT_ATTRS: Record<string, unknown> = {
  textAlign: null,
  align: "center",
  width: null,
  caption: "",
  layout: "block",
  x: null,
  y: null,
  level: null,
  checked: false,
  colspan: 1,
  rowspan: 1,
  colwidth: null,
};

function canonicalValue(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonicalValue);
  if (!isObj(v)) return v;
  const out: Obj = {};
  for (const key of Object.keys(v).sort()) {
    if (key === "attrs" && isObj(v[key])) {
      const attrs: Obj = {};
      for (const ak of Object.keys(v[key] as Obj).sort()) {
        const av = (v[key] as Obj)[ak];
        if (av === null || av === undefined) continue;
        if (ak in DEFAULT_ATTRS && av === DEFAULT_ATTRS[ak]) continue;
        attrs[ak] = canonicalValue(av);
      }
      if (Object.keys(attrs).length) out[key] = attrs;
    } else if (key === "content" && Array.isArray(v[key])) {
      const content = (v[key] as unknown[]).map(canonicalValue);
      if (content.length) out[key] = content;
    } else {
      out[key] = canonicalValue(v[key]);
    }
  }
  return out;
}

const isEmptyParagraph = (n: unknown): boolean =>
  isObj(n) && n.type === "paragraph" && !("content" in n);

/** Canonical doc: null when effectively empty. */
export function canonicalDoc(doc: unknown): unknown {
  if (!isObj(doc)) return null;
  const canon = canonicalValue(doc) as Obj;
  let content = Array.isArray(canon.content) ? [...canon.content] : [];
  while (content.length && isEmptyParagraph(content[content.length - 1]))
    content.pop();
  if (!content.length) return null;
  return { ...canon, content };
}

export function snapshotOfDraft(d: object): string {
  const item = d as Obj;
  const semantic: Obj = {
    kind: item.kind,
    id: item.id,
    title: item.title ?? item.name ?? "",
    tags: Array.isArray(item.tags) ? item.tags : [],
    pin_lock: item.pin_lock ?? null,
  };
  if (item.kind === "note") {
    semantic.doc =
      item.doc != null
        ? canonicalDoc(item.doc)
        : legacyToCanonical(String(item.body || item.body_text || ""));
  } else if (item.kind === "secret") {
    semantic.username = item.username ?? "";
    semantic.password = item.password ?? "";
    semantic.website = item.website ?? "";
    semantic.doc =
      item.notes_doc != null
        ? canonicalDoc(item.notes_doc)
        : legacyToCanonical(String(item.notes || item.notes_text || ""));
  }
  return JSON.stringify(semantic);
}

export const isDraftDirty = (
  draft: object | null,
  savedSnapshot: string,
): boolean => !!draft && snapshotOfDraft(draft) !== savedSnapshot;
