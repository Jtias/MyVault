import { useEffect, useRef, useState } from "react";
import { Node, mergeAttributes } from "@tiptap/core";
import {
  NodeViewWrapper,
  ReactNodeViewRenderer,
  type ReactNodeViewProps,
} from "@tiptap/react";

export interface VaultImageOptions {
  /** Resolve an encrypted file id to an object URL for display. */
  resolveImageUrl: (fileId: string) => Promise<string>;
  HTMLAttributes: Record<string, unknown>;
}

export type VaultImageAlign = "left" | "center" | "right";
export type VaultImageLayout = "block" | "float" | "wrap";

const MIN_WIDTH = 40;

function VaultImageView(props: ReactNodeViewProps) {
  const { node, selected, updateAttributes, deleteNode, extension } = props;
  const resolveImageUrl = (extension.options as VaultImageOptions)
    .resolveImageUrl;
  const fileId = node.attrs.fileId as string | null;
  const width = node.attrs.width as number | null;
  const align = (node.attrs.align as VaultImageAlign) || "center";
  const caption = (node.attrs.caption as string) || "";
  const layout = (node.attrs.layout as VaultImageLayout) || "block";
  const posX = (node.attrs.x as number | null) ?? 0;
  const posY = (node.attrs.y as number | null) ?? 0;
  const [dragPos, setDragPos] = useState<{x:number;y:number}|null>(null);
  const wrapRef = useRef<HTMLElement>(null);

  const [url, setUrl] = useState<string | null>(null);
  const [loadError, setLoadError] = useState("");
  const [dragWidth, setDragWidth] = useState<number | null>(null);
  const [captionDraft, setCaptionDraft] = useState(caption);
  const imgRef = useRef<HTMLImageElement>(null);

  useEffect(() => setCaptionDraft(caption), [caption]);

  useEffect(() => {
    let cancelled = false;
    let objectUrl: string | null = null;
    setUrl(null);
    setLoadError("");
    if (!fileId) {
      setLoadError("Image has no file reference.");
      return;
    }
    resolveImageUrl(fileId)
      .then((u) => {
        if (cancelled) {
          URL.revokeObjectURL(u);
          return;
        }
        objectUrl = u;
        setUrl(u);
      })
      .catch((e) => {
        if (!cancelled)
          setLoadError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
    // resolveImageUrl is a stable indirection through a ref in RichEditor.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fileId]);

  const startResize = (e: React.PointerEvent) => {
    e.preventDefault();
    e.stopPropagation();
    const startX = e.clientX;
    const startWidth = imgRef.current?.clientWidth ?? width ?? 200;
    const onMove = (ev: PointerEvent) => {
      setDragWidth(Math.max(MIN_WIDTH, Math.round(startWidth + ev.clientX - startX)));
    };
    const onUp = (ev: PointerEvent) => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      const finalWidth = Math.max(
        MIN_WIDTH,
        Math.round(startWidth + ev.clientX - startX),
      );
      setDragWidth(null);
      updateAttributes({ width: finalWidth });
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  };

  const selectSelf = () => {
    const pos = props.getPos?.();
    if (typeof pos === "number")
      props.editor.commands.setNodeSelection(pos);
  };
  const startMove = (e: React.PointerEvent) => {
    if (layout !== "float") return;
    // Select first so the layout controls appear; preventDefault below
    // would otherwise stop the click from ever selecting the node,
    // locking the image in float layout with no way back.
    selectSelf();
    e.preventDefault(); e.stopPropagation();
    const startX=e.clientX, startY=e.clientY, baseX=posX, baseY=posY;
    const onMove=(ev:PointerEvent)=>setDragPos({x:Math.max(0,Math.round(baseX+ev.clientX-startX)),y:Math.max(0,Math.round(baseY+ev.clientY-startY))});
    const onUp=(ev:PointerEvent)=>{window.removeEventListener("pointermove",onMove);window.removeEventListener("pointerup",onUp);setDragPos(null);updateAttributes({x:Math.max(0,Math.round(baseX+ev.clientX-startX)),y:Math.max(0,Math.round(baseY+ev.clientY-startY))});};
    window.addEventListener("pointermove",onMove);window.addEventListener("pointerup",onUp);
  };
  const shownWidth = dragWidth ?? width;
  const shownPos = dragPos ?? {x:posX,y:posY};

  return (
    <NodeViewWrapper
      as="figure"
      ref={wrapRef as never}
      className={`vault-image align-${align} layout-${layout}${selected ? " selected" : ""}`}
      style={layout==="float"?{left:`${shownPos.x}px`,top:`${shownPos.y}px`}:undefined}
      data-vault-image=""
      data-file-id={fileId ?? ""}
    >
      <div
        className="vault-image-inner"
        style={shownWidth ? { width: `${shownWidth}px` } : undefined}
      >
        {url ? (
          <img
            onPointerDown={layout==="float"?startMove:undefined}
            onClick={selectSelf}
            style={layout==="float"?{cursor:"move",touchAction:"none"}:undefined}
            ref={imgRef}
            src={url}
            alt={caption || "Embedded image"}
            draggable={false}
          />
        ) : (
          <div className="vault-image-placeholder">
            {loadError ? `⚠ ${loadError}` : "Loading image…"}
          </div>
        )}
        {selected && (
          <>
            <div
              className="vault-image-resize"
              title="Drag to resize"
              onPointerDown={startResize}
            />
            <div
              className="vault-image-controls"
              contentEditable={false}
              onMouseDown={(e) => e.stopPropagation()}
            >
              {(["block","float","wrap"] as VaultImageLayout[]).map((l)=>(
                <button key={l} type="button" className={layout===l?"active":""}
                  title={l==="block"?"In line with text":l==="float"?"Floating — drag anywhere, text unmoved":"Text wraps around"}
                  onClick={()=>updateAttributes({layout:l, ...(l==="float"&&node.attrs.x==null?{x:0,y:0}:{})})}>
                  {l==="block"?"Block":l==="float"?"Float":"Wrap"}
                </button>))}
              {(["left", "center", "right"] as VaultImageAlign[]).map((a) => (
                <button
                  key={a}
                  type="button"
                  className={align === a ? "active" : ""}
                  title={`Align ${a}`}
                  onClick={() => updateAttributes({ align: a })}
                >
                  {a === "left" ? "⬅" : a === "center" ? "⬌" : "➡"}
                </button>
              ))}
              <input
                className="vault-image-caption-input"
                value={captionDraft}
                onChange={(e) => setCaptionDraft(e.target.value)}
                onBlur={() => {
                  if (captionDraft !== caption)
                    updateAttributes({ caption: captionDraft });
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") (e.target as HTMLInputElement).blur();
                  e.stopPropagation();
                }}
              />
              <button
                type="button"
                className="danger"
                title="Delete image"
                onClick={() => deleteNode()}
              >
                🗑
              </button>
            </div>
          </>
        )}
      </div>
      {caption && !selected && (
        <figcaption className="vault-image-caption">{caption}</figcaption>
      )}
    </NodeViewWrapper>
  );
}

/**
 * Inline image stored as an encrypted file item in the vault.
 * Doc node shape (per UPGRADE_SPEC): type "vaultImage",
 * attrs { fileId, width:number|null, align:"left"|"center"|"right", caption:string }.
 * No URL/src is ever stored in the document.
 */
export const VaultImage = Node.create<VaultImageOptions>({
  name: "vaultImage",
  group: "block",
  atom: true,
  draggable: true,
  selectable: true,

  addOptions() {
    return {
      resolveImageUrl: async () => {
        throw new Error("No image resolver configured.");
      },
      HTMLAttributes: {},
    };
  },

  addAttributes() {
    return {
      fileId: {
        default: null,
        parseHTML: (el) => el.getAttribute("data-file-id"),
        renderHTML: (attrs) =>
          attrs.fileId ? { "data-file-id": attrs.fileId } : {},
      },
      width: {
        default: null,
        parseHTML: (el) => {
          const w = el.getAttribute("data-width");
          return w ? Number(w) : null;
        },
        renderHTML: (attrs) =>
          attrs.width ? { "data-width": String(attrs.width) } : {},
      },
      align: {
        default: "center",
        parseHTML: (el) => el.getAttribute("data-align") || "center",
        renderHTML: (attrs) => ({ "data-align": attrs.align || "center" }),
      },
      caption: {
        default: "",
        parseHTML: (el) => el.getAttribute("data-caption") || "",
        renderHTML: (attrs) =>
          attrs.caption ? { "data-caption": attrs.caption } : {},
      },
      layout: {
        default: "block",
        parseHTML: (el) => el.getAttribute("data-layout") || "block",
        renderHTML: (attrs) => ({ "data-layout": attrs.layout || "block" }),
      },
      x: {
        default: null,
        parseHTML: (el) => { const v=el.getAttribute("data-x"); return v?Number(v):null; },
        renderHTML: (attrs) => attrs.x!=null?{"data-x":String(attrs.x)}:{},
      },
      y: {
        default: null,
        parseHTML: (el) => { const v=el.getAttribute("data-y"); return v?Number(v):null; },
        renderHTML: (attrs) => attrs.y!=null?{"data-y":String(attrs.y)}:{},
      },
    };
  },

  parseHTML() {
    return [{ tag: "figure[data-vault-image]" }, { tag: "div[data-vault-image]" }];
  },

  renderHTML({ HTMLAttributes }) {
    return [
      "figure",
      mergeAttributes(this.options.HTMLAttributes, HTMLAttributes, {
        "data-vault-image": "",
      }),
    ];
  },

  addNodeView() {
    return ReactNodeViewRenderer(VaultImageView);
  },
});
