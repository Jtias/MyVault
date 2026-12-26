import { useEffect, useReducer, useRef, useState, type ReactNode } from "react";
import { EditorContent, useEditor, type Editor } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";
import TextAlign from "@tiptap/extension-text-align";
import { TextStyle, Color, FontSize } from "@tiptap/extension-text-style";
import Highlight from "@tiptap/extension-highlight";
import TaskList from "@tiptap/extension-task-list";
import TaskItem from "@tiptap/extension-task-item";
import { Table } from "@tiptap/extension-table";
import TableRow from "@tiptap/extension-table-row";
import TableHeader from "@tiptap/extension-table-header";
import TableCell from "@tiptap/extension-table-cell";
import { VaultImage } from "./vaultImage";
import { ImageIcon } from "../icons";
import { promptAction } from "../confirm";

export interface RichEditorProps {
  /** TipTap/ProseMirror JSON doc, or null for legacy plain-text items. */
  initialDoc: object | null;
  /** Legacy plain text; converted to paragraphs when initialDoc is null. */
  legacyText: string;
  onChange: (doc: object, plainText: string) => void;
  /** Upload an image into the vault; resolves to the new file item id. */
  onUploadInlineImage: (file: File) => Promise<string>;
  /** Resolve a vault file id to an object URL (revoked by the node view). */
  resolveImageUrl: (fileId: string) => Promise<string>;
  /** Non-image files dropped onto the editor become attachments. */
  onAttachFiles: (files: File[]) => void;
  editable?: boolean;
  placeholder?: string;
}

const ALLOWED_LINK = /^(https?:\/\/|mailto:)/i;
const FONT_SIZES = ["", "12px", "14px", "16px", "18px", "20px", "24px", "32px"];

/** Convert legacy plain text to a TipTap doc (blank line = new paragraph). */
export function textToDoc(text: string): object {
  const paragraphs = (text ?? "").split(/\n{2,}/);
  return {
    type: "doc",
    content: paragraphs.map((para) => {
      const lines = para.split("\n");
      const content: object[] = [];
      lines.forEach((line, i) => {
        if (i > 0) content.push({ type: "hardBreak" });
        if (line) content.push({ type: "text", text: line });
      });
      return content.length
        ? { type: "paragraph", content }
        : { type: "paragraph" };
    }),
  };
}

/** Stored doc JSON comes from the vault file, which an imported/shared
 *  vault controls. TipTap interpolates colour/font-size/alignment attrs
 *  into style strings, so validate them against allowlists on load to
 *  prevent CSS injection / external loads / UI redress. */
const SAFE_COLOR = /^(#[0-9a-f]{3,8}|rgba?\(\s*[\d.]+%?(\s*,\s*[\d.]+%?){2,3}\s*\)|hsla?\(\s*[\d.]+(\s*,\s*[\d.]+%){2}(\s*,\s*[\d.]+%?)?\s*\))$/i;
export function sanitizeDocAttrs(node: unknown): unknown {
  if (Array.isArray(node)) return node.map(sanitizeDocAttrs);
  if (!node || typeof node !== "object") return node;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
    if (key === "attrs" && value && typeof value === "object") {
      const attrs: Record<string, unknown> = {};
      for (const [ak, av] of Object.entries(value as Record<string, unknown>)) {
        if (ak === "color" || ak === "backgroundColor") {
          if (typeof av === "string" && SAFE_COLOR.test(av)) attrs[ak] = av;
        } else if (ak === "fontSize") {
          if (typeof av === "string" && FONT_SIZES.includes(av)) attrs[ak] = av;
        } else if (ak === "textAlign" || ak === "align") {
          if (av === "left" || av === "center" || av === "right" || av === "justify") attrs[ak] = av;
        } else if (ak === "target" || ak === "rel" || ak === "class" || ak === "style") {
          continue; // link/node attrs that could override safe defaults
        } else if (ak === "href") {
          if (typeof av === "string" && ALLOWED_LINK.test(av)) attrs[ak] = av;
        } else if (ak === "layout") {
          if (av === "block" || av === "float" || av === "wrap") attrs[ak] = av;
        } else if (ak === "x" || ak === "y") {
          if (typeof av === "number" && av >= 0 && av <= 10000) attrs[ak] = av;
          else if (av === null) attrs[ak] = null;
        } else if (ak === "width") {
          if (typeof av === "number" && av > 0 && av <= 4000) attrs[ak] = av;
          else if (av === null) attrs[ak] = null;
        } else {
          attrs[ak] = av;
        }
      }
      out[key] = attrs;
    } else {
      out[key] = sanitizeDocAttrs(value);
    }
  }
  return out;
}

export default function RichEditor(props: RichEditorProps) {
  const {
    initialDoc,
    legacyText,
    editable = true,
    placeholder = "Write here… (paste or drop images to embed them)",
  } = props;

  // Latest callbacks, so editorProps closures created once stay current.
  const cb = useRef(props);
  cb.current = props;

  const [error, setError] = useState("");
  const [uploading, setUploading] = useState(0);
  // Default picker colour follows the theme so applied text stays readable.
  const [textColor, setTextColor] = useState(() =>
    document.documentElement.dataset.theme === "light"
      ? "#171b24"
      : "#e8ebf1",
  );
  const [highlightColor, setHighlightColor] = useState("#facc15");
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [, forceRender] = useReducer((x: number) => x + 1, 0);

  const insertImages = async (
    editor: Editor,
    files: File[],
    atPos?: number,
  ) => {
    setError("");
    for (const file of files) {
      setUploading((n) => n + 1);
      try {
        const fileId = await cb.current.onUploadInlineImage(file);
        const node = {
          type: "vaultImage",
          attrs: { fileId, width: null, align: "center", caption: "" },
        };
        if (atPos != null) {
          editor.chain().focus().insertContentAt(atPos, node).run();
          atPos += 1;
        } else {
          editor.chain().focus().insertContent(node).run();
        }
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setUploading((n) => Math.max(0, n - 1));
      }
    }
  };
  const insertImagesRef = useRef(insertImages);
  insertImagesRef.current = insertImages;

  const editor = useEditor(
    {
      extensions: [
        // StarterKit v3 already bundles bold/italic/strike/code, headings,
        // lists, blockquote, code block, horizontal rule, hard break,
        // undo/redo, Link and Underline — do not add those again.
        StarterKit.configure({
          heading: { levels: [1, 2, 3] },
          link: {
            openOnClick: false,
            autolink: true,
            protocols: ["http", "https", "mailto"],
            // Only http/https/mailto links may ever enter the document,
            // including via pasted HTML.
            isAllowedUri: (url, { defaultValidate }) =>
              ALLOWED_LINK.test(url) && defaultValidate(url),
            HTMLAttributes: { rel: "noopener noreferrer nofollow" },
          },
        }),
        TextAlign.configure({ types: ["heading", "paragraph"] }),
        TextStyle,
        Color,
        FontSize,
        Highlight.configure({ multicolor: true }),
        TaskList,
        TaskItem.configure({ nested: true }),
        Table.configure({ resizable: true }),
        TableRow,
        TableHeader,
        TableCell,
        VaultImage.configure({
          resolveImageUrl: (fileId) => cb.current.resolveImageUrl(fileId),
        }),
      ],
      content: initialDoc ? (sanitizeDocAttrs(initialDoc) as object) : textToDoc(legacyText),
      editable,
      editorProps: {
        attributes: { class: "rich-editor-content", "data-placeholder": placeholder },
        handlePaste: (_view, event) => {
          const files = Array.from(event.clipboardData?.files ?? []).filter(
            (f) => f.type.startsWith("image/"),
          );
          if (files.length && editorRef.current) {
            event.preventDefault();
            void insertImagesRef.current(editorRef.current, files);
            return true;
          }
          // HTML paste: TipTap parses it through the schema, so scripts,
          // styles, event handlers and unknown nodes/marks are stripped,
          // and link hrefs are checked by isAllowedUri above. External
          // <img> tags have no matching node and are dropped.
          return false;
        },
        handleDrop: (view, event) => {
          const files = Array.from(event.dataTransfer?.files ?? []);
          if (!files.length || !editorRef.current) return false;
          event.preventDefault();
          const images = files.filter((f) => f.type.startsWith("image/"));
          const others = files.filter((f) => !f.type.startsWith("image/"));
          if (images.length) {
            const pos = view.posAtCoords({
              left: event.clientX,
              top: event.clientY,
            })?.pos;
            void insertImagesRef.current(editorRef.current, images, pos);
          }
          if (others.length) cb.current.onAttachFiles(others);
          return true;
        },
      },
      onUpdate: ({ editor: ed }) => {
        cb.current.onChange(ed.getJSON(), ed.getText());
      },
    },
    // Content is initial-only; the parent remounts (key) per item.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );

  const editorRef = useRef<Editor | null>(null);
  editorRef.current = editor;

  useEffect(() => {
    editor?.setEditable(editable);
  }, [editor, editable]);

  // Re-render the toolbar on selection/transaction changes.
  useEffect(() => {
    if (!editor) return;
    editor.on("transaction", forceRender);
    return () => {
      editor.off("transaction", forceRender);
    };
  }, [editor]);

  if (!editor) return <div className="rich-editor muted">Loading editor…</div>;

  const chain = () => editor.chain().focus();
  const headingLevel = editor.isActive("heading", { level: 1 })
    ? "1"
    : editor.isActive("heading", { level: 2 })
      ? "2"
      : editor.isActive("heading", { level: 3 })
        ? "3"
        : "0";
  const fontSize =
    (editor.getAttributes("textStyle").fontSize as string | undefined) ?? "";
  const inTable = editor.isActive("table");

  const btn = (
    label: ReactNode,
    title: string,
    active: boolean,
    run: () => void,
    disabled = false,
  ) => (
    <button
      type="button"
      className={`${active ? "tool active" : "tool"} tool-${title.toLowerCase().replace(/[^a-z]+/g, "-").replace(/^-|-$/g, "")}`}
      title={title}
      disabled={disabled || !editable}
      onMouseDown={(e) => e.preventDefault()}
      onClick={run}
    >
      {label}
    </button>
  );

  const setLink = async () => {
    const prev = editor.getAttributes("link").href as string | undefined;
    const url = await promptAction(
      "Link URL (http://, https:// or mailto:). Leave empty to remove the link.",
      prev ?? "https://",
    );
    if (url === null) return;
    if (url.trim() === "") {
      chain().extendMarkRange("link").unsetLink().run();
      return;
    }
    if (!ALLOWED_LINK.test(url.trim())) {
      setError("Only http://, https:// and mailto: links are allowed.");
      return;
    }
    setError("");
    chain().extendMarkRange("link").setLink({ href: url.trim() }).run();
  };

  return (
    <div className="rich-editor">
      {editable && (
        <div className="rich-toolbar">
          <select
            className="tool-select tool-style-select"
            title="Paragraph style"
            value={headingLevel}
            onChange={(e) => {
              const v = e.target.value;
              if (v === "0") chain().setParagraph().run();
              else
                chain()
                  .toggleHeading({ level: Number(v) as 1 | 2 | 3 })
                  .run();
            }}
          >
            <option value="0">Normal</option>
            <option value="1">Heading 1</option>
            <option value="2">Heading 2</option>
            <option value="3">Heading 3</option>
          </select>
          <select
            className="tool-select tool-size-select"
            title="Font size"
            value={FONT_SIZES.includes(fontSize) ? fontSize : ""}
            onChange={(e) => {
              const v = e.target.value;
              if (v) chain().setFontSize(v).run();
              else chain().unsetFontSize().run();
            }}
          >
            {FONT_SIZES.map((s) => (
              <option key={s || "default"} value={s}>
                {s ? s.replace("px", "") : "Size"}
              </option>
            ))}
          </select>
          <span className="tool-sep" />
          {btn(<span className="tool-glyph glyph-bold">B</span>, "Bold (Ctrl+B)", editor.isActive("bold"), () =>
            chain().toggleBold().run(),
          )}
          {btn(<span className="tool-glyph glyph-italic">I</span>, "Italic (Ctrl+I)", editor.isActive("italic"), () =>
            chain().toggleItalic().run(),
          )}
          {btn(<span className="tool-glyph glyph-underline">U</span>, "Underline (Ctrl+U)", editor.isActive("underline"), () =>
            chain().toggleUnderline().run(),
          )}
          {btn(<span className="tool-glyph glyph-strike">S</span>, "Strikethrough", editor.isActive("strike"), () =>
            chain().toggleStrike().run(),
          )}
          <label className="tool-color" title="Text colour">
            <span className="tool-color-letter">A</span>
            <span
              className="tool-color-bar"
              style={{ background: textColor }}
              aria-hidden="true"
            />
            <input
              type="color"
              value={textColor}
              onChange={(e) => {
                setTextColor(e.target.value);
                chain().setColor(e.target.value).run();
              }}
            />
          </label>
          {btn(<span className="tool-glyph glyph-small">A✕</span>, "Clear text colour", false, () =>
            chain().unsetColor().run(),
          )}
          <label className="tool-color highlight" title="Highlight colour">
            <span className="tool-color-letter">H</span>
            <span
              className="tool-color-bar"
              style={{ background: highlightColor }}
              aria-hidden="true"
            />
            <input
              type="color"
              value={highlightColor}
              onChange={(e) => {
                setHighlightColor(e.target.value);
                chain().setHighlight({ color: e.target.value }).run();
              }}
            />
          </label>
          {btn(<span className="tool-glyph glyph-small">H✕</span>, "Clear highlight", editor.isActive("highlight"), () =>
            chain().unsetHighlight().run(),
          )}
          <span className="tool-sep" />
          {btn(<span className="tool-glyph">⬅</span>, "Align left", editor.isActive({ textAlign: "left" }), () =>
            chain().setTextAlign("left").run(),
          )}
          {btn(
            <span className="tool-glyph">⬌</span>,
            "Align centre",
            editor.isActive({ textAlign: "center" }),
            () => chain().setTextAlign("center").run(),
          )}
          {btn(<span className="tool-glyph">➡</span>, "Align right", editor.isActive({ textAlign: "right" }), () =>
            chain().setTextAlign("right").run(),
          )}
          {btn(
            <span className="tool-glyph">☰</span>,
            "Justify",
            editor.isActive({ textAlign: "justify" }),
            () => chain().setTextAlign("justify").run(),
          )}
          <span className="tool-sep" />
          {btn(<span className="tool-glyph">•≡</span>, "Bullet list", editor.isActive("bulletList"), () =>
            chain().toggleBulletList().run(),
          )}
          {btn(<span className="tool-glyph">1≡</span>, "Numbered list", editor.isActive("orderedList"), () =>
            chain().toggleOrderedList().run(),
          )}
          {btn(<span className="tool-glyph">☑</span>, "Task list", editor.isActive("taskList"), () =>
            chain().toggleTaskList().run(),
          )}
          {btn(<span className="tool-glyph glyph-quote">❝</span>, "Blockquote", editor.isActive("blockquote"), () =>
            chain().toggleBlockquote().run(),
          )}
          {btn(<span className="tool-glyph">&lt;/&gt;</span>, "Code block", editor.isActive("codeBlock"), () =>
            chain().toggleCodeBlock().run(),
          )}
          {btn(<span className="tool-glyph">🔗</span>, "Insert / edit link", editor.isActive("link"), setLink)}
          {btn(<span className="tool-glyph">―</span>, "Horizontal rule", false, () =>
            chain().setHorizontalRule().run(),
          )}
          <span className="tool-sep" />
          {btn(<span className="tool-glyph">▦</span>, "Insert table (3×3)", inTable, () =>
            chain()
              .insertTable({ rows: 3, cols: 3, withHeaderRow: true })
              .run(),
          )}
          {inTable && (
            <>
              {btn("+↑", "Add row above", false, () =>
                chain().addRowBefore().run(),
              )}
              {btn("+↓", "Add row below", false, () =>
                chain().addRowAfter().run(),
              )}
              {btn("−row", "Delete row", false, () =>
                chain().deleteRow().run(),
              )}
              {btn("+←", "Add column left", false, () =>
                chain().addColumnBefore().run(),
              )}
              {btn("+→", "Add column right", false, () =>
                chain().addColumnAfter().run(),
              )}
              {btn("−col", "Delete column", false, () =>
                chain().deleteColumn().run(),
              )}
              {btn("✕▦", "Delete table", false, () =>
                chain().deleteTable().run(),
              )}
            </>
          )}
          <span className="tool-sep" />
          {btn(<ImageIcon size={22} />, "Insert image", false, () =>
            fileInputRef.current?.click(),
          )}
          {btn(<span className="tool-glyph">↩</span>, "Undo (Ctrl+Z)", false, () => chain().undo().run(), !editor.can().undo())}
          {btn(<span className="tool-glyph">↪</span>, "Redo (Ctrl+Y)", false, () => chain().redo().run(), !editor.can().redo())}
          <input
            ref={fileInputRef}
            type="file"
            accept="image/*"
            multiple
            hidden
            onChange={(e) => {
              const files = Array.from(e.target.files ?? []);
              e.target.value = "";
              if (files.length) void insertImages(editor, files);
            }}
          />
        </div>
      )}
      <EditorContent editor={editor} className="rich-editor-scroll" />
      {uploading > 0 && (
        <div className="muted small">Encrypting &amp; embedding image…</div>
      )}
      {error && <div className="error small">{error}</div>}
    </div>
  );
}
