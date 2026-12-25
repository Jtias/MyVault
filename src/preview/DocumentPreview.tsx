import { useEffect, useState } from "react";
import type { FileItem } from "../types";
import { PREVIEW_CAPS, previewKind, type PreviewKind } from "./previewKind";

/**
 * Local document previews for decrypted-in-memory file bytes.
 *
 * Nothing is uploaded and no external viewer is contacted: .docx is
 * converted with mammoth, .xlsx parsed with read-excel-file, Markdown
 * rendered with marked, and every HTML result is sanitized with DOMPurify
 * (scripts/styles/forms/iframes stripped, external resources removed;
 * only http/https/mailto links and embedded data: images survive).
 * The libraries are dynamic-imported so they stay out of the main bundle
 * until a document preview is actually opened.
 */

type Sheet = { name: string; rows: string[][]; totalRows: number; totalCols: number };

type Result =
  | { type: "html"; html: string; note?: string }
  | { type: "sheets"; sheets: Sheet[] }
  | { type: "text"; text: string; truncated: boolean };

const ALLOWED_TAGS = [
  "p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6",
  "strong", "b", "em", "i", "u", "s", "del", "sup", "sub", "small",
  "ul", "ol", "li", "blockquote", "pre", "code",
  "table", "thead", "tbody", "tfoot", "tr", "th", "td", "caption",
  "a", "img", "span", "div", "input",
];
const ALLOWED_ATTR = ["href", "src", "alt", "title", "colspan", "rowspan", "type", "checked", "disabled"];
/** Links: http/https/mailto/anchors. Images: embedded data: only. */
const ALLOWED_URI =
  /^(?:(?:https?|mailto):|#|data:image\/(?:png|jpe?g|gif|webp);base64,)/i;

let purifyHooked = false;

async function sanitize(html: string): Promise<string> {
  const { default: DOMPurify } = await import("dompurify");
  if (!purifyHooked) {
    purifyHooked = true;
    // ALLOWED_URI_REGEXP permits https for links; images must be embedded
    // data: only, so a document can never trigger an external load.
    DOMPurify.addHook("uponSanitizeAttribute", (_node, data) => {
      if (
        data.attrName === "src" &&
        !/^data:image\/(?:png|jpe?g|gif|webp);base64,/i.test(data.attrValue)
      ) {
        data.keepAttr = false;
      }
    });
    DOMPurify.addHook("afterSanitizeAttributes", (node) => {
      if (node.tagName === "A") {
        // Preview links open externally, never navigate the unlocked app.
        node.setAttribute("target", "_blank");
        node.setAttribute("rel", "noopener noreferrer nofollow");
      }
      if (node.tagName === "INPUT") {
        // Only disabled checkboxes (task lists); never editable fields.
        node.setAttribute("type", "checkbox");
        node.setAttribute("disabled", "");
      }
    });
  }
  return DOMPurify.sanitize(html, {
    ALLOWED_TAGS,
    ALLOWED_ATTR,
    ALLOWED_URI_REGEXP: ALLOWED_URI,
    ADD_URI_SAFE_ATTR: ["colspan", "rowspan", "type"],
    FORBID_TAGS: ["style", "script", "iframe", "form", "object", "embed", "link", "meta"],
    FORBID_ATTR: ["style", "onerror", "onclick", "onload"],
  });
}

/** Reject zip bombs before mammoth/read-excel inflate anything: scan the
 *  central directory for entry count and total uncompressed size. */
function assertZipWithinLimits(data: Uint8Array): void {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  // Find End Of Central Directory record (signature PK\x05\x06).
  let eocd = -1;
  for (let i = data.length - 22; i >= Math.max(0, data.length - 22 - 65536); i--) {
    if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("This file is not a valid Office document.");
  const entries = view.getUint16(eocd + 10, true);
  const cdSize = view.getUint32(eocd + 12, true);
  const cdOffset = view.getUint32(eocd + 16, true);
  if (entries > 2000 || cdOffset + cdSize > data.length) {
    throw new Error("This document has too many parts to preview safely.");
  }
  let totalUncompressed = 0;
  let pos = cdOffset;
  for (let n = 0; n < entries; n++) {
    if (pos + 46 > data.length || view.getUint32(pos, true) !== 0x02014b50) {
      throw new Error("This file is not a valid Office document.");
    }
    totalUncompressed += view.getUint32(pos + 24, true);
    if (totalUncompressed > 100 * 1024 * 1024) {
      throw new Error("This document expands too large to preview safely.");
    }
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    pos += 46 + nameLen + extraLen + commentLen;
  }
  if (totalUncompressed > Math.max(data.length * 100, 10 * 1024 * 1024)) {
    throw new Error("This document expands too large to preview safely.");
  }
}

const MAX_PREVIEW_HTML_CHARS = 5_000_000;

function decodeText(data: Uint8Array): string {
  const text = new TextDecoder("utf-8", { fatal: false }).decode(data);
  const sample = text.slice(0, 8192);
  const nul = [...sample].filter((c) => c === "\0").length;
  if (sample.length > 0 && nul / sample.length > 0.01) {
    throw new Error("This file does not look like plain text.");
  }
  return text;
}

function truncateText(text: string): { text: string; truncated: boolean } {
  if (text.length <= PREVIEW_CAPS.textChars) return { text, truncated: false };
  return { text: text.slice(0, PREVIEW_CAPS.textChars), truncated: true };
}

/** Minimal RFC-4180-style CSV/TSV parser with delimiter sniffing. */
export function parseCsv(text: string, maxRows = 100_000): string[][] {
  const firstLine = text.slice(0, text.indexOf("\n") === -1 ? text.length : text.indexOf("\n"));
  const counts = [",", "\t", ";"].map(
    (d) => [d, firstLine.split(d).length - 1] as const,
  );
  const delimiter = counts.sort((a, b) => b[1] - a[1])[0][0];

  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let inQuotes = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          cell += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(cell);
      cell = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i += 1;
      row.push(cell);
      cell = "";
      rows.push(row);
      row = [];
      if (rows.length >= maxRows) break;
    } else {
      cell += ch;
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }
  return rows.filter((r) => r.length > 1 || (r[0] ?? "").trim() !== "");
}

function capSheet(name: string, rows: string[][]): Sheet {
  const totalCols = rows.reduce((m, r) => Math.max(m, r.length), 0);
  return {
    name,
    totalRows: rows.length,
    totalCols,
    rows: rows
      .slice(0, PREVIEW_CAPS.tableRows)
      .map((r) =>
        r.slice(0, PREVIEW_CAPS.tableCols).map((c) =>
          c.length > 500 ? `${c.slice(0, 500)}…` : c,
        ),
      ),
  };
}

function formatCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (value instanceof Date) return value.toLocaleString();
  if (typeof value === "boolean") return value ? "TRUE" : "FALSE";
  return String(value);
}

async function renderPreview(
  kind: PreviewKind,
  item: FileItem,
  data: Uint8Array,
): Promise<Result> {
  // Caps apply to actual decrypted bytes, not stored metadata.
  if (
    (kind === "docx" || kind === "xlsx") &&
    data.length > PREVIEW_CAPS.officeBytes
  ) {
    throw new Error("This file is too large to preview in the app.");
  }
  if (
    (kind === "csv" || kind === "markdown" || kind === "text") &&
    data.length > PREVIEW_CAPS.textBytes
  ) {
    throw new Error("This file is too large to preview in the app.");
  }
  if (kind === "docx" || kind === "xlsx") assertZipWithinLimits(data);
  // Fresh ArrayBuffer copy: parsers may detach/transfer the buffer.
  const buffer = data.slice().buffer as ArrayBuffer;

  switch (kind) {
    case "docx": {
      const mammoth = (await import("mammoth")).default;
      const { value, messages } = await mammoth.convertToHtml(
        { arrayBuffer: buffer },
        { externalFileAccess: false },
      );
      if (value.length > MAX_PREVIEW_HTML_CHARS) {
        throw new Error("This document is too large to preview safely.");
      }
      const html = await sanitize(value);
      if (!html.trim()) throw new Error("No readable content found in this document.");
      const warnings = messages.filter((m) => m.type === "warning").length;
      return {
        type: "html",
        html,
        note: warnings
          ? `${warnings} formatting element(s) could not be converted exactly.`
          : undefined,
      };
    }
    case "xlsx": {
      const readExcelFile = (await import("read-excel-file/browser")).default;
      const sheets = await readExcelFile(buffer);
      if (!sheets.length) throw new Error("No sheets found in this workbook.");
      return {
        type: "sheets",
        sheets: sheets.map((s) =>
          capSheet(s.sheet, s.data.map((r) => r.map(formatCell))),
        ),
      };
    }
    case "csv": {
      const rows = parseCsv(decodeText(data), PREVIEW_CAPS.tableRows + 1);
      if (!rows.length) throw new Error("No rows found in this file.");
      return { type: "sheets", sheets: [capSheet(item.name, rows)] };
    }
    case "markdown": {
      const { marked } = await import("marked");
      const { text, truncated } = truncateText(decodeText(data));
      const html = await sanitize(await marked.parse(text, { async: false }));
      return {
        type: "html",
        html,
        note: truncated
          ? `Preview truncated at ${PREVIEW_CAPS.textChars.toLocaleString()} characters — download for the full file.`
          : undefined,
      };
    }
    case "text": {
      const { text, truncated } = truncateText(decodeText(data));
      return { type: "text", text, truncated };
    }
    default:
      throw new Error("No preview for this file type — download it to open it.");
  }
}

export default function DocumentPreview({
  item,
  data,
}: {
  item: FileItem;
  data: Uint8Array;
}) {
  const kind = previewKind(item.name, item.mime);
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState("");
  const [sheetIndex, setSheetIndex] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setResult(null);
    setError("");
    setSheetIndex(0);
    renderPreview(kind, item, data)
      .then((r) => {
        if (!cancelled) setResult(r);
      })
      .catch((e) => {
        if (!cancelled) {
          setError(
            `Preview failed: ${e instanceof Error ? e.message : String(e)} ` +
              "The file may be corrupt or in an unsupported variant — download it to open it in its own app.",
          );
        }
      });
    return () => {
      cancelled = true;
    };
    // item identity fields only; data is a fresh decrypt per open.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [item.id, item.updated_at, kind]);

  if (error) return <div className="error">{error}</div>;
  if (!result) return <p className="muted">Decrypting and rendering preview…</p>;

  if (result.type === "html") {
    return (
      <>
        {result.note && <p className="muted small">{result.note}</p>}
        <div
          className="preview-html"
          // Sanitized with DOMPurify above: no scripts/styles/external loads.
          dangerouslySetInnerHTML={{ __html: result.html }}
        />
      </>
    );
  }

  if (result.type === "text") {
    return (
      <>
        {result.truncated && (
          <p className="muted small">
            Preview truncated at {PREVIEW_CAPS.textChars.toLocaleString()}{" "}
            characters — download for the full file.
          </p>
        )}
        <pre className="preview-text">{result.text}</pre>
      </>
    );
  }

  const sheet = result.sheets[Math.min(sheetIndex, result.sheets.length - 1)];
  const truncated =
    sheet.totalRows > PREVIEW_CAPS.tableRows ||
    sheet.totalCols > PREVIEW_CAPS.tableCols;
  return (
    <>
      {result.sheets.length > 1 && (
        <div className="row preview-sheet-tabs" role="tablist">
          {result.sheets.map((s, i) => (
            <button
              key={s.name}
              role="tab"
              aria-selected={i === sheetIndex}
              className={i === sheetIndex ? "primary" : ""}
              onClick={() => setSheetIndex(i)}
            >
              {s.name}
            </button>
          ))}
        </div>
      )}
      {truncated && (
        <p className="muted small">
          Showing first {Math.min(sheet.totalRows, PREVIEW_CAPS.tableRows)} of{" "}
          {sheet.totalRows.toLocaleString()} rows and first{" "}
          {Math.min(sheet.totalCols, PREVIEW_CAPS.tableCols)} of{" "}
          {sheet.totalCols.toLocaleString()} columns — download for the full
          file.
        </p>
      )}
      <div className="preview-table-wrap">
        <table className="preview-table">
          <tbody>
            {sheet.rows.map((row, r) => (
              <tr key={r}>
                {row.map((cell, c) =>
                  r === 0 ? (
                    <th key={c}>{cell}</th>
                  ) : (
                    <td key={c}>{cell}</td>
                  ),
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
