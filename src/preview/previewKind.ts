/**
 * Preview-kind detection for stored files. Kept tiny and dependency-free so
 * it can live in the main bundle; the heavy preview renderers (mammoth,
 * read-excel-file, marked, DOMPurify) are lazy-loaded in DocumentPreview.
 */

export type PreviewKind =
  | "image"
  | "pdf"
  | "docx"
  | "xlsx"
  | "csv"
  | "markdown"
  | "text"
  | "unsupported";

/** Preview caps (the 100 MiB vault file limit itself is unchanged). */
export const PREVIEW_CAPS = {
  /** .docx / .xlsx parsing is memory-heavy; refuse preview above this. */
  officeBytes: 25 * 1024 * 1024,
  /** Text/CSV/Markdown files larger than this are download-only. */
  textBytes: 10 * 1024 * 1024,
  /** Characters of text/Markdown actually rendered. */
  textChars: 200_000,
  /** Spreadsheet/CSV rows and columns actually rendered. */
  tableRows: 500,
  tableCols: 50,
} as const;

const TEXT_EXTENSIONS = new Set([
  "txt", "text", "log", "json", "jsonc", "xml", "html", "htm", "css",
  "scss", "less", "js", "mjs", "cjs", "ts", "tsx", "jsx", "py", "java",
  "c", "h", "cpp", "hpp", "cc", "cs", "go", "rs", "rb", "php", "sh",
  "bash", "zsh", "ps1", "bat", "cmd", "sql", "yml", "yaml", "toml",
  "ini", "cfg", "conf", "env", "gitignore", "dockerfile", "properties",
  "gradle", "kt", "swift", "lua", "pl", "r", "vue", "svelte",
]);

const TEXT_MIMES = new Set([
  "application/json",
  "application/xml",
  "application/javascript",
  "application/x-javascript",
  "application/typescript",
  "application/x-sh",
  "application/x-yaml",
  "application/yaml",
  "application/toml",
]);

/** Legacy/binary office and archive formats: download-only by design. */
const UNSUPPORTED_EXTENSIONS = new Set([
  "doc", "xls", "ppt", "pptx", "odt", "ods", "odp", "rtf", "zip", "7z",
  "rar", "tar", "gz", "bz2", "xz", "exe", "dll", "bin", "dmg", "iso",
]);

export function fileExtension(name: string): string {
  const base = name.split(/[\\/]/).pop() ?? name;
  const dot = base.lastIndexOf(".");
  if (dot <= 0) return base.toLowerCase(); // e.g. "Dockerfile", ".gitignore"
  return base.slice(dot + 1).toLowerCase();
}

export function previewKind(name: string, mime: string): PreviewKind {
  const ext = fileExtension(name);
  const type = (mime || "").toLowerCase().split(";")[0].trim();

  if (UNSUPPORTED_EXTENSIONS.has(ext)) return "unsupported";
  if (ext === "docx" || type.endsWith("wordprocessingml.document")) {
    return "docx";
  }
  if (ext === "xlsx" || type.endsWith("spreadsheetml.sheet")) return "xlsx";
  if (ext === "csv" || ext === "tsv" || type === "text/csv") return "csv";
  if (ext === "md" || ext === "markdown" || type === "text/markdown") {
    return "markdown";
  }
  if (ext === "pdf" || type === "application/pdf") return "pdf";
  if (type.startsWith("image/")) return "image";
  if (
    TEXT_EXTENSIONS.has(ext) ||
    type.startsWith("text/") ||
    TEXT_MIMES.has(type)
  ) {
    return "text";
  }
  return "unsupported";
}

/** True when the file is too large to preview (download still works). */
export function previewTooLarge(kind: PreviewKind, size: number): boolean {
  if (kind === "docx" || kind === "xlsx") return size > PREVIEW_CAPS.officeBytes;
  if (kind === "csv" || kind === "markdown" || kind === "text") {
    return size > PREVIEW_CAPS.textBytes;
  }
  return false;
}
