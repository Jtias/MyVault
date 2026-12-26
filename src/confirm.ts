// Confirmation dialogs that work the same on web and desktop.
//
// Never call window.confirm directly: in a desktop webview it may be
// replaced by an async dialog whose Promise is always truthy, which
// would make Cancel act as OK on delete/import/restore. Every caller
// must await confirmAction() and treat false as "do nothing".
//
// Desktop uses the Tauri dialog plugin (capabilities already allow
// dialog:allow-confirm); web uses the synchronous window.confirm.

export interface ConfirmDeps {
  isDesktop: boolean;
  desktopConfirm: (message: string) => Promise<boolean>;
  webConfirm: (message: string) => boolean;
}

function defaultConfirmDeps(): ConfirmDeps {
  const isDesktop =
    typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
  return {
    isDesktop,
    desktopConfirm: async (message) => {
      const { confirm } = await import("@tauri-apps/plugin-dialog");
      return confirm(message, { title: "MyVault" });
    },
    webConfirm: (message) => window.confirm(message),
  };
}

export async function confirmAction(
  message: string,
  deps: ConfirmDeps = defaultConfirmDeps(),
): Promise<boolean> {
  return deps.isDesktop
    ? deps.desktopConfirm(message)
    : deps.webConfirm(message);
}

export interface PromptDeps {
  webPrompt: (message: string, initial: string) => string | null;
}

/** Text prompt. The Tauri dialog plugin has no prompt, so desktop uses
 *  the webview prompt; Cancel returns null and callers must abort. */
export async function promptAction(
  message: string,
  initial = "",
  deps: PromptDeps = {
    webPrompt: (m, i) => window.prompt(m, i),
  },
): Promise<string | null> {
  return deps.webPrompt(message, initial);
}
