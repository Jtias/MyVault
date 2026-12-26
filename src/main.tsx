import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { isTauri } from "./backend";
import "@fontsource/inter/400.css";
import "@fontsource/inter/500.css";
import "@fontsource/inter/500-italic.css";
import "@fontsource/inter/600.css";
import "@fontsource/inter/700.css";
import "./styles.css";

// PWA: register the service worker only in the browser build so the app
// works offline after first load. Never in the Tauri desktop shell.
if (!isTauri && "serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker
      .register(`${import.meta.env.BASE_URL}sw.js`)
      .then((registration) => {
        // Check for a newer service worker hourly so deployed fixes are
        // not stuck behind a stale cache in a long-lived PWA install.
        window.setInterval(() => registration.update().catch(() => {}), 60 * 60 * 1000);
      })
      .catch(() => {
        /* offline support is best-effort */
      });
  });
}

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
