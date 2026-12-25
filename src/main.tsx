import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { isTauri } from "./backend";
import "./styles.css";

// PWA: register the service worker only in the browser build so the app
// works offline after first load. Never in the Tauri desktop shell.
if (!isTauri && "serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker
      .register(`${import.meta.env.BASE_URL}sw.js`)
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
