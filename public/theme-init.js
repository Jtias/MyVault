// Apply the saved theme before first paint (no flash of wrong theme).
// Default is dark; only an explicit saved "light" choice switches.
// Kept as an external file because the Tauri CSP blocks inline scripts.
// This stores only the theme preference — never vault data.
(function () {
  var theme = "dark";
  try {
    if (window.localStorage.getItem("myvault-theme") === "light") {
      theme = "light";
    }
  } catch (e) {
    /* localStorage unavailable: stay dark */
  }
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
  var meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", theme === "light" ? "#eef1f6" : "#10131a");
})();
