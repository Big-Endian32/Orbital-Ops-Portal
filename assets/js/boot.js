// Orbital Ops Portal - boot.js
// Ensures App.boot runs after deferred scripts load.
// Usage: set <body data-page-key="..."> and include app.js, sim.js, boot.js with defer.
(() => {
  function run() {
    const pageKey =
      (document.body && document.body.dataset && document.body.dataset.pageKey) ||
      (document.documentElement && document.documentElement.dataset && document.documentElement.dataset.pageKey) ||
      "dashboard";

    if (window.App && typeof window.App.boot === "function") {
      window.App.boot({ pageKey });
    } else {
      console.error("[OOP] App.boot not available. Check script load order for app.js.");
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", run, { once: true });
  } else {
    run();
  }
})();
