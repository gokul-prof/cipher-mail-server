(async function () {
  const navDot = document.getElementById("nav-status-dot");
  const navLabel = document.getElementById("nav-status-label");
  const serverText = document.getElementById("server-status-text");
  const dbText = document.getElementById("db-status-text");

  try {
    const r = await fetch("/api/health");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const d = await r.json();
    const online = d && d.status === "ok";
    if (navDot) navDot.classList.toggle("bad", !online);
    if (navLabel) navLabel.textContent = online ? "Online" : "Offline";
    if (serverText) {
      serverText.textContent = online ? "Online" : "Degraded";
      serverText.className = online ? "status-text-ok" : "status-text-bad";
    }
    if (dbText) dbText.textContent = d.database === "connected" ? "SQLite Connected" : String(d.database || "Unknown");
  } catch (_) {
    if (navDot) navDot.classList.add("bad");
    if (navLabel) navLabel.textContent = "Offline";
    if (serverText) {
      serverText.textContent = "Unreachable";
      serverText.className = "status-text-bad";
    }
    if (dbText) dbText.textContent = "Disconnected";
  }
})();
