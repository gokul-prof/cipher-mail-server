(async function () {
  const body = document.querySelector("#status tbody");
  const row = (k, v, cls) => {
    const tr = document.createElement("tr");
    const a = document.createElement("td"); a.textContent = k;
    const b = document.createElement("td"); b.textContent = v; if (cls) b.className = cls;
    tr.append(a, b); body.appendChild(tr);
  };
  try {
    const r = await fetch("/api/health");
    const d = await r.json();
    body.replaceChildren();
    row("Server", d.status.toUpperCase(), "ok");
    row("Database (SQLite)", d.database, "ok");
  } catch (e) {
    body.replaceChildren(); row("Server", "UNREACHABLE", "bad");
  }
})();
