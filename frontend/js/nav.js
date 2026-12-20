/* Responsive sidebar: off-canvas drawer on small screens. */
(function () {
  const shell = document.querySelector(".app-shell");
  const btn = document.getElementById("menu-toggle");
  const backdrop = document.getElementById("sidebar-backdrop");
  const sidebar = document.querySelector(".sidebar");
  if (!shell || !btn || !sidebar) return;

  const setOpen = (open) => {
    shell.classList.toggle("nav-open", open);
    btn.setAttribute("aria-expanded", String(open));
  };
  btn.addEventListener("click", () => setOpen(!shell.classList.contains("nav-open")));
  if (backdrop) backdrop.addEventListener("click", () => setOpen(false));
  sidebar.addEventListener("click", (e) => { if (e.target.closest(".nav-item")) setOpen(false); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") setOpen(false); });
})();
