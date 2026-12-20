(function () {
  const form = document.getElementById("login-form");
  const msg = document.getElementById("login-msg");

  function showMsg(text, ok) {
    msg.textContent = text;
    msg.className = `banner ${ok ? "banner-ok" : "banner-bad"}`;
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    msg.className = "banner hidden";
    const email = document.getElementById("email").value.trim();
    const password = document.getElementById("password").value;

    try {
      await window.CipherAPI.apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      // Keep password briefly in sessionStorage only if needed to unlock key store on redirect?
      // Better: user unlocks key store on dashboard or generates keys on first login!
      showMsg("Authenticated. Redirecting to workspace...", true);
      const profile = await window.CipherAPI.apiFetch("/api/auth/me");
      if (["super_admin", "org_admin"].includes(profile.role)) {
        window.location.href = "/dashboard.html";
      } else {
        window.location.href = "/dashboard.html";
      }
    } catch (err) {
      showMsg(err.message || "Authentication failed", false);
    }
  });
})();
