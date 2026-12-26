(function () {
  "use strict";

  const form = document.getElementById("login-form");
  const msg = document.getElementById("login-msg");

  if (!form || !msg) {
    console.error("Login form elements are missing.");
    return;
  }

  function showMsg(text, ok) {
    msg.textContent = text;
    msg.className = `banner ${ok ? "banner-ok" : "banner-bad"}`;
  }

  form.addEventListener("submit", async function (e) {
    e.preventDefault();

    msg.className = "banner hidden";

    const email = document.getElementById("email").value.trim();
    const password = document.getElementById("password").value;

    if (!email || !password) {
      showMsg("Please enter your email and password.", false);
      return;
    }

    try {
      await window.CipherAPI.apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          email: email,
          password: password
        })
      });

      showMsg("Authentication successful. Redirecting...", true);

      await window.CipherAPI.apiFetch("/api/auth/me");

      window.location.replace("/dashboard.html");

    } catch (err) {
      showMsg(
        err.message || "Authentication failed.",
        false
      );
    }
  });
})();