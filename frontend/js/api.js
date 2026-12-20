/* API helper with automatic CSRF token header attachment */
(function (global) {
  function getCookie(name) {
    const parts = document.cookie ? document.cookie.split("; ") : [];
    for (const part of parts) {
      const idx = part.indexOf("=");
      if (idx > 0 && part.slice(0, idx) === name) {
        return decodeURIComponent(part.slice(idx + 1));
      }
    }
    return "";
  }

  let memoryCsrf = "";

  function setCsrfToken(token) {
    if (token) memoryCsrf = token;
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      const csrf = memoryCsrf || getCookie("cipher_csrf");
      if (csrf) headers.set("X-CSRF-Token", csrf);
    }
    if (options.body && !(options.body instanceof FormData) && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const res = await fetch(url, { ...options, headers, credentials: "same-origin" });
    if (options.rawResponse) {
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const err = await res.json();
          detail = err.detail || detail;
        } catch (_) {}
        const error = new Error(detail);
        error.status = res.status;
        throw error;
      }
      return res;
    }

    let data = null;
    const text = await res.text();
    if (text) {
      try { data = JSON.parse(text); } catch (_) { data = { raw: text }; }
    }
    if (!res.ok) {
      const error = new Error((data && data.detail) || `HTTP ${res.status}`);
      error.status = res.status;
      error.data = data;
      throw error;
    }
    if (data && data.csrf_token) setCsrfToken(data.csrf_token);
    return data;
  }

  global.CipherAPI = { apiFetch, setCsrfToken, getCookie };
})(window);
