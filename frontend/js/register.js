(function () {
  const form = document.getElementById("register-form");
  const msg = document.getElementById("reg-msg");
  const orgSel = document.getElementById("organization_code");
  const deptSel = document.getElementById("department_code");
  let orgs = [];

  function showMsg(text, ok) {
    msg.textContent = text;
    msg.className = `banner ${ok ? "banner-ok" : "banner-bad"}`;
  }

  function populateDepartments() {
    const selected = orgs.find((o) => o.code === orgSel.value);
    deptSel.replaceChildren();
    if (!selected) return;
    for (const d of selected.departments) {
      const opt = document.createElement("option");
      opt.value = d.code;
      opt.textContent = `${d.code} — ${d.name}`;
      deptSel.appendChild(opt);
    }
  }

  async function init() {
    try {
      const data = await window.CipherAPI.apiFetch("/api/auth/orgs");
      orgs = data.organizations || [];
      orgSel.replaceChildren();
      for (const o of orgs) {
        const opt = document.createElement("option");
        opt.value = o.code;
        opt.textContent = `${o.code} — ${o.name}`;
        orgSel.appendChild(opt);
      }
      populateDepartments();
    } catch (err) {
      showMsg("Failed to load organizations: " + err.message, false);
    }
  }

  orgSel.addEventListener("change", populateDepartments);

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    msg.className = "banner hidden";
    const payload = {
      employee_name: document.getElementById("employee_name").value.trim(),
      employee_id: document.getElementById("employee_id").value.trim(),
      organization_code: orgSel.value,
      department_code: deptSel.value,
      designation: document.getElementById("designation").value.trim(),
      email: document.getElementById("email").value.trim(),
      password: document.getElementById("password").value,
      organization_access_code: document.getElementById("organization_access_code").value,
    };

    try {
      const res = await window.CipherAPI.apiFetch("/api/auth/register", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      showMsg(res.message + ` (Status: ${res.status})`, true);
      form.reset();
      populateDepartments();
    } catch (err) {
      showMsg(err.message || "Registration failed", false);
    }
  });

  init();
})();
