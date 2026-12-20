/* Administrator Dashboard controller */
(function () {
  let profile = null;
  let selectedOrgId = null;

  function el(id) { return document.getElementById(id); }

  function showBanner(msg, ok = true) {
    const b = el("admin-banner");
    b.textContent = msg;
    b.className = `banner ${ok ? "banner-ok" : "banner-bad"}`;
  }

  function orgQuery() {
    return selectedOrgId ? `?organization_id=${selectedOrgId}` : "";
  }

  function showTab(tabId, title) {
    for (const id of ["tab-overview", "tab-users", "tab-alerts", "tab-vault", "tab-honeypot", "tab-audit", "tab-orgs", "tab-policy"]) {
      el(id).classList.toggle("hidden", id !== `tab-${tabId}`);
    }
    el("admin-title").textContent = title;
  }

  async function loadMetrics() {
    const m = await window.CipherAPI.apiFetch(`/api/admin/metrics${orgQuery()}`);
    el("admin-org-label").textContent = ` · ${m.organization.name} (${m.organization.code})`;

    const vBadge = el("admin-vault-badge");
    vBadge.textContent = m.vault_status;
    vBadge.className = `badge ${m.vault_locked ? "badge-bad" : "badge-ok"}`;

    const aBadge = el("admin-audit-badge");
    aBadge.textContent = m.audit_integrity;
    aBadge.className = `badge ${m.audit_integrity.startsWith("Integrity Verified") ? "badge-ok" : "badge-bad"}`;

    const vStatusBanner = el("admin-vault-status-banner");
    vStatusBanner.textContent = m.vault_locked
      ? "Vault Status: EMERGENCY LOCKED — all department vault access is blocked."
      : "Vault Status: ACTIVE — department vaults are operational.";
    vStatusBanner.className = `banner ${m.vault_locked ? "banner-bad" : "banner-ok"}`;

    const tiles = [
      ["Total Employees", m.total_employees],
      ["Pending Registrations", m.pending_registrations],
      ["Approved Accounts", m.approved_accounts],
      ["Active Accounts", m.active_accounts],
      ["Total Emails", m.total_emails],
      ["Critical Emails", m.critical_emails],
      ["Suspicious Logins", m.suspicious_login_attempts],
      ["Honeypot Alerts", m.honeypot_alerts],
      ["Open Alerts", m.open_alerts],
      ["Vault Status", m.vault_status],
      ["Audit Integrity", m.audit_integrity],
    ];
    const grid = el("metrics-grid");
    grid.replaceChildren();
    for (const [label, val] of tiles) {
      const tile = document.createElement("div");
      tile.className = "metric-tile";
      const l = document.createElement("div");
      l.className = "metric-label";
      l.textContent = label;
      const v = document.createElement("div");
      v.className = "metric-value";
      v.textContent = String(val);
      tile.append(l, v);
      grid.appendChild(tile);
    }
  }

  async function loadUsers() {
    if (!profile.permissions.includes("user.approve") && !profile.permissions.includes("user.manage")) return;
    const data = await window.CipherAPI.apiFetch(`/api/admin/users${orgQuery()}`);
    const tbody = el("admin-users-body");
    tbody.replaceChildren();
    const depts = data.departments || [];

    for (const u of data.users) {
      const tr = document.createElement("tr");
      const tdEmp = document.createElement("td");
      tdEmp.textContent = `${u.employee_name} (${u.employee_id})`;

      const tdEmail = document.createElement("td");
      tdEmail.textContent = u.email;

      const tdDept = document.createElement("td");
      if (profile.permissions.includes("user.assign_department")) {
        const dSel = document.createElement("select");
        for (const d of depts) {
          const opt = document.createElement("option");
          opt.value = d.code;
          opt.textContent = d.code;
          if (d.code === u.department_code) opt.selected = true;
          dSel.appendChild(opt);
        }
        dSel.addEventListener("change", async () => {
          await window.CipherAPI.apiFetch(`/api/admin/users/${u.id}`, {
            method: "PATCH",
            body: JSON.stringify({ department_code: dSel.value }),
          });
          showBanner(`Updated department for ${u.email}`, true);
        });
        tdDept.appendChild(dSel);
      } else {
        tdDept.textContent = u.department_code;
      }

      const tdRole = document.createElement("td");
      if (profile.permissions.includes("role.manage")) {
        const rSel = document.createElement("select");
        for (const rName of ["employee", "dept_admin", "org_admin", "super_admin"]) {
          if (rName === "super_admin" && profile.role !== "super_admin") continue;
          const opt = document.createElement("option");
          opt.value = rName;
          opt.textContent = rName;
          if (rName === u.role) opt.selected = true;
          rSel.appendChild(opt);
        }
        rSel.addEventListener("change", async () => {
          try {
            await window.CipherAPI.apiFetch(`/api/admin/users/${u.id}`, {
              method: "PATCH",
              body: JSON.stringify({ role_name: rSel.value }),
            });
            showBanner(`Updated role for ${u.email}`, true);
          } catch (err) {
            showBanner(err.message, false);
            loadUsers();
          }
        });
        tdRole.appendChild(rSel);
      } else {
        tdRole.textContent = u.role;
      }

      const tdStatus = document.createElement("td");
      const sBadge = document.createElement("span");
      sBadge.className = `badge ${u.status === "active" || u.status === "approved" ? "badge-ok" : u.status === "pending" ? "badge-warn" : "badge-bad"}`;
      sBadge.textContent = u.status;
      tdStatus.appendChild(sBadge);
      const isTempLocked = u.locked_until && new Date(u.locked_until + "Z") > new Date();
      if (isTempLocked) {
        const lBadge = document.createElement("span");
        lBadge.className = "badge badge-bad";
        lBadge.textContent = "LOCKED";
        tdStatus.appendChild(lBadge);
      }

      const tdAct = document.createElement("td");
      tdAct.className = "btn-row";
      if (u.status === "pending") {
        const appBtn = document.createElement("button");
        appBtn.className = "btn btn-primary btn-sm";
        appBtn.textContent = "Approve";
        appBtn.addEventListener("click", async () => {
          await window.CipherAPI.apiFetch(`/api/admin/users/${u.id}/approve`, { method: "POST" });
          showBanner(`Approved ${u.email}`, true);
          await refreshAll();
        });
        const rejBtn = document.createElement("button");
        rejBtn.className = "btn btn-danger btn-sm";
        rejBtn.textContent = "Reject";
        rejBtn.addEventListener("click", async () => {
          await window.CipherAPI.apiFetch(`/api/admin/users/${u.id}/reject`, { method: "POST" });
          showBanner(`Rejected ${u.email}`, true);
          await refreshAll();
        });
        tdAct.append(appBtn, rejBtn);
      } else if (u.id !== profile.id && profile.permissions.includes("user.manage")) {
        if (isTempLocked) {
          const unlockBtn = document.createElement("button");
          unlockBtn.className = "btn btn-warn btn-sm";
          unlockBtn.textContent = "Unlock";
          unlockBtn.addEventListener("click", async () => {
            await window.CipherAPI.apiFetch(`/api/admin/users/${u.id}`, {
              method: "PATCH",
              body: JSON.stringify({ status: "active" }),
            });
            showBanner(`Unlocked ${u.email}`, true);
            await refreshAll();
          });
          tdAct.appendChild(unlockBtn);
        }
        const toggleBtn = document.createElement("button");
        const isSuspended = u.status === "suspended" || u.status === "disabled";
        toggleBtn.className = `btn btn-sm ${isSuspended ? "btn-primary" : "btn-danger"}`;
        toggleBtn.textContent = isSuspended ? "Activate" : "Suspend";
        toggleBtn.addEventListener("click", async () => {
          await window.CipherAPI.apiFetch(`/api/admin/users/${u.id}`, {
            method: "PATCH",
            body: JSON.stringify({ status: isSuspended ? "active" : "suspended" }),
          });
          await refreshAll();
        });
        tdAct.appendChild(toggleBtn);
      }

      tr.append(tdEmp, tdEmail, tdDept, tdRole, tdStatus, tdAct);
      tbody.appendChild(tr);
    }
  }

  async function loadAlerts() {
    if (!profile.permissions.includes("alert.view")) return;
    const data = await window.CipherAPI.apiFetch(`/api/admin/alerts${orgQuery()}`);
    const tbody = el("admin-alerts-body");
    tbody.replaceChildren();
    for (const a of data.alerts) {
      const tr = document.createElement("tr");
      const cols = [a.severity, a.alert_type, a.message, a.status, a.created_at.slice(0, 19).replace("T", " ")];
      for (const c of cols) {
        const td = document.createElement("td");
        td.textContent = c;
        tr.appendChild(td);
      }
      const tdAct = document.createElement("td");
      if (a.status !== "resolved") {
        const btn = document.createElement("button");
        btn.className = "btn btn-sm";
        btn.textContent = "Resolve";
        btn.addEventListener("click", async () => {
          await window.CipherAPI.apiFetch(`/api/admin/alerts/${a.id}/resolve`, {
            method: "POST",
            body: JSON.stringify({ status: "resolved" }),
          });
          await refreshAll();
        });
        tdAct.appendChild(btn);
      }
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }

    const [hp, la, vl] = await Promise.all([
      window.CipherAPI.apiFetch(`/api/admin/honeypot-events${orgQuery()}`),
      window.CipherAPI.apiFetch(`/api/admin/login-attempts${orgQuery()}`),
      window.CipherAPI.apiFetch(`/api/admin/vault-logs${orgQuery()}`),
    ]);

    const hpBody = el("admin-honeypot-body");
    hpBody.replaceChildren();
    for (const e of hp.events) {
      const tr = document.createElement("tr");
      for (const v of [e.decoy_reference, e.action, String(e.user_id || "-"), e.ip_address || "-", e.created_at.slice(0, 19).replace("T", " ")]) {
        const td = document.createElement("td"); td.textContent = v; tr.appendChild(td);
      }
      hpBody.appendChild(tr);
    }

    const laBody = el("admin-logins-body");
    laBody.replaceChildren();
    for (const l of la.attempts) {
      const tr = document.createElement("tr");
      for (const v of [l.email_attempted, l.success ? "SUCCESS" : "FAILED", l.failure_reason || "-", l.ip_address || "-", l.created_at.slice(0, 19).replace("T", " ")]) {
        const td = document.createElement("td"); td.textContent = v; tr.appendChild(td);
      }
      laBody.appendChild(tr);
    }

    const vlBody = el("admin-vault-logs-body");
    vlBody.replaceChildren();
    for (const v of vl.logs) {
      const tr = document.createElement("tr");
      for (const col of [v.action, v.success ? "YES" : "NO", String(v.user_id || "-"), v.ip_address || "-", v.created_at.slice(0, 19).replace("T", " ")]) {
        const td = document.createElement("td"); td.textContent = col; tr.appendChild(td);
      }
      vlBody.appendChild(tr);
    }
  }

  async function loadAuditLogs() {
    if (!profile.permissions.includes("audit.view")) return;
    const data = await window.CipherAPI.apiFetch(`/api/admin/audit-logs${orgQuery()}`);
    const tbody = el("admin-audit-body");
    tbody.replaceChildren();
    for (const l of data.logs) {
      const tr = document.createElement("tr");
      for (const v of [String(l.id), l.event_type, String(l.actor_user_id || "system"), l.details, l.record_hash.slice(0, 16) + "…", l.created_at.slice(0, 19).replace("T", " ")]) {
        const td = document.createElement("td");
        td.textContent = v;
        if (v.endsWith("…")) td.className = "mono";
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  async function loadOrgs() {
    if (!profile.permissions.includes("org.manage")) return;
    const data = await window.CipherAPI.apiFetch("/api/admin/organizations");
    const sel = el("org-switcher");
    sel.replaceChildren();
    const tbody = el("admin-orgs-body");
    tbody.replaceChildren();
    for (const o of data.organizations) {
      const opt = document.createElement("option");
      opt.value = String(o.id);
      opt.textContent = `${o.code} — ${o.name}`;
      if ((selectedOrgId || profile.organization.id) === o.id) opt.selected = true;
      sel.appendChild(opt);

      const tr = document.createElement("tr");
      for (const v of [String(o.id), o.code, o.name, o.status, o.vault_locked ? "LOCKED" : "ACTIVE"]) {
        const td = document.createElement("td"); td.textContent = v; tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  async function loadRoles() {
    if (!profile.permissions.includes("role.manage")) return;
    el("role-matrix-panel").classList.remove("hidden");
    const data = await window.CipherAPI.apiFetch("/api/admin/roles");
    const tbody = el("admin-roles-body");
    tbody.replaceChildren();
    const canEdit = profile.permissions.includes("org.manage");
    const allCodes = (data.all_permissions || []).map((p) => p.code);

    for (const r of data.roles) {
      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      tdName.textContent = r.name;
      const tdDesc = document.createElement("td");
      tdDesc.textContent = r.description;
      const tdPerms = document.createElement("td");

      if (canEdit && r.name !== "super_admin") {
        const wrap = document.createElement("div");
        wrap.className = "btn-row";
        const boxes = [];
        for (const code of allCodes) {
          const lbl = document.createElement("label");
          lbl.className = "checkbox-row";
          const cb = document.createElement("input");
          cb.type = "checkbox";
          cb.value = code;
          cb.checked = r.permissions.includes(code);
          boxes.push(cb);
          const span = document.createElement("span");
          span.textContent = code;
          lbl.append(cb, span);
          wrap.appendChild(lbl);
        }
        const saveBtn = document.createElement("button");
        saveBtn.className = "btn btn-primary btn-sm";
        saveBtn.textContent = "Save";
        saveBtn.addEventListener("click", async () => {
          const selected = boxes.filter((b) => b.checked).map((b) => b.value);
          try {
            await window.CipherAPI.apiFetch(`/api/admin/roles/${r.name}/permissions`, {
              method: "PUT",
              body: JSON.stringify({ permissions: selected }),
            });
            showBanner(`Updated permissions for ${r.name}`, true);
            await loadRoles();
          } catch (err) {
            showBanner(err.message, false);
          }
        });
        wrap.appendChild(saveBtn);
        tdPerms.appendChild(wrap);
      } else {
        tdPerms.textContent = r.permissions.join(", ");
      }

      tr.append(tdName, tdDesc, tdPerms);
      tbody.appendChild(tr);
    }
  }

  async function refreshAll() {
    await Promise.all([loadMetrics(), loadUsers(), loadRoles(), loadAlerts(), loadAuditLogs(), loadOrgs()]);
  }

  function wireEvents() {
    document.querySelectorAll("#admin-nav .nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#admin-nav .nav-item").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        showTab(btn.dataset.tab, btn.textContent.trim());
      });
    });

    el("admin-logout-btn").addEventListener("click", async () => {
      await window.CipherAPI.apiFetch("/api/auth/logout", { method: "POST" });
      window.location.href = "/login.html";
    });
    el("admin-refresh-btn").addEventListener("click", refreshAll);

    el("org-switcher").addEventListener("change", () => {
      selectedOrgId = Number(el("org-switcher").value);
      refreshAll();
    });

    el("trigger-lock-btn").addEventListener("click", async () => {
      const reason = el("lock-reason").value.trim() || "Emergency security lock";
      try {
        await window.CipherAPI.apiFetch(`/api/vault/emergency-lock${orgQuery()}`, {
          method: "POST",
          body: JSON.stringify({ reason }),
        });
        showBanner("Emergency Vault Lock activated.", true);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, false);
      }
    });

    el("recover-lock-btn").addEventListener("click", async () => {
      const admin_password = el("unlock-admin-pw").value;
      const reason = el("unlock-reason").value.trim() || "Verified recovery";
      try {
        await window.CipherAPI.apiFetch(`/api/vault/emergency-unlock${orgQuery()}`, {
          method: "POST",
          body: JSON.stringify({ admin_password, reason }),
        });
        el("unlock-admin-pw").value = "";
        showBanner("Shadow Vault recovered and unlocked.", true);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, false);
      }
    });

    el("verify-chain-btn").addEventListener("click", async () => {
      const res = await window.CipherAPI.apiFetch("/api/admin/audit-verify");
      showBanner(`Audit Chain Verification: ${res.status}`, res.intact);
    });

    el("create-org-btn").addEventListener("click", async () => {
      const name = el("new-org-name").value.trim();
      const code = el("new-org-code").value.trim();
      if (!name || !code) return showBanner("Name and code are required", false);
      try {
        const res = await window.CipherAPI.apiFetch("/api/admin/organizations", {
          method: "POST",
          body: JSON.stringify({ name, code }),
        });
        el("new-org-name").value = "";
        el("new-org-code").value = "";
        showBanner(`Created org ${res.code}. Access Code (copy now): ${res.access_code}`, true);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, false);
      }
    });
  }

  async function setupPolicy() {
    if (!profile.permissions.includes("role.manage")) {
      el("nav-policy-tab").classList.add("hidden");
      return;
    }
    const sel = el("policy-select");
    try {
      const p = await window.CipherAPI.apiFetch("/api/policy");
      sel.value = p.sensitive_policy;
      el("policy-desc").textContent = p.description;
    } catch (err) {
      showBanner(err.message, false);
    }
    el("policy-save-btn").addEventListener("click", async () => {
      try {
        const p = await window.CipherAPI.apiFetch("/api/policy", {
          method: "PUT",
          body: JSON.stringify({ sensitive_policy: sel.value }),
        });
        el("policy-desc").textContent = p.description;
        showBanner("Security policy updated and recorded in the audit trail.", true);
      } catch (err) {
        showBanner(err.message, false);
      }
    });
  }

  async function init() {
    try {
      profile = await window.CipherAPI.apiFetch("/api/auth/me");
    } catch (_) {
      window.location.href = "/login.html";
      return;
    }
    if (!["super_admin", "org_admin", "dept_admin"].includes(profile.role)) {
      window.location.href = "/dashboard.html";
      return;
    }
    selectedOrgId = profile.organization.id;
    el("admin-name").textContent = profile.employee_name;
    el("admin-meta").textContent = `${profile.role} · ${profile.department.code}`;
    if (profile.permissions.includes("org.manage")) {
      el("org-switcher-wrap").classList.remove("hidden");
      el("nav-orgs-tab").classList.remove("hidden");
    }
    wireEvents();
    await setupPolicy();
    await refreshAll();
  }

  init();
})();
