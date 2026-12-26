/* Main Employee Workspace controller: E2EE mailbox, Compose, Reader, Watermark, DLP, Decoy, Entropy. */
(function () {
  let profile = null;
  let keyBundle = null; // { x25519PubB64, ed25519PubB64, x25519PrivateKey, ed25519PrivateKey }
  let directory = [];
  let currentFilter = { folder: "inbox", priority: null };
  let currentMailList = [];
  let activeEmailId = null;
  let activeDraftId = null;
  let activeCekKey = null;
  let pendingSendContext = null;
  let orgPolicy = { sensitive_policy: "warn", can_override: false };
  let sensitiveAck = false;
  let previewObjectUrls = [];

  function el(id) { return document.getElementById(id); }

  function showBanner(msg, ok = true) {
    const b = el("global-banner");
    b.textContent = msg;
    b.className = `banner ${ok ? "banner-ok" : "banner-bad"}`;
  }
  function hideBanner() { el("global-banner").className = "banner hidden"; }

  function clearPreviewUrls() {
    for (const u of previewObjectUrls) URL.revokeObjectURL(u);
    previewObjectUrls = [];
  }

  function showView(viewId, title, subtitle = "") {
    const targetId = viewId.startsWith("view-") ? viewId : `view-${viewId}`;
    for (const id of ["view-overview", "view-mailbox", "view-reader", "view-compose", "view-vault", "view-security", "view-decoy"]) {
      el(id).classList.toggle("hidden", id !== targetId);
    }
    el("view-title").textContent = title;
    const defaultSubs = {
      "view-overview": "Security summary and protected workspace status.",
      "view-mailbox": "Your secure inbox, always protected.",
      "view-compose": "Client-side AES-256-GCM encryption & Ed25519 signing.",
      "view-vault": "Department-isolated confidential storage.",
      "view-security": "Browser key store & Shannon entropy diagnostics.",
      "view-decoy": "Isolated honeypot environment with active monitoring.",
    };
    el("view-subtitle").textContent = subtitle || defaultSubs[targetId] || "";
    clearPreviewUrls();
  }

  function setActiveNav(selector) {
    document.querySelectorAll("#sidebar-nav .nav-item").forEach((b) => b.classList.remove("active"));
    const target = document.querySelector(selector);
    if (target) target.classList.add("active");
  }

  function getInitials(name) {
    return (name || "U")
      .trim()
      .split(/\s+/)
      .slice(0, 2)
      .map((p) => p[0] ? p[0].toUpperCase() : "")
      .join("") || "U";
  }

  async function loadOverview() {
    if (!profile) return;
    try {
      const ov = await window.CipherAPI.apiFetch("/api/auth/overview");
      el("ov-welcome-name").textContent = profile.employee_name;
      el("ov-total-emails").textContent = String(ov.emails.total);
      el("ov-unread-sub").textContent = `${ov.emails.unread} unread in Inbox`;
      el("ov-sent-emails").textContent = String(ov.emails.sent);
      el("ov-draft-sub").textContent = `${ov.emails.drafts} drafts saved`;
      el("ov-encrypted-pct").textContent = `${ov.emails.encrypted_pct}%`;
      el("ov-vault-records").textContent = String(ov.vault.records);
      el("ov-vault-dept-sub").textContent = ov.vault.locked ? "EMERGENCY LOCKED" : `${ov.vault.department_code} Dept Vault`;

      const inboxBadge = el("nav-inbox-count");
      inboxBadge.textContent = String(ov.emails.unread);
      inboxBadge.classList.toggle("hidden", ov.emails.unread <= 0);

      const secCard = el("ov-security-card");
      const secText = el("ov-security-text");
      if (ov.vault.locked) {
        secCard.classList.add("locked");
        secText.textContent = "Vault Emergency Locked";
      } else if (ov.monitoring.open_alerts && ov.monitoring.open_alerts > 0) {
        secCard.classList.add("locked");
        secText.textContent = `${ov.monitoring.open_alerts} Open Security Alert${ov.monitoring.open_alerts === 1 ? "" : "s"}`;
      } else {
        secCard.classList.remove("locked");
        secText.textContent = "All Systems Secure";
      }

      if (ov.honeypot.events !== null) {
        el("ov-honeypot-stat").textContent = `${ov.honeypot.traps_active} Traps · ${ov.honeypot.events} Events`;
      } else {
        el("ov-honeypot-stat").textContent = `${ov.honeypot.traps_active} Decoy Traps Active`;
      }

      if (ov.monitoring.open_alerts !== null) {
        el("ov-monitoring-stat").textContent = ov.monitoring.open_alerts === 0
          ? "No active threats"
          : `${ov.monitoring.open_alerts} active alert${ov.monitoring.open_alerts === 1 ? "" : "s"}`;
      } else {
        el("ov-monitoring-stat").textContent = "Real-Time Protection Active";
      }

      el("ov-audit-stat").textContent = ov.audit.status;
      el("ov-audit-seal").classList.toggle("bad", ov.audit.intact === false);
      renderRecentEmails();
    } catch (_) {
      /* keep overview resilient if a transient error occurs */
    }
  }

  function renderRecentEmails() {
    const list = el("ov-recent-list");
    if (!list) return;
    list.replaceChildren();
    const recent = currentMailList.slice(0, 5);
    if (!recent.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No emails yet. Click Compose Mail to send your first encrypted message.";
      list.appendChild(p);
      return;
    }
    for (const m of recent) {
      const row = document.createElement("div");
      row.className = "recent-row";
      row.addEventListener("click", () => openEmail(m));

      const dot = document.createElement("span");
      dot.className = `badge badge-${m.priority}`;
      dot.textContent = m.priority === "critical" ? "!" : m.priority === "important" ? "★" : "●";

      const title = document.createElement("div");
      title.className = "recent-row-title";
      title.textContent = m._subject;

      const meta = document.createElement("div");
      meta.className = "recent-row-sub";
      meta.textContent = (m.sent_at || m.created_at).slice(0, 16).replace("T", " ");

      row.append(dot, title, meta);
      list.appendChild(row);
    }
  }

  function updateKeyBadge() {
    const badge = el("key-status-badge");
    const main = el("key-status-main");
    const sub = el("key-status-sub");
    if (keyBundle) {
      badge.className = "key-status-pill unlocked";
      if (main) main.textContent = "E2EE Keys Unlocked";
      if (sub) sub.textContent = "(Ready to Encrypt/Verify)";
    } else {
      badge.className = "key-status-pill locked";
      if (main) main.textContent = "Keys Locked";
      if (sub) sub.textContent = "(Unlock to Decrypt/Sign)";
    }
    renderKeyInfo();
  }

  function renderKeyInfo() {
    const box = el("my-keys-info");
    if (!profile) return;
    const xk = profile.keys && profile.keys.x25519;
    const ek = profile.keys && profile.keys.ed25519;
    box.textContent = xk && ek
      ? `X25519 FP: ${xk.fingerprint_sha256}\nEd25519 FP: ${ek.fingerprint_sha256}`
      : "No public keys registered on server yet. Click 'Manage / Unlock Keys' to generate your keypairs.";
  }

  async function openKeyModal(autoPrompt = false) {
    const hasLocal = await window.CipherCrypto.hasStoredKeys(profile.email);
    el("key-modal-title").textContent = hasLocal ? "Unlock Local Cryptographic Keys" : "Generate E2EE & Signing Keypairs";
    el("key-modal-sub").textContent = hasLocal
      ? "Enter your passphrase to unlock your encrypted private keys stored in browser IndexedDB."
      : "First-time setup: generate X25519 & Ed25519 keys in your browser. Only public keys are sent to the server.";
    el("key-reset-submit").classList.toggle("hidden", !hasLocal);
    el("key-modal-msg").className = "banner hidden";
    if (!autoPrompt || !keyBundle) {
      el("key-modal").classList.remove("hidden");
    }
  }

  async function _registerPublicKeysOnServer() {
    const serverX = profile.keys && profile.keys.x25519 && profile.keys.x25519.public_key;
    const serverE = profile.keys && profile.keys.ed25519 && profile.keys.ed25519.public_key;
    if (serverX !== keyBundle.x25519PubB64 || serverE !== keyBundle.ed25519PubB64) {
      const reg = await window.CipherAPI.apiFetch("/api/auth/keys", {
        method: "POST",
        body: JSON.stringify({
          x25519_public_key: keyBundle.x25519PubB64,
          ed25519_public_key: keyBundle.ed25519PubB64,
        }),
      });
      profile.keys = reg;
    }
  }

  async function handleKeyModalSubmit() {
    const pass = el("key-passphrase").value;
    const msg = el("key-modal-msg");
    try {
      const hasLocal = await window.CipherCrypto.hasStoredKeys(profile.email);
      if (hasLocal) {
        keyBundle = await window.CipherCrypto.loadKeyPairs(profile.email, pass);
      } else {
        keyBundle = await window.CipherCrypto.generateAndStoreKeyPairs(profile.email, pass);
      }
      await _registerPublicKeysOnServer();
      el("key-passphrase").value = "";
      el("key-modal").classList.add("hidden");
      updateKeyBadge();
      showBanner("Client-side X25519 & Ed25519 keys unlocked.", true);
      await loadDirectory();
      await loadMailbox();
      await loadOverview();
    } catch (err) {
      msg.textContent = err.message;
      msg.className = "banner banner-bad";
    }
  }

  async function handleKeyResetSubmit() {
    const pass = el("key-passphrase").value;
    const msg = el("key-modal-msg");
    if (!pass || pass.length < 6) {
      msg.textContent = "Enter a new key passphrase (at least 6 characters) before resetting.";
      msg.className = "banner banner-bad";
      return;
    }
    if (!window.confirm("Replace your browser's stored keys with a new keypair? Previously received emails encrypted to your old key cannot be decrypted without a backup.")) {
      return;
    }
    try {
      await window.CipherCrypto.deleteStoredKeys(profile.email);
      keyBundle = await window.CipherCrypto.generateAndStoreKeyPairs(profile.email, pass);
      await _registerPublicKeysOnServer();
      el("key-passphrase").value = "";
      el("key-modal").classList.add("hidden");
      updateKeyBadge();
      showBanner("New X25519 & Ed25519 keypairs generated and registered.", true);
      await loadDirectory();
      await loadMailbox();
      await loadOverview();
    } catch (err) {
      msg.textContent = err.message;
      msg.className = "banner banner-bad";
    }
  }

  async function loadDirectory() {
    const data = await window.CipherAPI.apiFetch("/api/auth/directory");
    directory = data.employees || [];
    const sel = el("compose-recipients");
    sel.replaceChildren();
    for (const emp of directory) {
      const opt = document.createElement("option");
      opt.value = String(emp.id);
      const hasKey = emp.keys && emp.keys.x25519;
      opt.textContent = `${emp.employee_name} (${emp.department_code}) <${emp.email}>${hasKey ? "" : " [No Key Yet]"}`;
      opt.disabled = !hasKey;
      sel.appendChild(opt);
    }
  }

  async function decryptPreviewIfPossible(item) {
    if (item.is_burned) {
      return { subject: "[Burned / Access Revoked]", body: "", sigOk: null };
    }
    if (item.burn_pending) {
      return { subject: "[Burn-After-Reading: Click to Open Once]", body: "", sigOk: null };
    }
    if (!keyBundle || !item.key_wrap || !item.ciphertext) {
      return { subject: "[Encrypted — Unlock Keys to View]", body: "", sigOk: null };
    }
    try {
      const res = await window.CipherCrypto.decryptAndVerifyEmail({
        emailRecord: item,
        orgId: profile.organization.id,
        x25519PrivateKey: keyBundle.x25519PrivateKey,
      });
      return {
        subject: res.envelope.subject || "(No Subject)",
        body: res.envelope.body || "",
        sigOk: res.signatureVerified,
      };
    } catch (_) {
      return { subject: "[Unable to Decrypt with Current Key]", body: "", sigOk: false };
    }
  }

  async function loadMailbox() {
    const params = new URLSearchParams();
    if (currentFilter.folder) params.set("folder", currentFilter.folder);
    if (currentFilter.priority) params.set("priority", currentFilter.priority);
    const confVal = el("filter-confidential").value;
    if (confVal) params.set("confidential", confVal);

    const data = await window.CipherAPI.apiFetch(`/api/emails?${params.toString()}`);
    currentMailList = [];
    for (const item of data.emails || []) {
      const preview = await decryptPreviewIfPossible(item);
      currentMailList.push({ ...item, _subject: preview.subject, _body: preview.body, _sigOk: preview.sigOk });
    }
    renderMailboxTable();
    if (currentFilter.folder === "inbox" && !currentFilter.priority) {
      renderRecentEmails();
    }
  }

  function _svgEl(pathMarkup, cls = "badge-ico") {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2.2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("class", cls);
    svg.setAttribute("aria-hidden", "true");
    svg.innerHTML = pathMarkup;
    return svg;
  }

  function renderMailboxTable() {
    const tbody = el("mail-table-body");
    const q = el("mail-search").value.trim().toLowerCase();
    const filtered = currentMailList.filter((m) => {
      if (!q) return true;
      return (
        m._subject.toLowerCase().includes(q) ||
        m._body.toLowerCase().includes(q) ||
        m.sender.employee_name.toLowerCase().includes(q) ||
        m.sender.email.toLowerCase().includes(q)
      );
    });

    tbody.replaceChildren();
    if (!filtered.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "muted";
      td.textContent = "No emails in this view.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const m of filtered) {
      const tr = document.createElement("tr");
      tr.className = `mail-row ${m.is_read ? "" : "unread"}`;
      tr.addEventListener("click", () => openEmail(m));

      // Sender with circular initials avatar
      const tdSender = document.createElement("td");
      const sWrap = document.createElement("div");
      sWrap.className = "sender-cell";
      const av = document.createElement("span");
      av.className = "sender-avatar";
      av.textContent = getInitials(m.sender.employee_name);
      const sMeta = document.createElement("div");
      const sName = document.createElement("div");
      sName.className = "sender-name";
      sName.textContent = m.sender.employee_name;
      const sEmail = document.createElement("div");
      sEmail.className = "sender-email";
      sEmail.textContent = `(${m.sender.email})`;
      sMeta.append(sName, sEmail);
      sWrap.append(av, sMeta);
      tdSender.appendChild(sWrap);

      // Subject with crisp paperclip icon for attachments
      const tdSubj = document.createElement("td");
      const subjWrap = document.createElement("span");
      subjWrap.className = "subject-cell";
      const subjText = document.createElement("span");
      subjText.textContent = m._subject;
      subjWrap.appendChild(subjText);
      if (m.attachment_count) {
        subjWrap.appendChild(
          _svgEl('<path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"/>', "att-clip")
        );
      }
      tdSubj.appendChild(subjWrap);

      const tdPrio = document.createElement("td");
      const pBadge = document.createElement("span");
      pBadge.className = `badge badge-${m.priority}`;
      pBadge.textContent = m.priority;
      tdPrio.appendChild(pBadge);

      const tdSec = document.createElement("td");
      const secWrap = document.createElement("div");
      secWrap.className = "sec-stack";
      if (m.is_confidential) {
        const cb = document.createElement("span");
        cb.className = "badge badge-warn";
        cb.appendChild(_svgEl('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'));
        cb.appendChild(document.createTextNode("Confidential"));
        secWrap.appendChild(cb);
      }
      if (m.burn_mode !== "none") {
        const bb = document.createElement("span");
        bb.className = "badge badge-burn";
        bb.appendChild(_svgEl('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="15.5" x2="12.01" y2="15.5"/>'));
        bb.appendChild(document.createTextNode(m.burn_mode === "one_time" ? "Burn 1x" : "Burn Expiry"));
        secWrap.appendChild(bb);
      }
      if (m._sigOk === true) {
        const sb = document.createElement("span");
        sb.className = "badge badge-ok";
        sb.appendChild(_svgEl('<polyline points="20 6 9 17 4 12"/>'));
        sb.appendChild(document.createTextNode("Signed"));
        secWrap.appendChild(sb);
      } else if (m._sigOk === false) {
        const sb = document.createElement("span");
        sb.className = "badge badge-bad";
        sb.textContent = "Bad Sig";
        secWrap.appendChild(sb);
      }
      tdSec.appendChild(secWrap);

      const tdInt = document.createElement("td");
      const ib = document.createElement("span");
      const okInt = m.integrity_status === "Integrity Verified";
      ib.className = `badge ${okInt ? "badge-integrity-ok" : "badge-bad"}`;
      ib.appendChild(
        _svgEl(okInt ? '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/>' : '<circle cx="12" cy="12" r="9"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>')
      );
      ib.appendChild(document.createTextNode(m.integrity_status));
      tdInt.appendChild(ib);

      const tdTime = document.createElement("td");
      const ts = (m.sent_at || m.created_at).slice(0, 16);
      const tWrap = document.createElement("div");
      tWrap.className = "time-stack";
      const dEl = document.createElement("span");
      dEl.textContent = ts.slice(0, 10);
      const hEl = document.createElement("span");
      hEl.className = "muted";
      hEl.textContent = ts.slice(11, 16);
      tWrap.append(dEl, hEl);
      tdTime.appendChild(tWrap);

      tr.append(tdSender, tdSubj, tdPrio, tdSec, tdInt, tdTime);
      tbody.appendChild(tr);
    }
  }

  function renderWatermark(enabled) {
    const wm = el("reader-watermark");
    wm.replaceChildren();
    if (!enabled) {
      wm.classList.add("hidden");
      return;
    }
    const stamp = new Date().toISOString().slice(0, 19).replace("T", " ") + " UTC";
    const text = `${profile.employee_name} (${profile.employee_id}) · ${profile.organization.name} · ${stamp}`;
    for (let i = 0; i < 12; i++) {
      const span = document.createElement("span");
      span.textContent = text;
      wm.appendChild(span);
    }
    wm.classList.remove("hidden");
  }

  let activeReadContext = null;

  async function openEmail(summary) {
    hideBanner();
    if (!keyBundle) {
      await openKeyModal(false);
      return;
    }
    if (summary.status === "draft") {
      // Load into compose for editing
      try {
        const detail = await window.CipherAPI.apiFetch(`/api/emails/${summary.id}`);
        const dec = await window.CipherCrypto.decryptAndVerifyEmail({
          emailRecord: detail,
          orgId: profile.organization.id,
          x25519PrivateKey: keyBundle.x25519PrivateKey,
        });
        activeDraftId = detail.id;
        el("compose-subject").value = dec.envelope.subject || "";
        el("compose-body").value = dec.envelope.body || "";
        el("compose-confidential").checked = detail.is_confidential;
        el("compose-priority").value = detail.priority || "auto";
        el("compose-burn-mode").value = detail.burn_mode || "none";
        el("compose-burn-minutes-wrap").classList.toggle("hidden", detail.burn_mode !== "expiry");
        showView("compose", "Edit Encrypted Draft");
        return;
      } catch (err) {
        return showBanner(err.message, false);
      }
    }

    try {
      const detail = await window.CipherAPI.apiFetch(`/api/emails/${summary.id}`);
      activeEmailId = detail.id;
      const dec = await window.CipherCrypto.decryptAndVerifyEmail({
        emailRecord: detail,
        orgId: profile.organization.id,
        x25519PrivateKey: keyBundle.x25519PrivateKey,
      });
      activeCekKey = dec.cekKey;
      activeReadContext = { senderId: detail.sender.id, subject: dec.envelope.subject || "" };

      showView("reader", dec.envelope.subject || "(No Subject)", `From ${detail.sender.employee_name}`);
      el("reader-subject").textContent = dec.envelope.subject || "(No Subject)";
      el("reader-meta").textContent = `From: ${detail.sender.employee_name} (${detail.sender.employee_id}) <${detail.sender.email}> · ${(detail.sent_at || detail.created_at).slice(0, 19).replace("T", " ")} UTC`;

      const badges = el("reader-badges");
      badges.replaceChildren();
      const addBadge = (text, cls) => {
        const s = document.createElement("span");
        s.className = `badge ${cls}`;
        s.textContent = text;
        badges.appendChild(s);
      };
      addBadge(detail.priority, `badge-${detail.priority}`);
      addBadge(dec.shaVerified ? "Integrity Verified" : "Integrity Failed", dec.shaVerified ? "badge-ok" : "badge-bad");
      addBadge(dec.signatureVerified ? "Signature Verified (Ed25519)" : dec.signatureLabel, dec.signatureVerified ? "badge-ok" : "badge-bad");
      if (detail.is_confidential) addBadge("Confidential · Watermarked", "badge-warn");

      const burnNotice = el("reader-burn-notice");
      if (detail.burn_mode !== "none") {
        burnNotice.textContent = `Burn-After-Reading (${detail.burn_mode}): ${detail.burn_notice}`;
        burnNotice.classList.remove("hidden");
      } else {
        burnNotice.classList.add("hidden");
      }

      el("reader-body").textContent = dec.envelope.body || "";
      renderWatermark(detail.is_confidential);

      const isSender = detail.sender.id === profile.id;
      el("reader-ack-btn").classList.toggle("hidden", isSender);
      el("reader-revoke-burn-btn").classList.toggle("hidden", !isSender || detail.burn_mode === "none" || detail.burn_revoked);

      // Attachments
      const attSection = el("reader-attachments");
      const attList = el("reader-att-list");
      const attPrev = el("reader-att-preview");
      attList.replaceChildren();
      attPrev.replaceChildren();
      if (detail.attachments && detail.attachments.length) {
        attSection.classList.remove("hidden");
        for (const a of detail.attachments) {
          const row = document.createElement("div");
          row.className = "btn-row";
          const label = document.createElement("span");
          label.textContent = `${a.safe_filename} (${a.size_bytes} bytes · SHA-256: ${a.sha256.slice(0, 12)}…)`;
          const dlBtn = document.createElement("button");
          dlBtn.className = "btn btn-sm";
          dlBtn.textContent = "Decrypt & View/Download";
          dlBtn.addEventListener("click", () => viewOrDownloadAttachment(a));
          row.append(label, dlBtn);
          attList.appendChild(row);
        }
      } else {
        attSection.classList.add("hidden");
      }

      // Tracking
      const tBody = el("reader-tracking-body");
      tBody.replaceChildren();
      for (const t of detail.tracking || []) {
        const tr = document.createElement("tr");
        const cols = [
          `${t.employee_name} <${t.email}>`,
          t.delivery_status,
          t.read_at ? t.read_at.slice(0, 19).replace("T", " ") : "Unread",
          String(t.read_count),
          t.acknowledged_at ? t.acknowledged_at.slice(0, 19).replace("T", " ") : "Pending",
        ];
        for (const c of cols) {
          const td = document.createElement("td");
          td.textContent = c;
          tr.appendChild(td);
        }
        tBody.appendChild(tr);
      }
    } catch (err) {
      showBanner(err.message, false);
    }
  }

  async function viewOrDownloadAttachment(att) {
    try {
      const res = await window.CipherAPI.apiFetch(`/api/attachments/${att.id}`, { rawResponse: true });
      const cipherBuf = await res.arrayBuffer();
      const plainBytes = await window.CipherCrypto.decryptAttachmentBytes(
        activeCekKey,
        cipherBuf,
        att.nonce,
        att.sha256
      );
      const blob = new Blob([plainBytes], { type: att.content_type || "application/octet-stream" });
      const objUrl = URL.createObjectURL(blob);
      previewObjectUrls.push(objUrl);

      const prev = el("reader-att-preview");
      prev.replaceChildren();
      if ((att.content_type || "").startsWith("image/")) {
        const img = document.createElement("img");
        img.src = objUrl;
        img.alt = att.safe_filename;
        img.className = "preview-img";
        prev.appendChild(img);
      } else if (att.content_type === "application/pdf" || (att.content_type || "").startsWith("text/")) {
        const frame = document.createElement("iframe");
        frame.src = objUrl;
        frame.className = "preview-frame";
        prev.appendChild(frame);
      }

      const dlLink = document.createElement("a");
      dlLink.href = objUrl;
      dlLink.download = att.safe_filename;
      dlLink.className = "btn btn-primary btn-sm";
      dlLink.textContent = `Save Decrypted ${att.safe_filename}`;
      prev.appendChild(dlLink);
      showBanner(`Attachment '${att.safe_filename}' verified (SHA-256) and decrypted in memory.`, true);
    } catch (err) {
      showBanner("Attachment error: " + err.message, false);
    }
  }

  function updateLiveRules() {
    const subj = el("compose-subject").value;
    const body = el("compose-body").value;
    const detectedPrio = window.CipherRules.classifyPriority(subj, body);
    el("auto-priority-label").textContent = detectedPrio;

    const findings = window.CipherRules.detectSensitiveInfo(subj, body);
    const dlpBox = el("compose-dlp-preview");
    if (findings.length) {
      dlpBox.textContent = `Sensitive Info Warning (${findings.length}): ${findings.map((f) => f.category).join(", ")}`;
      dlpBox.classList.remove("hidden");
    } else {
      dlpBox.classList.add("hidden");
    }
  }

  function configureDlpModal() {
    const policy = orgPolicy.sensitive_policy;
    const note = el("dlp-policy-note");
    const send = el("dlp-confirm-send");
    const mark = el("dlp-mark-confidential");
    send.classList.remove("hidden");
    mark.classList.remove("hidden");
    if (policy === "require_confidential") {
      note.textContent = "Organization policy: sensitive information may only be sent as Confidential (watermarked).";
      send.classList.add("hidden");
    } else if (policy === "block" && !orgPolicy.can_override) {
      note.textContent = "Organization policy BLOCKS sending sensitive information. Remove it, or store it in the Shadow Vault.";
      send.classList.add("hidden");
      mark.classList.add("hidden");
    } else if (policy === "block") {
      note.textContent = "Organization policy blocks sensitive information. As an authorized administrator you may override with acknowledgement (logged in the audit trail).";
    } else {
      note.textContent = "Organization policy: acknowledge the warning before sending. The acknowledgement is recorded in the audit trail.";
    }
  }

  async function executeComposeSubmit(mode) {
    if (!keyBundle) {
      await openKeyModal(false);
      return;
    }
    const sel = el("compose-recipients");
    const chosenIds = Array.from(sel.selectedOptions).map((o) => Number(o.value));
    if (mode === "sent" && !chosenIds.length) {
      return showBanner("Select at least one authorized recipient within your organization.", false);
    }

    const recipients = chosenIds.map((id) => {
      const emp = directory.find((u) => u.id === id);
      return { id, x25519PublicKey: emp.keys.x25519.public_key };
    });

    const subject = el("compose-subject").value;
    const body = el("compose-body").value;
    const manualPrio = el("compose-priority").value;
    const priority = manualPrio === "auto" ? window.CipherRules.classifyPriority(subject, body) : manualPrio;
    const burnMode = el("compose-burn-mode").value;
    let burnExpiresAt = null;
    if (burnMode === "expiry") {
      const mins = Math.max(1, Number(el("compose-burn-minutes").value || 30));
      burnExpiresAt = new Date(Date.now() + mins * 60000).toISOString();
    }

    const attInput = el("compose-attachment");
    const attFiles = Array.from(attInput.files || []);

    try {
      const { cekKey, payload } = await window.CipherCrypto.encryptAndSignEmail({
        orgId: profile.organization.id,
        senderId: profile.id,
        subject,
        body,
        attachmentNames: attFiles.map((f) => f.name),
        recipients,
        senderX25519PubB64: keyBundle.x25519PubB64,
        ed25519PrivateKey: keyBundle.ed25519PrivateKey,
        ed25519KeyId: profile.keys.ed25519.id,
      });

      const fullPayload = {
        ...payload,
        status: mode,
        priority,
        is_confidential: el("compose-confidential").checked,
        sensitive_detected: window.CipherRules.detectSensitiveInfo(subject, body).length > 0,
        sensitive_acknowledged: sensitiveAck,
        burn_mode: burnMode,
        burn_expires_at: burnExpiresAt,
      };

      const saved = activeDraftId
        ? await window.CipherAPI.apiFetch(`/api/emails/${activeDraftId}`, { method: "PUT", body: JSON.stringify(fullPayload) })
        : await window.CipherAPI.apiFetch("/api/emails", { method: "POST", body: JSON.stringify(fullPayload) });

      for (const attFile of attFiles) {
        const buf = await attFile.arrayBuffer();
        const encAtt = await window.CipherCrypto.encryptAttachmentBytes(cekKey, buf);
        const fd = new FormData();
        fd.append("file", new Blob([encAtt.cipherBytes]), "encrypted.bin");
        fd.append("safe_filename", attFile.name);
        fd.append("content_type", attFile.type || "application/octet-stream");
        fd.append("nonce", encAtt.nonceB64);
        fd.append("expected_sha256", encAtt.sha256);
        await window.CipherAPI.apiFetch(`/api/emails/${saved.id}/attachments`, { method: "POST", body: fd });
      }

      activeDraftId = null;
      el("compose-form").reset();
      el("compose-dlp-preview").classList.add("hidden");
      showBanner(mode === "sent" ? "Encrypted & signed email delivered internally." : "Encrypted draft saved.", true);
      currentFilter = { folder: mode === "sent" ? "sent" : "drafts", priority: null };
      showView("mailbox", mode === "sent" ? "Sent" : "Drafts");
      await loadMailbox();
    } catch (err) {
      showBanner(err.message, false);
    }
  }

  async function loadDecoyInbox() {
    const tbody = el("decoy-body");
    el("decoy-reader").classList.add("hidden");
    const data = await window.CipherAPI.apiFetch("/api/honeypot/inbox");
    el("decoy-banner").textContent = data.notice;
    tbody.replaceChildren();
    for (const m of data.messages) {
      const tr = document.createElement("tr");
      tr.className = "mail-row";
      for (const val of [m.ref, m.from, m.subject, m.classification]) {
        const td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      }
      const tdAtt = document.createElement("td");
      if (m.fake_attachment) {
        const aBtn = document.createElement("button");
        aBtn.className = "btn btn-sm";
        aBtn.textContent = m.fake_attachment;
        aBtn.addEventListener("click", async (ev) => {
          ev.stopPropagation();
          const res = await window.CipherAPI.apiFetch(`/api/honeypot/attachment/${m.ref}`, { rawResponse: true });
          const text = await res.text();
          el("decoy-detail").textContent = text;
          el("decoy-reader").classList.remove("hidden");
        });
        tdAtt.appendChild(aBtn);
      } else {
        tdAtt.textContent = "—";
      }
      tr.appendChild(tdAtt);
      tr.addEventListener("click", async () => {
        const detail = await window.CipherAPI.apiFetch(`/api/honeypot/messages/${m.ref}`);
        el("decoy-detail").textContent = `${detail.subject}\nFrom: ${detail.from}\n\n${detail.body}`;
        el("decoy-reader").classList.remove("hidden");
      });
      tbody.appendChild(tr);
    }
  }

  function wireEvents() {
    document.querySelectorAll("#sidebar-nav .nav-item").forEach((btn) => {
      btn.addEventListener("click", async () => {
        hideBanner();
        document.querySelectorAll("#sidebar-nav .nav-item").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        const view = btn.dataset.view;
        if (view === "overview") {
          showView("overview", "Dashboard", profile.organization.code);
          await loadOverview();
        } else if (view === "mailbox") {
          currentFilter = { folder: btn.dataset.folder || null, priority: btn.dataset.priority || null };
          showView("mailbox", btn.textContent.replace(/\d+$/, "").trim());
          await loadMailbox();
        } else if (view === "compose") {
          activeDraftId = null;
          showView("compose", "Compose Email", "Client-Side E2EE");
        } else if (view === "vault") {
          showView("vault", "Shadow Vault", profile.department.code);
          await window.CipherVault.refreshVault(profile, showBanner);
        } else if (view === "security") {
          showView("security", "Entropy & Key Management");
          renderKeyInfo();
        } else if (view === "decoy") {
          showView("decoy", "Executive Archive (Decoy)");
          await loadDecoyInbox();
        }
      });
    });

    el("logout-btn").addEventListener("click", async () => {
      await window.CipherAPI.apiFetch("/api/auth/logout", { method: "POST" });
      window.location.href = "/login.html";
    });

    el("ov-view-all-mail").addEventListener("click", async () => {
      setActiveNav('#sidebar-nav .nav-item[data-folder="inbox"]');
      currentFilter = { folder: "inbox", priority: null };
      showView("mailbox", "Inbox");
      await loadMailbox();
    });
    el("ov-open-vault").addEventListener("click", async () => {
      setActiveNav('#sidebar-nav .nav-item[data-view="vault"]');
      showView("vault", "Shadow Vault", profile.department.code);
      await window.CipherVault.refreshVault(profile, showBanner);
    });
    el("ov-open-decoy").addEventListener("click", async () => {
      setActiveNav('#sidebar-nav .nav-item[data-view="decoy"]');
      showView("decoy", "Executive Archive (Decoy)");
      await loadDecoyInbox();
    });
    el("ov-open-security").addEventListener("click", () => {
      setActiveNav('#sidebar-nav .nav-item[data-view="security"]');
      showView("security", "Entropy & Key Management");
      renderKeyInfo();
    });
    el("ov-open-keys-btn").addEventListener("click", () => openKeyModal(false));

    el("open-key-modal-btn").addEventListener("click", () => openKeyModal(false));
    el("key-modal-close").addEventListener("click", () => el("key-modal").classList.add("hidden"));
    el("key-unlock-submit").addEventListener("click", handleKeyModalSubmit);
    el("key-reset-submit").addEventListener("click", handleKeyResetSubmit);

    el("mail-search").addEventListener("input", renderMailboxTable);
    el("filter-confidential").addEventListener("change", loadMailbox);
    el("refresh-mail-btn").addEventListener("click", loadMailbox);
    const focusFilterBtn = el("focus-filter-btn");
    if (focusFilterBtn) {
      focusFilterBtn.addEventListener("click", () => el("filter-confidential").focus());
    }

    el("reader-back-btn").addEventListener("click", () => {
      showView("mailbox", "Mailbox");
      loadMailbox();
    });
    el("reader-reply-btn").addEventListener("click", () => {
      if (!activeReadContext) return;
      activeDraftId = null;
      const sel = el("compose-recipients");
      Array.from(sel.options).forEach((o) => {
        o.selected = Number(o.value) === activeReadContext.senderId && !o.disabled;
      });
      const subj = activeReadContext.subject || "";
      el("compose-subject").value = subj.startsWith("Re: ") ? subj : `Re: ${subj}`;
      el("compose-body").value = "";
      updateLiveRules();
      showView("compose", "Reply (E2EE)");
    });
    el("reader-ack-btn").addEventListener("click", async () => {
      await window.CipherAPI.apiFetch(`/api/emails/${activeEmailId}/acknowledge`, { method: "POST" });
      showBanner("Receipt acknowledged and logged.", true);
      openEmail({ id: activeEmailId, status: "sent" });
    });
    el("reader-archive-btn").addEventListener("click", async () => {
      await window.CipherAPI.apiFetch(`/api/emails/${activeEmailId}/folder`, {
        method: "POST",
        body: JSON.stringify({ folder: "archived" }),
      });
      showView("mailbox", "Inbox");
      loadMailbox();
    });
    el("reader-trash-btn").addEventListener("click", async () => {
      await window.CipherAPI.apiFetch(`/api/emails/${activeEmailId}/folder`, {
        method: "POST",
        body: JSON.stringify({ folder: "trash" }),
      });
      showView("mailbox", "Inbox");
      loadMailbox();
    });
    el("reader-revoke-burn-btn").addEventListener("click", async () => {
      await window.CipherAPI.apiFetch(`/api/emails/${activeEmailId}/revoke-burn`, { method: "POST" });
      showBanner("Burn-after-reading access revoked immediately.", true);
      openEmail({ id: activeEmailId, status: "sent" });
    });

    el("compose-subject").addEventListener("input", updateLiveRules);
    el("compose-body").addEventListener("input", updateLiveRules);
    el("compose-burn-mode").addEventListener("change", () => {
      el("compose-burn-minutes-wrap").classList.toggle("hidden", el("compose-burn-mode").value !== "expiry");
    });
    el("compose-draft-btn").addEventListener("click", () => executeComposeSubmit("draft"));

    el("compose-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const findings = window.CipherRules.detectSensitiveInfo(el("compose-subject").value, el("compose-body").value);
      if (findings.length) {
        const list = el("dlp-findings-list");
        list.replaceChildren();
        for (const f of findings) {
          const li = document.createElement("li");
          li.textContent = `[${f.severity.toUpperCase()}] ${f.category}: ${f.message}`;
          list.appendChild(li);
        }
        pendingSendContext = true;
        configureDlpModal();
        el("dlp-modal").classList.remove("hidden");
        return;
      }
      await executeComposeSubmit("sent");
    });

    el("dlp-cancel").addEventListener("click", () => {
      pendingSendContext = null;
      el("dlp-modal").classList.add("hidden");
    });
    async function sendAcknowledged() {
      el("dlp-modal").classList.add("hidden");
      if (!pendingSendContext) return;
      pendingSendContext = null;
      sensitiveAck = true;  // user explicitly followed the organizational policy prompt
      try { await executeComposeSubmit("sent"); } finally { sensitiveAck = false; }
    }
    el("dlp-confirm-send").addEventListener("click", sendAcknowledged);
    el("dlp-mark-confidential").addEventListener("click", async () => {
      el("compose-confidential").checked = true;
      await sendAcknowledged();
    });

    // Entropy & Backup
    el("gen-entropy-sample-btn").addEventListener("click", () => {
      el("entropy-sample").value = window.CipherEntropy.generateRandomKeySampleB64(256);
    });
    el("load-mail-entropy-btn").addEventListener("click", () => {
      const withCipher = currentMailList.find((m) => m.ciphertext);
      if (!withCipher) {
        showBanner("No encrypted email ciphertext available in current list.", false);
        return;
      }
      el("entropy-sample").value = withCipher.ciphertext;
    });
    el("run-entropy-btn").addEventListener("click", async () => {
      const sample = el("entropy-sample").value.trim();
      if (!sample) return;
      try {
        const res = await window.CipherEntropy.analyzeSample("base64", sample);
        const box = el("entropy-result");
        box.textContent = `Shannon Entropy: ${res.bits_per_byte} bits/byte (${(res.normalized_ratio * 100).toFixed(1)}%) · ${res.sample_bytes} bytes · ${res.unique_bytes} unique byte values · ${res.assessment}. ${res.disclaimer}`;
        box.className = "banner banner-ok";
      } catch (err) {
        const box = el("entropy-result");
        box.textContent = err.message;
        box.className = "banner banner-bad";
      }
    });
    el("export-keys-btn").addEventListener("click", async () => {
      try {
        const json = await window.CipherCrypto.exportEncryptedBackup(profile.email);
        const url = URL.createObjectURL(new Blob([json], { type: "application/json" }));
        const a = document.createElement("a");
        a.href = url;
        a.download = `${profile.employee_id}_encrypted_keys.json`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
      } catch (err) {
        showBanner(err.message, false);
      }
    });
    el("import-keys-file").addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const pass = window.prompt("Enter the passphrase that protects this encrypted key backup:");
      if (!pass) return;
      try {
        keyBundle = await window.CipherCrypto.importEncryptedBackup(profile.email, await file.text(), pass);
        updateKeyBadge();
        showBanner("Encrypted key backup imported and unlocked.", true);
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
    el("prof-name").textContent = profile.employee_name;
    el("prof-meta").textContent = `${profile.employee_id} · ${profile.role} · ${profile.department.code}`;
    el("prof-org").textContent = `${profile.organization.name} (${profile.organization.code})`;
    el("topbar-avatar").textContent = getInitials(profile.employee_name);
    el("vault-lock-badge").classList.toggle("hidden", !profile.organization.vault_locked);
    if (["super_admin", "org_admin", "dept_admin"].includes(profile.role)) {
      el("admin-link").classList.remove("hidden");
      el("ov-open-admin").classList.remove("hidden");
      el("ov-open-keys-btn").classList.add("hidden");
    }

    wireEvents();
    window.CipherVault.initVault(() => profile, showBanner);
    updateKeyBadge();
    try { orgPolicy = await window.CipherAPI.apiFetch("/api/policy"); } catch (_) { /* default: warn */ }
    await loadDirectory();
    await loadMailbox();
    await loadOverview();
    showView("mailbox", "Inbox");
    await openKeyModal(true);
  }

  init();
})();
