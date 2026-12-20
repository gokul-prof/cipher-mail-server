/* Shadow Vault workspace controller (secondary passphrase, department-only items, emergency lock awareness). */
(function (global) {
  let vaultPassphrase = "";

  function el(id) { return document.getElementById(id); }

  async function refreshVault(profile, showBanner) {
    try {
      const st = await global.CipherAPI.apiFetch("/api/vault/status");
      el("vault-dept-label").textContent = `${st.department.code} (${st.department.name})`;
      el("vault-emergency-banner").classList.toggle("hidden", !st.emergency_locked);
      el("vault-lock-badge").classList.toggle("hidden", !st.emergency_locked);

      if (st.emergency_locked) {
        el("vault-setup-box").classList.add("hidden");
        el("vault-unlock-box").classList.add("hidden");
        el("vault-workspace").classList.add("hidden");
        return;
      }

      el("vault-setup-box").classList.toggle("hidden", st.has_passphrase);
      el("vault-unlock-box").classList.toggle("hidden", !st.has_passphrase || (st.unlocked && Boolean(vaultPassphrase)));
      el("vault-workspace").classList.toggle("hidden", !(st.unlocked && Boolean(vaultPassphrase)));

      if (st.unlocked && vaultPassphrase) {
        await loadVaultItems();
      }
    } catch (err) {
      showBanner(err.message, false);
    }
  }

  async function loadVaultItems() {
    const tbody = el("vault-items-body");
    const data = await global.CipherAPI.apiFetch("/api/vault/items");
    tbody.replaceChildren();
    if (!data.items.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "No items in your department's Shadow Vault.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const item of data.items) {
      const tr = document.createElement("tr");
      const tdType = document.createElement("td");
      tdType.textContent = item.item_type.toUpperCase();

      const tdOwner = document.createElement("td");
      tdOwner.textContent = item.owner_name;

      const tdContent = document.createElement("td");
      try {
        if (item.item_type === "note") {
          const plainBytes = await global.CipherCrypto.decryptVaultBytes(
            vaultPassphrase,
            global.CipherCrypto.b64ToBuf(item.ciphertext),
            item.nonce
          );
          const obj = JSON.parse(new TextDecoder().decode(plainBytes));
          const titleEl = document.createElement("strong");
          titleEl.textContent = obj.title;
          const bodyEl = document.createElement("div");
          bodyEl.className = "muted";
          bodyEl.textContent = obj.body;
          tdContent.append(titleEl, bodyEl);
        } else {
          const [metaNonce] = item.nonce.split("|");
          const plainMeta = await global.CipherCrypto.decryptVaultBytes(
            vaultPassphrase,
            global.CipherCrypto.b64ToBuf(item.ciphertext),
            metaNonce
          );
          const meta = JSON.parse(new TextDecoder().decode(plainMeta));
          tdContent.textContent = `${meta.filename} (${meta.size} bytes)`;
        }
      } catch (_) {
        tdContent.textContent = "[Encrypted with another member's vault passphrase]";
        tdContent.className = "muted";
      }

      const tdInt = document.createElement("td");
      const b = document.createElement("span");
      b.className = `badge ${item.integrity_status === "Integrity Failed" ? "badge-bad" : "badge-ok"}`;
      b.textContent = item.integrity_status;
      tdInt.appendChild(b);

      const tdAct = document.createElement("td");
      if (item.has_blob) {
        const dlBtn = document.createElement("button");
        dlBtn.className = "btn btn-sm";
        dlBtn.textContent = "Decrypt & Download";
        dlBtn.addEventListener("click", async () => {
          try {
            const [, blobNonce] = item.nonce.split("|");
            const [metaNonce] = item.nonce.split("|");
            const plainMeta = await global.CipherCrypto.decryptVaultBytes(
              vaultPassphrase,
              global.CipherCrypto.b64ToBuf(item.ciphertext),
              metaNonce
            );
            const meta = JSON.parse(new TextDecoder().decode(plainMeta));
            const res = await global.CipherAPI.apiFetch(`/api/vault/items/${item.id}/blob`, { rawResponse: true });
            const buf = await res.arrayBuffer();
            const actualSha = await global.CipherCrypto.sha256Hex(new Uint8Array(buf));
            if (actualSha !== item.sha256) throw new Error("Integrity Failed");
            const plainFile = await global.CipherCrypto.decryptVaultBytes(vaultPassphrase, new Uint8Array(buf), blobNonce);
            const url = URL.createObjectURL(new Blob([plainFile], { type: meta.contentType || "application/octet-stream" }));
            const a = document.createElement("a");
            a.href = url;
            a.download = meta.filename || `vault_${item.id}.bin`;
            a.click();
            setTimeout(() => URL.revokeObjectURL(url), 5000);
          } catch (err) {
            alert("Vault decryption error: " + err.message);
          }
        });
        tdAct.appendChild(dlBtn);
      } else {
        tdAct.textContent = item.created_at.slice(0, 19).replace("T", " ");
      }

      tr.append(tdType, tdOwner, tdContent, tdInt, tdAct);
      tbody.appendChild(tr);
    }
  }

  function initVault(getProfile, showBanner) {
    el("vault-setup-btn").addEventListener("click", async () => {
      const pass = el("vault-new-pass").value;
      try {
        await global.CipherAPI.apiFetch("/api/vault/setup-passphrase", {
          method: "POST",
          body: JSON.stringify({ passphrase: pass }),
        });
        el("vault-new-pass").value = "";
        showBanner("Shadow Vault passphrase configured. You can now unlock the vault.", true);
        await refreshVault(getProfile(), showBanner);
      } catch (err) {
        showBanner(err.message, false);
      }
    });

    el("vault-unlock-btn").addEventListener("click", async () => {
      const pass = el("vault-unlock-pass").value;
      try {
        await global.CipherAPI.apiFetch("/api/vault/unlock", {
          method: "POST",
          body: JSON.stringify({ passphrase: pass }),
        });
        vaultPassphrase = pass;
        el("vault-unlock-pass").value = "";
        showBanner("Shadow Vault unlocked for this department.", true);
        await refreshVault(getProfile(), showBanner);
      } catch (err) {
        showBanner(err.message, false);
      }
    });

    el("vault-lock-session-btn").addEventListener("click", async () => {
      vaultPassphrase = "";
      await global.CipherAPI.apiFetch("/api/vault/lock-session", { method: "POST" });
      await refreshVault(getProfile(), showBanner);
    });

    el("vault-save-note-btn").addEventListener("click", async () => {
      const title = el("vault-note-title").value.trim();
      const body = el("vault-note-body").value.trim();
      if (!title || !body) return showBanner("Title and confidential content are required", false);
      try {
        const plain = new TextEncoder().encode(JSON.stringify({ title, body }));
        const enc = await global.CipherCrypto.encryptVaultBytes(vaultPassphrase, plain);
        await global.CipherAPI.apiFetch("/api/vault/items", {
          method: "POST",
          body: JSON.stringify({
            item_type: "note",
            ciphertext: enc.ciphertextB64,
            nonce: enc.combinedNonce,
            sha256: enc.b64Sha256,
          }),
        });
        el("vault-note-title").value = "";
        el("vault-note-body").value = "";
        showBanner("Confidential note encrypted and stored in Shadow Vault.", true);
        await loadVaultItems();
      } catch (err) {
        showBanner(err.message, false);
      }
    });

    el("vault-upload-file-btn").addEventListener("click", async () => {
      const file = el("vault-file-input").files[0];
      if (!file) return showBanner("Select a file to upload to the vault", false);
      try {
        const raw = new Uint8Array(await file.arrayBuffer());
        const encFile = await global.CipherCrypto.encryptVaultBytes(vaultPassphrase, raw);
        const metaBytes = new TextEncoder().encode(JSON.stringify({ filename: file.name, size: file.size, contentType: file.type }));
        const encMeta = await global.CipherCrypto.encryptVaultBytes(vaultPassphrase, metaBytes);

        const fd = new FormData();
        fd.append("file", new Blob([encFile.cipherBytes]), "vault.bin");
        fd.append("metadata_ciphertext", encMeta.ciphertextB64);
        fd.append("metadata_nonce", encMeta.combinedNonce);
        fd.append("blob_nonce", encFile.combinedNonce);
        fd.append("expected_blob_sha256", encFile.bytesSha256);

        await global.CipherAPI.apiFetch("/api/vault/items/attachment", { method: "POST", body: fd });
        el("vault-file-input").value = "";
        showBanner("File encrypted client-side and stored in Shadow Vault.", true);
        await loadVaultItems();
      } catch (err) {
        showBanner(err.message, false);
      }
    });
  }

  global.CipherVault = { initVault, refreshVault };
})(window);
