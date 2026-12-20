/* Client-side End-to-End Encryption & Digital Signatures via Browser Web Crypto API.
   - X25519 key agreement + HKDF-SHA-256 authenticated key wrapping
   - AES-256-GCM email, attachment, and Shadow Vault encryption
   - Ed25519 digital signatures & verification
   - PBKDF2-SHA-256 + AES-256-GCM private key protection in IndexedDB
   Private keys NEVER leave the browser. */
(function (global) {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const DB_NAME = "CipherMailKeyStore";
  const STORE_NAME = "keypairs";
  const PBKDF2_ITERATIONS = 210000;

  function bufToB64(buffer) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function b64ToBuf(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function bufToHex(buffer) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function sha256Hex(data) {
    const bytes = typeof data === "string" ? enc.encode(data) : data;
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return bufToHex(digest);
  }

  function checkWebCryptoSupport() {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error("Web Crypto API is unavailable. Access via http://127.0.0.1:8000.");
    }
  }

  function openKeyDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME, { keyPath: "email" });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function idbGet(email) {
    const db = await openKeyDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const req = tx.objectStore(STORE_NAME).get(email.toLowerCase());
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  }

  async function idbPut(record) {
    const db = await openKeyDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      const req = tx.objectStore(STORE_NAME).put(record);
      req.onsuccess = () => resolve(true);
      req.onerror = () => reject(req.error);
    });
  }

  async function idbDelete(email) {
    const db = await openKeyDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      const req = tx.objectStore(STORE_NAME).delete(email.toLowerCase());
      req.onsuccess = () => resolve(true);
      req.onerror = () => reject(req.error);
    });
  }

  async function deriveStorageKek(passphrase, saltBytes) {
    const baseKey = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function hasStoredKeys(email) {
    const rec = await idbGet(email);
    return Boolean(rec);
  }

  async function deleteStoredKeys(email) {
    return idbDelete(email);
  }

  async function generateAndStoreKeyPairs(email, passphrase) {
    checkWebCryptoSupport();
    if (!passphrase || passphrase.length < 6) {
      throw new Error("Key unlock passphrase must be at least 6 characters");
    }

    const xPair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const ePair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);

    const xPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", xPair.publicKey));
    const ePubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ePair.publicKey));
    const xPrivPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", xPair.privateKey));
    const ePrivPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", ePair.privateKey));

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const kek = await deriveStorageKek(passphrase, salt);
    const payloadBytes = enc.encode(
      JSON.stringify({ x25519PrivB64: bufToB64(xPrivPkcs8), ed25519PrivB64: bufToB64(ePrivPkcs8) })
    );
    const encryptedBundle = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, kek, payloadBytes);

    const record = {
      email: email.toLowerCase(),
      saltB64: bufToB64(salt),
      ivB64: bufToB64(iv),
      encryptedBundleB64: bufToB64(encryptedBundle),
      x25519PubB64: bufToB64(xPubRaw),
      ed25519PubB64: bufToB64(ePubRaw),
      createdAt: new Date().toISOString(),
    };
    await idbPut(record);

    // Re-import private keys as non-extractable in runtime memory
    const xPrivRuntime = await crypto.subtle.importKey("pkcs8", xPrivPkcs8, { name: "X25519" }, false, ["deriveBits"]);
    const ePrivRuntime = await crypto.subtle.importKey("pkcs8", ePrivPkcs8, { name: "Ed25519" }, false, ["sign"]);

    return {
      x25519PubB64: record.x25519PubB64,
      ed25519PubB64: record.ed25519PubB64,
      x25519PrivateKey: xPrivRuntime,
      ed25519PrivateKey: ePrivRuntime,
    };
  }

  async function loadKeyPairs(email, passphrase) {
    checkWebCryptoSupport();
    const rec = await idbGet(email);
    if (!rec) return null;

    const kek = await deriveStorageKek(passphrase, b64ToBuf(rec.saltB64));
    let decrypted;
    try {
      decrypted = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: b64ToBuf(rec.ivB64) },
        kek,
        b64ToBuf(rec.encryptedBundleB64)
      );
    } catch (_) {
      throw new Error("Incorrect key unlock passphrase for local key store");
    }

    const parsed = JSON.parse(dec.decode(decrypted));
    const xPriv = await crypto.subtle.importKey(
      "pkcs8",
      b64ToBuf(parsed.x25519PrivB64),
      { name: "X25519" },
      false,
      ["deriveBits"]
    );
    const ePriv = await crypto.subtle.importKey(
      "pkcs8",
      b64ToBuf(parsed.ed25519PrivB64),
      { name: "Ed25519" },
      false,
      ["sign"]
    );
    return {
      x25519PubB64: rec.x25519PubB64,
      ed25519PubB64: rec.ed25519PubB64,
      x25519PrivateKey: xPriv,
      ed25519PrivateKey: ePriv,
    };
  }

  async function exportEncryptedBackup(email) {
    const rec = await idbGet(email);
    if (!rec) throw new Error("No local keys stored for this account");
    return JSON.stringify(rec, null, 2);
  }

  async function importEncryptedBackup(email, jsonText, passphrase) {
    const rec = JSON.parse(jsonText);
    if (!rec.saltB64 || !rec.ivB64 || !rec.encryptedBundleB64 || !rec.x25519PubB64 || !rec.ed25519PubB64) {
      throw new Error("Invalid encrypted keystore backup format");
    }
    rec.email = email.toLowerCase();
    await idbPut(rec);
    return loadKeyPairs(email, passphrase);
  }

  async function wrapContentKey(cekRawBytes, recipientX25519PubB64) {
    const eph = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const ephPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
    const recipPub = await crypto.subtle.importKey("raw", b64ToBuf(recipientX25519PubB64), { name: "X25519" }, false, []);
    const sharedBits = await crypto.subtle.deriveBits({ name: "X25519", public: recipPub }, eph.privateKey, 256);

    const hkdfKey = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
    const wrappingKey = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: ephPubRaw, info: enc.encode("CipherMail-KeyWrap-v1") },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"]
    );

    const wrapNonce = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapNonce }, wrappingKey, cekRawBytes);
    return {
      wrapped_key: bufToB64(wrapped),
      ephemeral_public_key: bufToB64(ephPubRaw),
      wrap_nonce: bufToB64(wrapNonce),
    };
  }

  async function unwrapContentKey(wrapInfo, myX25519PrivateKey) {
    const ephPubRaw = b64ToBuf(wrapInfo.ephemeral_public_key);
    const ephPub = await crypto.subtle.importKey("raw", ephPubRaw, { name: "X25519" }, false, []);
    const sharedBits = await crypto.subtle.deriveBits({ name: "X25519", public: ephPub }, myX25519PrivateKey, 256);

    const hkdfKey = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
    const wrappingKey = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: ephPubRaw, info: enc.encode("CipherMail-KeyWrap-v1") },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );

    const cekRaw = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBuf(wrapInfo.wrap_nonce) },
      wrappingKey,
      b64ToBuf(wrapInfo.wrapped_key)
    );
    return crypto.subtle.importKey("raw", cekRaw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }

  function canonicalSignatureInput(orgId, senderId, ciphertextSha256, nonceB64) {
    return enc.encode(`CIPHERMAIL-SIG-v1|${orgId}|${senderId}|${ciphertextSha256}|${nonceB64}`);
  }

  async function encryptAndSignEmail({
    orgId,
    senderId,
    subject,
    body,
    attachmentNames,
    recipients,
    senderX25519PubB64,
    ed25519PrivateKey,
    ed25519KeyId,
  }) {
    checkWebCryptoSupport();
    const cekRaw = crypto.getRandomValues(new Uint8Array(32));
    const cekKey = await crypto.subtle.importKey("raw", cekRaw, { name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const envelopeBytes = enc.encode(
      JSON.stringify({
        v: 1,
        subject: subject || "",
        body: body || "",
        attachments: attachmentNames || [],
        ts: new Date().toISOString(),
      })
    );
    const cipherBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, cekKey, envelopeBytes);
    const ciphertextB64 = bufToB64(cipherBuf);
    const nonceB64 = bufToB64(iv);
    const ciphertextSha256 = await sha256Hex(ciphertextB64);

    const recipientEnvelopes = [];
    for (const r of recipients) {
      const wrapped = await wrapContentKey(cekRaw, r.x25519PublicKey);
      recipientEnvelopes.push({ recipient_id: r.id, ...wrapped });
    }

    const senderWrap = senderX25519PubB64 ? await wrapContentKey(cekRaw, senderX25519PubB64) : null;

    let signatureB64 = null;
    if (ed25519PrivateKey && ed25519KeyId) {
      const sigBytes = await crypto.subtle.sign(
        { name: "Ed25519" },
        ed25519PrivateKey,
        canonicalSignatureInput(orgId, senderId, ciphertextSha256, nonceB64)
      );
      signatureB64 = bufToB64(sigBytes);
    }

    return {
      cekKey,
      payload: {
        ciphertext: ciphertextB64,
        nonce: nonceB64,
        ciphertext_sha256: ciphertextSha256,
        sender_wrapped_key: senderWrap ? senderWrap.wrapped_key : null,
        sender_ephemeral_public_key: senderWrap ? senderWrap.ephemeral_public_key : null,
        sender_wrap_nonce: senderWrap ? senderWrap.wrap_nonce : null,
        recipients: recipientEnvelopes,
        signature: signatureB64,
        signer_key_id: ed25519KeyId || null,
      },
    };
  }

  async function verifyEmailSignature(emailRecord, orgId) {
    if (!emailRecord.signature || !emailRecord.signature.signer_public_key) {
      return { verified: false, reason: "Missing digital signature" };
    }
    try {
      const pubKey = await crypto.subtle.importKey(
        "raw",
        b64ToBuf(emailRecord.signature.signer_public_key),
        { name: "Ed25519" },
        false,
        ["verify"]
      );
      const ok = await crypto.subtle.verify(
        { name: "Ed25519" },
        pubKey,
        b64ToBuf(emailRecord.signature.signature),
        canonicalSignatureInput(orgId, emailRecord.sender.id, emailRecord.ciphertext_sha256, emailRecord.nonce)
      );
      return { verified: ok, reason: ok ? "Signature Verified" : "Invalid Signature Warning" };
    } catch (e) {
      return { verified: false, reason: `Signature verification error: ${e.message}` };
    }
  }

  async function decryptAndVerifyEmail({ emailRecord, orgId, x25519PrivateKey }) {
    checkWebCryptoSupport();
    const clientSha = await sha256Hex(emailRecord.ciphertext);
    const shaMatch = clientSha === emailRecord.ciphertext_sha256;
    const sigResult = await verifyEmailSignature(emailRecord, orgId);

    const cekKey = await unwrapContentKey(emailRecord.key_wrap, x25519PrivateKey);
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBuf(emailRecord.nonce) },
      cekKey,
      b64ToBuf(emailRecord.ciphertext)
    );
    const envelope = JSON.parse(dec.decode(plainBuf));
    return {
      envelope,
      cekKey,
      shaVerified: shaMatch && emailRecord.integrity_status === "Integrity Verified",
      signatureVerified: sigResult.verified,
      signatureLabel: sigResult.reason,
    };
  }

  async function encryptAttachmentBytes(cekKey, arrayBuffer) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, cekKey, arrayBuffer);
    const cipherBytes = new Uint8Array(encrypted);
    const sha256 = await sha256Hex(cipherBytes);
    return { cipherBytes, nonceB64: bufToB64(iv), sha256 };
  }

  async function decryptAttachmentBytes(cekKey, cipherArrayBuffer, nonceB64, expectedSha256) {
    const actualSha = await sha256Hex(new Uint8Array(cipherArrayBuffer));
    if (expectedSha256 && actualSha !== expectedSha256) {
      throw new Error("Integrity Failed: attachment SHA-256 mismatch");
    }
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64ToBuf(nonceB64) }, cekKey, cipherArrayBuffer);
    return new Uint8Array(plain);
  }

  async function encryptVaultBytes(passphrase, uint8Bytes) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveStorageKek(passphrase, salt);
    const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, uint8Bytes));
    return {
      ciphertextB64: bufToB64(encrypted),
      cipherBytes: encrypted,
      combinedNonce: `${bufToB64(salt)}:${bufToB64(iv)}`,
      ivB64: bufToB64(iv),
      saltB64: bufToB64(salt),
      b64Sha256: await sha256Hex(bufToB64(encrypted)),
      bytesSha256: await sha256Hex(encrypted),
    };
  }

  async function decryptVaultBytes(passphrase, cipherBytes, combinedNonce) {
    const [saltB64, ivB64] = combinedNonce.split(":");
    const key = await deriveStorageKek(passphrase, b64ToBuf(saltB64));
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64ToBuf(ivB64) }, key, cipherBytes);
    return new Uint8Array(plain);
  }

  global.CipherCrypto = {
    bufToB64,
    b64ToBuf,
    sha256Hex,
    hasStoredKeys,
    deleteStoredKeys,
    generateAndStoreKeyPairs,
    loadKeyPairs,
    exportEncryptedBackup,
    importEncryptedBackup,
    encryptAndSignEmail,
    decryptAndVerifyEmail,
    encryptAttachmentBytes,
    decryptAttachmentBytes,
    encryptVaultBytes,
    decryptVaultBytes,
  };
})(window);
