/* Client-side & API Shannon Entropy Analysis for cryptographic material inspection. */
(function (global) {
  function computeShannonEntropyBytes(bytes) {
    const len = bytes.length;
    if (!len) return { sample_bytes: 0, unique_bytes: 0, bits_per_byte: 0, normalized_ratio: 0 };
    const counts = new Uint32Array(256);
    for (let i = 0; i < len; i++) counts[bytes[i]]++;
    let h = 0;
    let unique = 0;
    for (let i = 0; i < 256; i++) {
      if (counts[i] > 0) {
        unique++;
        const p = counts[i] / len;
        h -= p * Math.log2(p);
      }
    }
    return {
      sample_bytes: len,
      unique_bytes: unique,
      bits_per_byte: Number(h.toFixed(4)),
      normalized_ratio: Number((h / 8).toFixed(4)),
    };
  }

  async function analyzeSample(encoding, sample) {
    return global.CipherAPI.apiFetch("/api/security/entropy", {
      method: "POST",
      body: JSON.stringify({ encoding, sample }),
    });
  }

  function generateRandomKeySampleB64(byteCount = 256) {
    const bytes = crypto.getRandomValues(new Uint8Array(byteCount));
    return global.CipherCrypto.bufToB64(bytes);
  }

  global.CipherEntropy = { computeShannonEntropyBytes, analyzeSample, generateRandomKeySampleB64 };
})(window);
