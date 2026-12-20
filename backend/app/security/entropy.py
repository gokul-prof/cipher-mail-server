"""Shannon entropy analysis for generated cryptographic material and ciphertext inspection."""
import math
from collections import Counter


def calculate_shannon_entropy(data: bytes) -> dict:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0) and summary metrics."""
    length = len(data)
    if length == 0:
        return {
            "sample_bytes": 0,
            "unique_bytes": 0,
            "bits_per_byte": 0.0,
            "normalized_ratio": 0.0,
            "assessment": "Empty sample",
            "disclaimer": (
                "Shannon entropy measures byte distribution randomness only. "
                "High entropy alone does not prove cryptographic security."
            ),
        }

    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    bits_per_byte = round(entropy, 4)
    normalized = round(entropy / 8.0, 4)

    if bits_per_byte >= 7.5:
        assessment = "High randomness (consistent with encrypted/random bytes)"
    elif bits_per_byte >= 5.5:
        assessment = "Moderate entropy (structured or short encrypted sample)"
    else:
        assessment = "Low entropy (predictable or plaintext-like distribution)"

    return {
        "sample_bytes": length,
        "unique_bytes": len(counts),
        "bits_per_byte": bits_per_byte,
        "normalized_ratio": normalized,
        "assessment": assessment,
        "disclaimer": (
            "Shannon entropy measures byte distribution randomness only. "
            "High entropy alone does not prove cryptographic security; security relies on "
            "AES-256-GCM, X25519, HKDF-SHA-256, Ed25519, and Argon2id."
        ),
    }
