/* Client-side rule-based Sensitive Information Detection and Email Priority Classification.
   Runs locally in the browser BEFORE encryption so plaintext never reaches the server. */
(function (global) {
  const SENSITIVE_RULES = [
    {
      category: "Password / Credential",
      severity: "high",
      regex: /\b(password|passwd|pwd|passphrase|passcode|pin(?:\s*number)?|otp|cvv|secret\s*key|private\s*key)\s*(?:[:=]|\bis\b)\s*\S+/i,
      message: "Password-like credential assignment detected",
    },
    {
      category: "API Key / Token",
      severity: "high",
      regex: /\b(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._-]{16,}|api[_-]?key\s*[:=]\s*\S+)/i,
      message: "Potential API key or access token detected",
    },
    {
      category: "Financial Identifier",
      severity: "high",
      regex: /\b(?:\d[ -]*?){13,16}\b|\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b|\b(account\s*no|routing\s*number|ifsc|swift|iban)\s*[:=#]?\s*[A-Z0-9-]+/i,
      message: "Potential payment card, IBAN, or bank routing identifier detected",
    },
    {
      category: "Personal Information (PII)",
      severity: "medium",
      regex: /\b\d{3}-\d{2}-\d{4}\b|\b[A-Z]{5}\d{4}[A-Z]\b|\b\d{4}\s\d{4}\s\d{4}\b/i,
      message: "Potential government/tax/national ID pattern detected (SSN/PAN/UID)",
    },
    {
      category: "Confidential Keyword",
      severity: "medium",
      regex: /\b(top\s*secret|strictly\s*confidential|classified|salary\s*sheet|board\s*only|trade\s*secret|nda\s*protected)\b/i,
      message: "Confidential organizational keyword detected",
    },
  ];

  const CRITICAL_KEYWORDS = [
    "breach", "ransomware", "intrusion", "compromise", "zero-day", "emergency",
    "incident", "critical", "urgent security", "unauthorized access", "vault lock",
  ];
  const IMPORTANT_KEYWORDS = [
    "important", "action required", "audit", "compliance", "deadline",
    "review", "approval", "confidential", "policy", "escalation",
  ];

  function detectSensitiveInfo(subject, body) {
    const text = `${subject || ""}\n${body || ""}`;
    const findings = [];
    for (const rule of SENSITIVE_RULES) {
      if (rule.regex.test(text)) {
        findings.push({
          category: rule.category,
          severity: rule.severity,
          message: rule.message,
        });
      }
    }
    return findings;
  }

  function classifyPriority(subject, body) {
    const text = `${subject || ""} ${body || ""}`.toLowerCase();
    for (const kw of CRITICAL_KEYWORDS) {
      if (text.includes(kw)) return "critical";
    }
    for (const kw of IMPORTANT_KEYWORDS) {
      if (text.includes(kw)) return "important";
    }
    return "normal";
  }

  global.CipherRules = { detectSensitiveInfo, classifyPriority };
})(window);
