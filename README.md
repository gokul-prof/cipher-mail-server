# Cipher Mail Server for Intranet

Local, organization-based cybersecurity email web application designed to run strictly on `http://127.0.0.1:8000` (Windows localhost demo — do not deploy publicly).

## Key Implemented Capabilities
- **Authentication & Approval**: Employee registration with Organization Access Code verification, Argon2id password hashing, admin approval workflow, revocable HTTP-only sessions, CSRF protection, login attempt monitoring, and automatic temporary account lockout.
- **RBAC & Multi-Org / Department Isolation**: `super_admin`, `org_admin`, `dept_admin`, and `employee` roles enforced on every backend endpoint.
- **Client-Side E2EE & Digital Signatures (Web Crypto API)**: Browser-generated `X25519` + `Ed25519` keypairs (private keys encrypted with `PBKDF2-SHA-256` + `AES-256-GCM` in `IndexedDB` and never sent to the server), `X25519` + `HKDF-SHA-256` key wrapping, `AES-256-GCM` email & attachment encryption, and `Ed25519` signature verification.
- **Email Workspace & Security Controls**: Inbox, Sent, Compose, Drafts, Critical/Important/Normal priority views, Archived, Trash, rule-based priority classification, client-side sensitive information warnings, delivery/read/acknowledgement tracking, burn-after-reading (`one_time` and `expiry`), dynamic anti-leak watermarks on confidential items, and SHA-256 integrity verification.
- **Shadow Vault & Emergency Vault Lock**: Secondary Argon2id passphrase, department-only access isolation, encrypted note/attachment storage, and admin Emergency Vault Lock with password-verified recovery.
- **Honeypot & Tamper-Evident Audit Logs**: Isolated Decoy Inbox generating immediate `SecurityAlert` & `HoneypotEvent` records, plus SHA-256 hash-chained `audit_logs` and Shannon entropy analysis.

## Setup & Run (Windows PowerShell)

```powershell
cd c:\Users\ADMIN\Downloads\cipher-mail-server-phase1
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements-dev.txt
```

Run automated tests:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

Start the local server (`127.0.0.1:8000` only):
```powershell
cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in Microsoft Edge, Chrome, or Firefox.
On first startup on a fresh database, the console prints the one-time **Organization Access Code** and seeded **Super Admin (`admin@demo.local`) password**.

## Audit fixes (full spec review)
- Drafts are private to the sender (recipients could previously read draft ciphertext/attachments and consume burn-after-reading).
- Admins cannot manage accounts with an equal or higher role (a Department Admin could suspend an Org Admin in the same department).
- Department Admins only see alerts, honeypot events, login attempts and vault logs of their own department.
- Public `/api/health` no longer leaks organization counts or audit status (use the admin audit-verify endpoint).
- Brute-force protection for the Organization Access Code (registration) and the Shadow Vault passphrase (5 failures / 15 min).
- Failed-login counter resets when a temporary lock expires; ciphertext payloads capped at 4 MB.

## Known limitations (be honest in your demo/viva)
- Priority, burn mode and attachment file names are server-visible metadata; subject and body are encrypted.
- X25519/Ed25519 in Web Crypto need a recent browser (Chrome 133+, Firefox 129+, Safari 17+).
- Organization names/departments are listed publicly on the registration page (`/api/auth/orgs`).
- Burn-after-reading cannot stop screenshots, copying or previously captured data.
- Entropy analysis is a sanity check only, not proof of cryptographic security.
- Do not share `storage/.dev_secret` or the `.db` files; leave `.venv` out of any zip you share.

## Requirement updates (spec sections 12, 23)
- **Sensitive-information policy (section 12):** Admin console -> *Security Policy* tab. Modes: `warn` (acknowledge before sending), `require_confidential` (must be sent as Confidential), `block` (employees blocked; Dept/Org/Super Admins may override with acknowledgement). Enforced by the backend on `POST/PUT /api/emails` and recorded in the audit log. Because mail is end-to-end encrypted the server enforces the policy on the browser's detection flag and cannot inspect the message itself.
- **Responsive sidebar (section 23):** below 880 px the sidebar becomes a slide-in drawer with a hamburger button (dashboard and admin pages).
- **Python:** spec targets Python 3.12; the project is tested on 3.12 and also runs on 3.11.
- Existing databases upgrade automatically (new `org_policies` table is created on startup); no need to delete `storage\cipher_mail.db`.
