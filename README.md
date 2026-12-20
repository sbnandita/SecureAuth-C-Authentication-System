# SecureAuth — Password Security and User Authentication System

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/sbnandita/SecureAuth-C-Authentication-System)

> **College C Programming Mini Project (Project 17)**  
> A full-stack cybersecurity web application powered by a **native C11 REST API**, **Argon2id hashing (libsodium)**, **SQLite3 parameterized queries**, and a **React + Vite + Tailwind CSS** dashboard.

---

## Problem Statement

Modern web applications face frequent credential attacks including weak passwords, brute-force logins, SQL injection, session hijacking, and lack of auditability. Many academic mini-projects store plaintext passwords or simulate authentication purely in JavaScript.

**SecureAuth** solves this by implementing genuine, industry-standard authentication logic in modular **C programming**, connected over REST APIs to a polished cybersecurity web interface.

## Objectives

- Build a complete, real-world authentication backend in **C11** (not Node.js or Python).
- Protect credentials with **Argon2id** salted memory-hard hashing via **libsodium**.
- Enforce strong password policies and prevent password reuse (`password_history`).
- Track consecutive failed login attempts and **auto-lock accounts after 3 failures**.
- Maintain tamper-evident login audit logs in both **SQLite3** and a flat **FILE \*** log.
- Demonstrate every mandatory C concept cleanly for college viva evaluation.

## Key Features

- **Landing Page** with live C backend health check and security pipeline preview
- **User Registration** with real-time validation, strength meter, and Argon2id storage
- **Secure Login** with generic failure messages, remaining attempts counter, and 3-attempt lockout
- **User Dashboard** with security score, login trend chart (Recharts), and recent activity
- **Local Password Analyzer** running 100% client-side (never transmits or logs input)
- **Change Password** enforcing password policy, last-5 history rejection, and revoking other sessions
- **Login Activity History** with search, status filter, date filter, and pagination
- **Administrator Console** with RBAC protection, user search, locked account unlocking, analytics, and CSV export
- **Security Settings** with active session fingerprints and one-click logout from all sessions

## Technology Stack

| Layer | Technology |
| --- | --- |
| **Frontend** | React 18, Vite 6, Tailwind CSS 3, React Router 6, Recharts, Lucide Icons, Axios |
| **Backend** | C11, Mongoose 7.24 (HTTP Server), cJSON 1.7.19 |
| **Security** | libsodium 1.0.22 (Argon2id password hashing, CSPRNG tokens, SHA-256 session hashing) |
| **Database** | SQLite3 3.55.0 (amalgamation, WAL mode, prepared statements) |
| **Compiler** | GCC (WinLibs MinGW-w64 on Windows / GCC on Linux & macOS) |

## Project Structure

```text
SecureAuth/
├── backend/
│   ├── include/project.h        # Shared structs, union, extern config, prototypes
│   ├── src/
│   │   ├── main.c               # Entry point, --init-admin, startup setup
│   │   ├── server.c             # Mongoose HTTP server event loop
│   │   ├── api.c                # REST endpoints, CORS, auth/RBAC middleware
│   │   ├── registration.c       # Module 1: Registration & validation
│   │   ├── authentication.c     # Module 2: Login, sessions, logout, password change
│   │   ├── security.c           # Module 3: Strength check, Argon2id, lock/unlock, union
│   │   ├── reports.c            # Module 4: Audit logging (FILE *), stats, CSV export
│   │   └── database.c           # SQLite3 initialization & parameterized queries
│   ├── third_party/             # Mongoose, cJSON, SQLite3 amalgamation, libsodium
│   ├── data/                    # Auto-created SQLite database (gitignored)
│   ├── logs/                    # Auto-created audit log file (gitignored)
│   └── Makefile
├── frontend/
│   ├── src/
│   │   ├── components/          # Logo, StatusBadge, PasswordStrengthMeter, StatCard, ProtectedRoute
│   │   ├── context/             # AuthContext (backed by /api/auth/me)
│   │   ├── layouts/             # DashboardLayout (responsive sidebar)
│   │   ├── pages/               # Landing, Register, Login, Dashboard, Analyzer, ChangePassword, History, Admin, Settings, Profile
│   │   ├── services/            # Axios REST API client
│   │   └── utils/               # Local password strength analyzer
│   └── package.json
├── docs/
│   ├── algorithm.md
│   ├── flowchart.md
│   ├── architecture.md
│   ├── viva-questions.md
│   └── presentation-outline.md
├── .gitignore
└── README.md
```

## Installation & Running Locally

### 1. Build the C Backend

**Windows (PowerShell with WinLibs GCC):**
```powershell
cd backend
gcc -Wall -Wextra -std=c11 -O2 `
  -Iinclude -Ithird_party/mongoose -Ithird_party/cjson -Ithird_party/sqlite `
  -Ithird_party/libsodium/libsodium-win64/include `
  -DMG_ENABLE_LINES=0 -DSQLITE_THREADSAFE=1 `
  src/main.c src/server.c src/registration.c src/authentication.c `
  src/security.c src/reports.c src/database.c src/api.c `
  third_party/mongoose/mongoose.c third_party/cjson/cJSON.c third_party/sqlite/sqlite3.c `
  -o secureauth_server.exe `
  third_party/libsodium/libsodium-win64/lib/libsodium.dll.a -lws2_32 -lbcrypt
Copy-Item third_party/libsodium/libsodium-win64/bin/libsodium-26.dll . -Force
```
*(Or simply run `mingw32-make` in `backend/`.)*

**Linux / macOS:**
```bash
sudo apt install build-essential libsodium-dev
cd backend
make
```

### 2. Create the Initial Administrator (Safe Setup — No Hardcoded Passwords)

Interactive setup:
```powershell
cd backend
.\secureauth_server.exe --init-admin
```

Or via environment variables on first launch:
```powershell
$env:SECUREAUTH_ADMIN_NAME = "System Admin"
$env:SECUREAUTH_ADMIN_USERNAME = "admin"
$env:SECUREAUTH_ADMIN_EMAIL = "admin@secureauth.local"
$env:SECUREAUTH_ADMIN_PASSWORD = "<YourStrongPassword!1>"
.\secureauth_server.exe
```

### 3. Start the C Backend Server
```powershell
cd backend
.\secureauth_server.exe
# Listens on http://127.0.0.1:8080
```

### 4. Start the React Frontend
```powershell
cd frontend
npm install
npm run dev
# Opens http://localhost:5173 (proxies /api -> http://127.0.0.1:8080)
```

## REST API Endpoints

| Method | Endpoint | Access | Purpose |
| --- | --- | --- | --- |
| GET | `/api/health` | Public | Server & crypto status |
| POST | `/api/auth/register` | Public | Create new user (Argon2id) |
| POST | `/api/auth/login` | Public | Authenticate & issue HttpOnly cookie |
| POST | `/api/auth/logout` | Auth | Revoke current session |
| POST | `/api/auth/logout-all` | Auth | Revoke all active sessions |
| GET | `/api/auth/me` | Auth | Current authenticated user |
| POST | `/api/auth/change-password` | Auth | Update password & revoke other sessions |
| GET | `/api/user/profile` | Auth | Profile + login counts |
| GET | `/api/user/login-history` | Auth | Paginated, filtered login history |
| GET | `/api/user/security-status` | Auth | Security score, trend, sessions |
| GET | `/api/admin/dashboard` | Admin | System statistics & analytics |
| GET | `/api/admin/users` | Admin | Search & list registered users |
| GET | `/api/admin/login-activity` | Admin | Global login activity feed |
| GET | `/api/admin/locked-accounts` | Admin | View locked accounts |
| POST | `/api/admin/unlock-account` | Admin | Unlock account & reset failures |
| GET | `/api/admin/export-report` | Admin | Download CSV login report |

## Four-Member Module Division

1. **Member 1 — Registration Module**: `registration.c`, input validation, unique username/email checks, `RegisterPage.jsx`.
2. **Member 2 — Authentication Module**: `authentication.c`, Argon2id verification, HttpOnly sessions, `LoginPage.jsx`, `ChangePasswordPage.jsx`.
3. **Member 3 — Password Security Module**: `security.c`, strength scorer, 3-attempt lockout, `union AuthenticationMethod`, `PasswordAnalyzerPage.jsx`.
4. **Member 4 — Reports, Database & Admin**: `reports.c`, `database.c`, `api.c`, `server.c`, `AdminDashboardPage.jsx`, CSV export, documentation.

## Documentation & Submission Artifacts

- [Algorithms](docs/algorithm.md)
- [Flowcharts](docs/flowchart.md)
- [Architecture & C Concepts Mapping](docs/architecture.md)
- [Viva Questions & Answers](docs/viva-questions.md)
- [10-Slide Presentation Outline](docs/presentation-outline.md)

## Screenshots

### Login Page
![SecureAuth Login Page](docs/screenshots/login-page.jpg)

*(Add more screenshots after running locally: Landing Page, Registration, Login Lockout Alert, User Dashboard, Password Analyzer, Login History, and Admin Console.)*
