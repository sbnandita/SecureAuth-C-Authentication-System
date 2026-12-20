# SecureAuth — System Architecture & Security Design

## 1. High-Level Architecture

```mermaid
flowchart LR
    subgraph Client["Frontend (React + Vite + Tailwind)"]
        UI["Pages: Landing, Register, Login, Dashboard, Analyzer, History, Settings, Admin"]
        AX["Axios Client (withCredentials: true)"]
        UI --> AX
    end

    subgraph Backend["C11 Backend (Mongoose HTTP Server :8080)"]
        API["api.c (REST Router + RBAC + cJSON)"]
        REG["registration.c"]
        AUTH["authentication.c"]
        SEC["security.c (Argon2id + Union)"]
        REP["reports.c (Audit + CSV)"]
        DB["database.c (Prepared Statements)"]
        API --> REG
        API --> AUTH
        API --> SEC
        API --> REP
        REG --> DB
        AUTH --> DB
        SEC --> DB
        REP --> DB
    end

    subgraph Storage["Persistence Layer"]
        SQ[("SQLite3 DB (data/secureauth.db)")]
        LF["Audit Log File (logs/login_activity.log)"]
    end

    AX <-->|"REST JSON + HttpOnly Cookie"| API
    DB <--> SQ
    REP -->|"FILE * fopen/fprintf/fclose"| LF
```

## 2. Database Schema

### `users`
- `id` (INTEGER PK AUTOINCREMENT)
- `full_name` (TEXT NOT NULL)
- `username` (TEXT NOT NULL UNIQUE COLLATE NOCASE)
- `email` (TEXT NOT NULL UNIQUE COLLATE NOCASE)
- `password_hash` (TEXT NOT NULL — Argon2id PHC string)
- `role` (TEXT CHECK IN `'user'`, `'admin'`)
- `failed_attempts` (INTEGER DEFAULT 0)
- `is_locked` (INTEGER DEFAULT 0)
- `created_at` (TEXT UTC timestamp)
- `last_login` (TEXT UTC timestamp)

### `login_activity`
- `id` (INTEGER PK AUTOINCREMENT)
- `user_id` (INTEGER FK → `users.id` ON DELETE SET NULL)
- `username` (TEXT NOT NULL)
- `event_type` (TEXT NOT NULL — `REGISTER`, `LOGIN`, `LOGOUT`, `LOGOUT_ALL`, `LOCKOUT`, `PASSWORD_CHANGE`, `UNLOCK_BY_*`)
- `status` (TEXT NOT NULL — `Successful`, `Failed`, `Account Locked`, `Password Changed`, `Logout`)
- `timestamp` (TEXT UTC timestamp)
- `ip_address` (TEXT — real peer IP from Mongoose `c->rem`)

### `sessions`
- `id` (INTEGER PK AUTOINCREMENT)
- `user_id` (INTEGER FK → `users.id` ON DELETE CASCADE)
- `session_token_hash` (TEXT NOT NULL UNIQUE — SHA-256 hex digest)
- `created_at` (TEXT UTC timestamp)
- `expires_at` (TEXT UTC timestamp)
- `revoked` (INTEGER DEFAULT 0)

### `password_history`
- `id` (INTEGER PK AUTOINCREMENT)
- `user_id` (INTEGER FK → `users.id` ON DELETE CASCADE)
- `password_hash` (TEXT NOT NULL — Argon2id hash)
- `created_at` (TEXT UTC timestamp)

## 3. Mandatory C Concepts Mapping

| C Concept | Where Used | Explanation |
| --- | --- | --- |
| **Arrays** | `api.c`, `reports.c`, `database.c` | `struct User users[MAX_USERS]`, `struct LoginAttempt attempts[MAX_LOGIN_ATTEMPTS_ARRAY]`, char buffers |
| **Functions** | All `.c` modules | Modular functions for registration, login, security, reporting, DB access |
| **Pointers** | All `.c` modules | Struct pointers (`struct User *`, `struct PasswordAnalysis *`), string pointers, output buffers |
| **Structures** | `include/project.h` | `struct User`, `struct LoginAttempt`, `struct AccountStatus`, `struct PasswordAnalysis`, `struct LoginStats` |
| **Union** | `include/project.h`, `security.c` | `union AuthenticationMethod` (OTP vs Security Question) safely tagged by `enum AuthMethodType` |
| **File Handling** | `src/reports.c` | `FILE *` with `fopen()`, `fprintf()`, `fgets()`, `fclose()` maintaining `logs/login_activity.log` |
| **`auto` storage class** | `security.c`, `registration.c`, `authentication.c`, `reports.c`, `database.c` | Explicit automatic local variables inside functions |
| **`register` storage class** | `security.c`, `registration.c` | Loop counters (documented as a compiler hint) |
| **`static` storage class** | `security.c` (`recordSecurityEventCounter()`), file-scoped helpers | Retains event counter across function calls for process lifetime |
| **`extern` storage class** | `include/project.h` & `src/security.c` | Shared security config (`g_max_failed_attempts`, `g_min_password_length`, etc.) |

## 4. Security Design Note: Enumeration vs. Remaining Attempts UX

For this academic project, non-existent usernames return a strictly generic `401 Invalid username/email or password.` message without disclosing account existence. For valid unlocked accounts entering a wrong password, the API returns the remaining attempts count so the 3-attempt automatic lockout feature is clearly visible during live demonstrations. In high-security production deployments, teams may optionally suppress per-account remaining attempt counters to eliminate username enumeration risk and pair lockout with IP rate limiting.
