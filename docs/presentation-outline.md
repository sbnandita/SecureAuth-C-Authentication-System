# SecureAuth — 10-Slide Presentation Outline

1. **Slide 1 — Title & Team Details**
   - Project 17: SecureAuth — Password Security and User Authentication System
   - Course: C Programming Mini Project
   - Team members, roll numbers, faculty guide, and date

2. **Slide 2 — Problem Statement**
   - Weak passwords, plaintext storage, SQL injection, brute-force attacks, and missing audit trails
   - Need for a secure, educational, real-world authentication system written in C

3. **Slide 3 — Unique Features**
   - Real Argon2id password hashing (libsodium)
   - Automatic 3-attempt account lockout & admin unlock
   - Local zero-transmission password strength analyzer
   - HttpOnly SHA-256-hashed sessions & password history enforcement
   - Live Recharts dashboards & CSV report export

4. **Slide 4 — System Architecture & Flowchart**
   - React + Vite + Tailwind CSS frontend ↔ Mongoose C11 REST API ↔ SQLite3 + `FILE *` audit log
   - Include Mermaid diagrams from `docs/architecture.md` and `docs/flowchart.md`

5. **Slide 5 — Mandatory C Concepts Used**
   - Arrays, Functions, Pointers
   - Structures (`User`, `LoginAttempt`, `AccountStatus`)
   - Union (`AuthenticationMethod` with `AuthMethodType` tag)
   - File Handling (`FILE *`: `fopen`, `fprintf`, `fgets`, `fclose`)
   - Storage Classes (`auto`, `register`, `static`, `extern`)

6. **Slide 6 — Four-Member Module Division**
   - Member 1: Registration Module (`registration.c`, Register UI, input validation)
   - Member 2: Authentication Module (`authentication.c`, Login UI, sessions & cookies)
   - Member 3: Password Security Module (`security.c`, Analyzer UI, Argon2id & lockout)
   - Member 4: Reports, Admin & API (`reports.c`, `database.c`, `api.c`, Admin Console, CSV export)

7. **Slide 7 — Code Explanation**
   - Key snippets: `hashPasswordArgon2id()`, `validateLogin()` 3-attempt lock, parameterized SQL query, `union AuthenticationMethod`

8. **Slide 8 — Application Screenshots**
   - Landing Page, Register Page (strength meter), Login Page (lockout notice), User Dashboard, Password Analyzer, Admin Console

9. **Slide 9 — GitHub Repository & Testing Summary**
   - Folder structure, compilation command (`make` / `gcc`), and all 16 verified test scenarios

10. **Slide 10 — Conclusion & Future Scope**
    - Summary of C systems & cybersecurity outcomes
    - Future scope: WebAuthn/Passkeys, TOTP 2FA wired to `union AuthenticationMethod`, TLS reverse proxy, email notifications
