# SecureAuth — College Viva Questions & Answers

1. **Why did you implement the backend in C instead of Node.js or Python?**
   This is a C Programming Mini Project demonstrating how real-world authentication, cryptographic hashing, REST APIs, and database persistence can be built directly in C11 using Mongoose, SQLite3, cJSON, and libsodium.

2. **Why use Argon2id instead of MD5, SHA-1, or plain SHA-256 for passwords?**
   MD5/SHA-1/SHA-256 are fast hashes vulnerable to GPU brute-force attacks. Argon2id is a modern memory-hard password hashing function (Password Hashing Competition winner) that combines resistance against GPU cracking and side-channel attacks, and libsodium automatically embeds a unique random salt per password.

3. **How are session tokens stored securely?**
   On login, libsodium's `randombytes_buf()` generates 32 bytes (256 bits) of cryptographically strong randomness. The server sends the hex token in an `HttpOnly; SameSite=Lax` cookie, but stores **only its SHA-256 hash** in SQLite. Even if the database is read, active sessions cannot be hijacked.

4. **How does your project prevent SQL injection?**
   Every SQLite query in `database.c` uses `sqlite3_prepare_v2()` and `sqlite3_bind_text()` / `sqlite3_bind_int()`. User input is never concatenated into SQL strings.

5. **How does the 3-attempt account lockout work?**
   On every wrong password, `users.failed_attempts` is incremented in SQLite. When it reaches `g_max_failed_attempts` (3), `lockAccount()` sets `is_locked = 1`, revokes open sessions, and writes a `LOCKOUT` event. Only an authenticated administrator calling `POST /api/admin/unlock-account` can unlock it.

6. **Where are Structures and Unions used?**
   - Structures: `struct User`, `struct LoginAttempt`, `struct AccountStatus` in `include/project.h`.
   - Union: `union AuthenticationMethod` holds either OTP data or security question hash data in shared memory, always checked via the separate `enum AuthMethodType` tag before reading.

7. **Explain the 4 storage classes demonstrated in your project.**
   - `auto`: Local variables with automatic lifetime inside functions.
   - `register`: Used on hot loop counters (`security.c`, `registration.c`) as a compiler hint for fast register storage.
   - `static`: Used in `recordSecurityEventCounter()` so the counter keeps its value across calls (and on file-scoped helper functions to restrict linkage).
   - `extern`: Shared security settings declared in `include/project.h` and defined once in `src/security.c`.

8. **How is File Handling implemented safely?**
   `reports.c` uses `FILE *` with `fopen()`, `fprintf()`, `fgets()`, and `fclose()` to maintain `logs/login_activity.log`. Plaintext passwords and session tokens are strictly never written to log files.

9. **What happens when a user changes their password?**
   The backend verifies the current password, enforces policy rules, checks `password_history` so the last 5 passwords cannot be reused, updates the Argon2id hash, and calls `dbRevokeAllUserSessions()` to sign out all other active sessions.

10. **How do you protect administrator routes?**
    Every `/api/admin/*` handler calls `requireAdmin()`, which validates the session token AND checks `user.role == "admin"` on the server side. Normal users receive `403 Forbidden`.

11. **How is the initial administrator account created safely?**
    No hardcoded admin password exists in the source code. Admins are initialized via `secureauth_server.exe --init-admin` (interactive) or via environment variables (`SECUREAUTH_ADMIN_USERNAME`, `SECUREAUTH_ADMIN_EMAIL`, `SECUREAUTH_ADMIN_PASSWORD`).
