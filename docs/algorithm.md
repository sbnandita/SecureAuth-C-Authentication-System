# SecureAuth — Algorithms

This document presents step-by-step algorithms for every core module of the SecureAuth C backend.

## 1. User Registration Algorithm (`registration.c`)

```text
Algorithm: registerUser(full_name, username, email, password, confirm_password, ip)
1. Validate that all input pointers are non-NULL and non-empty.
2. Trim leading/trailing whitespace from full_name, username, and email.
3. Verify full_name length is between 2 and 99 characters.
4. Call checkUsername(username):
   a. Ensure username starts with a letter and is 3-32 valid chars.
   b. Query SQLite with parameterized SELECT to ensure uniqueness.
5. Call validateEmail(email):
   a. Verify format: local@domain.tld (single '@', valid extension >= 2 chars).
   b. Check SQLite to ensure email is not already registered.
6. Confirm password == confirm_password.
7. Call validatePasswordPolicy(password):
   a. Minimum 8 characters, maximum 128 characters.
   b. Must contain uppercase, lowercase, numeric digit, and special character.
8. Hash password with Argon2id via libsodium crypto_pwhash_str() using random salt.
9. Save struct User into SQLite `users` table using parameterized INSERT.
10. Save initial hash into `password_history`.
11. Call saveLoginActivity(user_id, username, "REGISTER", "Successful", ip).
12. Return SA_OK (HTTP 201 Created). Never return or log password_hash or plaintext.
```

## 2. Authentication & 3-Attempt Account Lockout Algorithm (`authentication.c`)

```text
Algorithm: validateLogin(identifier, password, remember_me, ip)
1. Trim identifier; reject empty identifier or password (HTTP 400).
2. Query SQLite: SELECT * FROM users WHERE username = ?1 OR email = ?1 LIMIT 1.
3. If user not found:
   a. Record LOGIN / Failed event in login_activity and log file.
   b. Return generic message: "Invalid username/email or password." (HTTP 401).
4. If user.is_locked == 1:
   a. Record LOGIN / Account Locked event.
   b. Return HTTP 423 Locked with account locked notification.
5. Verify password using crypto_pwhash_str_verify(user.password_hash, password).
6. If password verification fails:
   a. failed_attempts = user.failed_attempts + 1.
   b. If failed_attempts >= 3:
      - Call lockAccount(user.id, user.username, ip) (sets is_locked=1, revokes sessions).
      - Record LOCKOUT / Account Locked event.
      - Return HTTP 423 Locked.
   c. Else:
      - Update failed_attempts in SQLite.
      - Record LOGIN / Failed event.
      - Return HTTP 401 with remaining attempts count.
7. If password verification succeeds:
   a. Reset failed_attempts = 0 and update last_login timestamp.
   b. Generate 32-byte CSPRNG session token using randombytes_buf().
   c. Hash token with SHA-256 and store ONLY token_hash in `sessions` table.
   d. Record LOGIN / Successful event.
   e. Return HTTP 200 with Set-Cookie: secureauth_session=<token>; HttpOnly; SameSite=Lax.
```

## 3. Password Strength Evaluation Algorithm (`security.c`)

```text
Algorithm: checkPasswordStrength(password, *out)
1. Initialize score = 0 and boolean flags (upper, lower, digit, special) = 0.
2. Iterate through each character of password (using `register` loop index):
   - Set has_upper if uppercase
   - Set has_lower if lowercase
   - Set has_digit if digit
   - Set has_special if punctuation/symbol
3. Score calculation:
   - +25 if length >= 8, +15 if length >= 12, +10 if length >= 16
   - +12 upper, +12 lower, +13 digit, +13 special (capped at 100)
4. Classify level:
   - 0-24: Very Weak | 25-49: Weak | 50-69: Medium | 70-89: Strong | 90-100: Very Strong
5. Set meets_policy = 1 iff length >= 8 AND all 4 character classes exist.
6. Generate actionable improvement suggestion.
```

## 4. Change Password & History Enforcement Algorithm (`authentication.c`)

```text
Algorithm: changeUserPassword(ctx, current, new_pw, confirm_pw, ip)
1. Authenticate caller via active session cookie/token.
2. Verify current password against stored Argon2id hash.
3. Verify new_pw == confirm_pw and meets password policy.
4. Reject if new_pw matches current hash OR any of the last 5 hashes in password_history.
5. Hash new_pw with Argon2id and update `users.password_hash`.
6. Append new hash to `password_history`.
7. Revoke ALL OTHER active sessions for this user (keep current session active).
8. Record PASSWORD_CHANGE / Password Changed audit event.
```

## 5. Login Activity Reporting & CSV Export Algorithm (`reports.c`)

```text
Algorithm: exportLoginReport(**out_csv, *out_len)
1. Verify caller has role == 'admin' via requireAdmin() RBAC middleware.
2. Fetch activity records into `struct LoginAttempt attempts[MAX_LOGIN_ATTEMPTS_ARRAY]`.
3. Write CSV header: ID,User ID,Username,Event Type,Status,Timestamp (UTC),IP Address.
4. For each entry:
   - Escape commas, quotes, newlines, and prefix spreadsheet formula characters (=,+,-,@).
   - Append row to dynamically resized buffer.
5. Return HTTP 200 with Content-Type: text/csv and Content-Disposition: attachment.
```
