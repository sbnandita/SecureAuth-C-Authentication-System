#include "project.h"
#include <stdio.h>
#include <string.h>
#include <sodium.h>

/* ==========================================================================
 * MODULE 2: authentication.c
 * Login verification, Argon2id hash comparison, secure session creation,
 * session validation, logout, and password change with history enforcement.
 * ========================================================================== */

int verifyPassword(const char *password_hash, const char *plain_password) {
    if (password_hash == NULL || plain_password == NULL || password_hash[0] == '\0') {
        return SA_ERR_WRONG_PASSWORD;
    }
    /* libsodium performs constant-time Argon2id verification */
    if (crypto_pwhash_str_verify(password_hash, plain_password, strlen(plain_password)) == 0) {
        return SA_OK;
    }
    return SA_ERR_WRONG_PASSWORD;
}

int createSession(int user_id,
                  int remember_me,
                  char *out_plain_token,
                  size_t token_size,
                  char *out_expires_at,
                  size_t expires_size,
                  int *out_max_age) {
    char token_hash[MAX_TOKEN_HEX_LEN];
    char created_at[MAX_TIMESTAMP_LEN];
    char expires_at[MAX_TIMESTAMP_LEN];
    int ttl = remember_me ? g_remember_session_timeout_seconds : g_session_timeout_seconds;
    int rc;

    if (user_id <= 0 || out_plain_token == NULL || token_size < MAX_TOKEN_HEX_LEN) {
        return SA_ERR_INVALID_INPUT;
    }

    rc = generateSecureToken(out_plain_token, token_size);
    if (rc != SA_OK) {
        return rc;
    }

    /* Store ONLY the SHA-256 hash of the session token in SQLite */
    rc = hashSessionToken(out_plain_token, token_hash, sizeof(token_hash));
    if (rc != SA_OK) {
        return rc;
    }

    formatCurrentTimestamp(created_at, sizeof(created_at));
    formatFutureTimestamp(ttl, expires_at, sizeof(expires_at));

    rc = dbCreateSession(user_id, token_hash, created_at, expires_at);
    if (rc != SA_OK) {
        return rc;
    }

    if (out_expires_at && expires_size > 0) {
        strncpy(out_expires_at, expires_at, expires_size - 1);
        out_expires_at[expires_size - 1] = '\0';
    }
    if (out_max_age) {
        *out_max_age = ttl;
    }

    return SA_OK;
}

int validateLogin(const char *identifier,
                  const char *password,
                  int remember_me,
                  const char *ip_address,
                  struct User *out_user,
                  char *out_token,
                  size_t token_size,
                  char *out_expires_at,
                  size_t expires_size,
                  int *out_max_age,
                  int *out_remaining_attempts,
                  char *err_msg,
                  size_t err_size) {
    auto char clean_id[MAX_EMAIL_LEN];
    struct User user;
    char now[MAX_TIMESTAMP_LEN];
    int rc;

    if (out_remaining_attempts) {
        *out_remaining_attempts = -1;
    }

    if (!identifier || !password || identifier[0] == '\0' || password[0] == '\0') {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Username/email and password are required.");
        }
        return SA_ERR_INVALID_INPUT;
    }

    strncpy(clean_id, identifier, sizeof(clean_id) - 1);
    clean_id[sizeof(clean_id) - 1] = '\0';
    trimString(clean_id);

    recordSecurityEventCounter();

    rc = dbFindUserByIdentifier(clean_id, &user);
    if (rc != SA_OK) {
        /*
         * Perform a dummy Argon2id hash comparison work factor delay concept is good;
         * here we strictly return a generic message without revealing whether the
         * username or email exists in the database.
         */
        saveLoginActivity(0, clean_id, "LOGIN", "Failed", ip_address);
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Invalid username/email or password.");
        }
        return SA_ERR_WRONG_PASSWORD;
    }

    if (user.is_locked) {
        saveLoginActivity(user.id, user.username, "LOGIN", "Account Locked", ip_address);
        if (out_remaining_attempts) {
            *out_remaining_attempts = 0;
        }
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size,
                     "Your account is locked after %d consecutive failed attempts. "
                     "Please contact an administrator to unlock it.",
                     g_max_failed_attempts);
        }
        return SA_ERR_ACCOUNT_LOCKED;
    }

    rc = verifyPassword(user.password_hash, password);
    if (rc != SA_OK) {
        int new_failures = user.failed_attempts + 1;
        int remaining = g_max_failed_attempts - new_failures;

        if (new_failures >= g_max_failed_attempts) {
            saveLoginActivity(user.id, user.username, "LOGIN", "Failed", ip_address);
            lockAccount(user.id, user.username, ip_address);
            if (out_remaining_attempts) {
                *out_remaining_attempts = 0;
            }
            if (err_msg && err_size > 0) {
                snprintf(err_msg, err_size,
                         "Account locked due to %d consecutive unsuccessful login attempts. "
                         "Contact an administrator to unlock your account.",
                         g_max_failed_attempts);
            }
            return SA_ERR_ACCOUNT_LOCKED;
        }

        dbUpdateFailedAttempts(user.id, new_failures, 0);
        saveLoginActivity(user.id, user.username, "LOGIN", "Failed", ip_address);
        if (out_remaining_attempts) {
            *out_remaining_attempts = remaining;
        }
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size,
                     "Invalid username/email or password. %d attempt%s remaining before account lock.",
                     remaining, remaining == 1 ? "" : "s");
        }
        return SA_ERR_WRONG_PASSWORD;
    }

    /* Successful authentication: reset consecutive failure count */
    formatCurrentTimestamp(now, sizeof(now));
    dbUpdateFailedAttempts(user.id, 0, 0);
    dbUpdateLastLogin(user.id, now);
    user.failed_attempts = 0;
    user.is_locked = 0;
    strncpy(user.last_login, now, sizeof(user.last_login) - 1);

    rc = createSession(user.id, remember_me, out_token, token_size,
                       out_expires_at, expires_size, out_max_age);
    if (rc != SA_OK) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Failed to create secure session.");
        }
        return rc;
    }

    saveLoginActivity(user.id, user.username, "LOGIN", "Successful", ip_address);

    if (out_user != NULL) {
        *out_user = user;
    }
    return SA_OK;
}

int authenticateSessionToken(const char *plain_token, struct AuthContext *out_ctx) {
    char token_hash[MAX_TOKEN_HEX_LEN];
    struct SessionInfo session;
    struct User user;
    int rc;

    if (plain_token == NULL || plain_token[0] == '\0' || out_ctx == NULL) {
        return SA_ERR_UNAUTHORIZED;
    }

    memset(out_ctx, 0, sizeof(*out_ctx));

    rc = hashSessionToken(plain_token, token_hash, sizeof(token_hash));
    if (rc != SA_OK) {
        return SA_ERR_UNAUTHORIZED;
    }

    rc = dbFindActiveSession(token_hash, &session);
    if (rc != SA_OK) {
        return SA_ERR_UNAUTHORIZED;
    }

    rc = dbFindUserById(session.user_id, &user);
    if (rc != SA_OK) {
        return SA_ERR_UNAUTHORIZED;
    }

    if (user.is_locked) {
        dbRevokeAllUserSessions(user.id, NULL);
        return SA_ERR_ACCOUNT_LOCKED;
    }

    out_ctx->user = user;
    out_ctx->session_id = session.id;
    strncpy(out_ctx->session_token_hash, token_hash, sizeof(out_ctx->session_token_hash) - 1);
    return SA_OK;
}

int userLogout(const struct AuthContext *ctx, const char *ip_address) {
    int rc;
    if (ctx == NULL || ctx->session_token_hash[0] == '\0') {
        return SA_ERR_UNAUTHORIZED;
    }
    rc = dbRevokeSession(ctx->session_token_hash);
    saveLoginActivity(ctx->user.id, ctx->user.username, "LOGOUT", "Logout", ip_address);
    return rc;
}

int logoutAllUserSessions(const struct AuthContext *ctx, const char *ip_address) {
    int rc;
    if (ctx == NULL) {
        return SA_ERR_UNAUTHORIZED;
    }
    rc = dbRevokeAllUserSessions(ctx->user.id, NULL);
    saveLoginActivity(ctx->user.id, ctx->user.username, "LOGOUT_ALL", "Logout", ip_address);
    return rc;
}

int changeUserPassword(const struct AuthContext *ctx,
                       const char *current_password,
                       const char *new_password,
                       const char *confirm_password,
                       const char *ip_address,
                       char *err_msg,
                       size_t err_size) {
    char prev_hashes[PASSWORD_HISTORY_LIMIT][MAX_HASH_LEN];
    char new_hash[MAX_HASH_LEN];
    int history_count;
    int rc;

    if (ctx == NULL || !current_password || !new_password || !confirm_password) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "All password fields are required.");
        }
        return SA_ERR_INVALID_INPUT;
    }

    if (verifyPassword(ctx->user.password_hash, current_password) != SA_OK) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Current password is incorrect.");
        }
        return SA_ERR_WRONG_PASSWORD;
    }

    if (strcmp(new_password, confirm_password) != 0) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "New password and confirmation do not match.");
        }
        return SA_ERR_INVALID_INPUT;
    }

    rc = validatePasswordPolicy(new_password, err_msg, err_size);
    if (rc != SA_OK) {
        return rc;
    }

    /* Check against current password */
    if (verifyPassword(ctx->user.password_hash, new_password) == SA_OK) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "New password must be different from your current password.");
        }
        return SA_ERR_PASSWORD_REUSED;
    }

    /* Reject previously used password hashes stored in password_history */
    history_count = dbGetPasswordHistory(ctx->user.id, prev_hashes, PASSWORD_HISTORY_LIMIT);
    for (int i = 0; i < history_count; i++) {
        if (verifyPassword(prev_hashes[i], new_password) == SA_OK) {
            if (err_msg && err_size > 0) {
                snprintf(err_msg, err_size,
                         "You cannot reuse one of your last %d passwords.", PASSWORD_HISTORY_LIMIT);
            }
            return SA_ERR_PASSWORD_REUSED;
        }
    }

    rc = hashPasswordArgon2id(new_password, new_hash, sizeof(new_hash));
    if (rc != SA_OK) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Cryptographic error while hashing new password.");
        }
        return rc;
    }

    rc = dbUpdatePasswordHash(ctx->user.id, new_hash);
    if (rc != SA_OK) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Failed to update password in database.");
        }
        return rc;
    }

    dbSavePasswordHistory(ctx->user.id, new_hash);

    /* Invalidate all OTHER active sessions while preserving the current session */
    dbRevokeAllUserSessions(ctx->user.id, ctx->session_token_hash);

    saveLoginActivity(ctx->user.id, ctx->user.username,
                      "PASSWORD_CHANGE", "Password Changed", ip_address);
    recordSecurityEventCounter();
    return SA_OK;
}
