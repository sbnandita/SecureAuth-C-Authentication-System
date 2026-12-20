#include "project.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sodium.h>

/* ==========================================================================
 * MODULE 3: security.c
 * Password strength evaluation, password policy enforcement, Argon2id
 * hashing (via libsodium), SHA-256 session token hashing, account lock/unlock,
 * security score calculation, and union-based secondary authentication.
 *
 * Mandatory C Concepts demonstrated here:
 *   - extern definitions (shared security config declared in project.h)
 *   - register loop counters (compiler hint for hot character loops)
 *   - static local variable (retains value across function calls)
 *   - auto local variables
 *   - union AuthenticationMethod with enum AuthMethodType tag
 *   - pointers to structures and strings
 * ========================================================================== */

/* Definitions for extern configuration variables declared in project.h */
int  g_max_failed_attempts             = 3;
int  g_min_password_length             = 8;
int  g_session_timeout_seconds         = 86400;   /* 24 hours */
int  g_remember_session_timeout_seconds = 604800; /* 7 days */
char g_db_path[256]                    = "data/secureauth.db";
char g_log_file_path[256]              = "logs/login_activity.log";
char g_allowed_origin[256]             = "http://localhost:5173";
char g_static_dir[256]                 = "../frontend/dist";

int securityInit(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "[SECURITY] Failed to initialize libsodium.\n");
        return SA_ERR_CRYPTO;
    }
    return SA_OK;
}

/*
 * Demonstrates the `static` storage class:
 * `total_security_events` keeps its value across repeated calls for the
 * lifetime of the server process instead of resetting on each call.
 */
int recordSecurityEventCounter(void) {
    static int total_security_events = 0;
    total_security_events++;
    return total_security_events;
}

void trimString(char *str) {
    char *start;
    size_t len;

    if (str == NULL) {
        return;
    }
    start = str;
    while (*start && isspace((unsigned char)*start)) {
        start++;
    }
    if (start != str) {
        memmove(str, start, strlen(start) + 1);
    }
    len = strlen(str);
    while (len > 0 && isspace((unsigned char)str[len - 1])) {
        str[len - 1] = '\0';
        len--;
    }
}

int isValidUsernameChars(const char *username) {
    /* register is a compiler hint suggesting fast CPU register storage */
    register size_t i;
    size_t len;

    if (username == NULL) {
        return 0;
    }
    len = strlen(username);
    if (len < 3 || len > 32) {
        return 0;
    }
    if (!isalpha((unsigned char)username[0])) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)username[i];
        if (!isalnum(c) && c != '_' && c != '.' && c != '-') {
            return 0;
        }
    }
    return 1;
}

static int isSpecialChar(unsigned char c) {
    const char *specials = "!@#$%^&*()-_=+[]{}|;:',.<>?/`~\"\\";
    register size_t i;
    for (i = 0; specials[i] != '\0'; i++) {
        if ((unsigned char)specials[i] == c) {
            return 1;
        }
    }
    return 0;
}

void checkPasswordStrength(const char *password, struct PasswordAnalysis *out) {
    /* auto: explicit local automatic storage duration */
    auto int score = 0;
    register size_t i;
    size_t len;
    int variety = 0;

    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));

    if (password == NULL) {
        strcpy(out->level, "Very Weak");
        strcpy(out->suggestion, "Enter a password with at least 8 characters.");
        return;
    }

    len = strlen(password);
    out->length = (int)len;

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)password[i];
        if (isupper(c))      out->has_upper = 1;
        else if (islower(c)) out->has_lower = 1;
        else if (isdigit(c)) out->has_digit = 1;
        else if (isSpecialChar(c) || ispunct(c)) out->has_special = 1;
    }

    if (len >= (size_t)g_min_password_length) score += 25;
    if (len >= 12)                            score += 15;
    if (len >= 16)                            score += 10;

    if (out->has_upper)   { score += 12; variety++; }
    if (out->has_lower)   { score += 12; variety++; }
    if (out->has_digit)   { score += 13; variety++; }
    if (out->has_special) { score += 13; variety++; }

    if (score > 100) score = 100;
    out->score = score;

    out->meets_policy = (len >= (size_t)g_min_password_length &&
                         len <= MAX_PASSWORD_LEN &&
                         out->has_upper &&
                         out->has_lower &&
                         out->has_digit &&
                         out->has_special);

    if (score < 25) {
        strcpy(out->level, "Very Weak");
    } else if (score < 50) {
        strcpy(out->level, "Weak");
    } else if (score < 70) {
        strcpy(out->level, "Medium");
    } else if (score < 90) {
        strcpy(out->level, "Strong");
    } else {
        strcpy(out->level, "Very Strong");
    }

    if (len < (size_t)g_min_password_length) {
        snprintf(out->suggestion, sizeof(out->suggestion),
                 "Use at least %d characters for a stronger password.", g_min_password_length);
    } else if (!out->has_upper) {
        strcpy(out->suggestion, "Add at least one uppercase letter (A-Z).");
    } else if (!out->has_lower) {
        strcpy(out->suggestion, "Add at least one lowercase letter (a-z).");
    } else if (!out->has_digit) {
        strcpy(out->suggestion, "Add at least one number (0-9).");
    } else if (!out->has_special) {
        strcpy(out->suggestion, "Add at least one special character (e.g., !@#$%^&*).");
    } else if (len < 12) {
        strcpy(out->suggestion, "Good policy compliance. Increase length to 12+ characters for maximum security.");
    } else if (variety == 4) {
        strcpy(out->suggestion, "Excellent password strength! Never reuse it across other services.");
    }
}

int validatePasswordPolicy(const char *password, char *err_msg, size_t err_size) {
    struct PasswordAnalysis analysis;

    if (password == NULL || password[0] == '\0') {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Password is required.");
        }
        return SA_ERR_WEAK_PASSWORD;
    }

    if (strlen(password) > MAX_PASSWORD_LEN) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Password must not exceed %d characters.", MAX_PASSWORD_LEN);
        }
        return SA_ERR_WEAK_PASSWORD;
    }

    checkPasswordStrength(password, &analysis);
    if (!analysis.meets_policy) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size,
                     "Password does not meet security policy: minimum %d characters, "
                     "uppercase, lowercase, number, and special character required.",
                     g_min_password_length);
        }
        return SA_ERR_WEAK_PASSWORD;
    }

    return SA_OK;
}

/*
 * Real Argon2id password hashing using libsodium.
 * Output format includes algorithm ($argon2id$), parameters, random salt, and hash.
 */
int hashPasswordArgon2id(const char *plain_password, char *out_hash, size_t out_size) {
    if (plain_password == NULL || out_hash == NULL || out_size < crypto_pwhash_STRBYTES) {
        return SA_ERR_INVALID_INPUT;
    }

    if (crypto_pwhash_str(out_hash,
                          plain_password,
                          strlen(plain_password),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        return SA_ERR_CRYPTO;
    }

    return SA_OK;
}

/* Generates 256 bits of CSPRNG randomness hex-encoded into 64 characters. */
int generateSecureToken(char *out_hex, size_t out_size) {
    unsigned char raw[32];

    if (out_hex == NULL || out_size < (sizeof(raw) * 2 + 1)) {
        return SA_ERR_INVALID_INPUT;
    }

    randombytes_buf(raw, sizeof(raw));
    sodium_bin2hex(out_hex, out_size, raw, sizeof(raw));
    sodium_memzero(raw, sizeof(raw));
    return SA_OK;
}

/* Hashes a plaintext session token with SHA-256 before storing or querying SQLite. */
int hashSessionToken(const char *plain_token, char *out_hex, size_t out_size) {
    unsigned char digest[crypto_hash_sha256_BYTES];

    if (plain_token == NULL || out_hex == NULL || out_size < (sizeof(digest) * 2 + 1)) {
        return SA_ERR_INVALID_INPUT;
    }

    crypto_hash_sha256(digest, (const unsigned char *)plain_token, strlen(plain_token));
    sodium_bin2hex(out_hex, out_size, digest, sizeof(digest));
    return SA_OK;
}

int lockAccount(int user_id, const char *username, const char *ip_address) {
    int rc = dbSetLockStatus(user_id, 1, g_max_failed_attempts);
    if (rc != SA_OK) {
        return rc;
    }
    /* Revoke any open sessions when an account is locked for safety */
    dbRevokeAllUserSessions(user_id, NULL);
    saveLoginActivity(user_id, username ? username : "unknown",
                      "LOCKOUT", "Account Locked", ip_address);
    recordSecurityEventCounter();
    return SA_OK;
}

int unlockAccount(int user_id, const char *admin_username, const char *ip_address,
                  char *err_msg, size_t err_size) {
    struct User target;
    int rc;

    rc = dbFindUserById(user_id, &target);
    if (rc != SA_OK) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "User account not found.");
        }
        return SA_ERR_NOT_FOUND;
    }

    rc = dbSetLockStatus(user_id, 0, 0);
    if (rc != SA_OK) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Failed to update account lock status.");
        }
        return rc;
    }

    {
        char event_desc[MAX_EVENT_LEN];
        snprintf(event_desc, sizeof(event_desc), "UNLOCK_BY_%.20s",
                 admin_username ? admin_username : "admin");
        saveLoginActivity(target.id, target.username, event_desc, "Successful", ip_address);
    }
    recordSecurityEventCounter();
    return SA_OK;
}

int computeSecurityScore(int is_locked, int failed_attempts, int has_recent_login, int active_sessions) {
    auto int score = 70; /* Policy-compliant Argon2id baseline */

    if (has_recent_login) score += 15;
    if (active_sessions >= 1 && active_sessions <= 2) score += 15;
    else if (active_sessions > 3) score -= 5;

    score -= (failed_attempts * 15);
    if (is_locked) score -= 40;

    if (score < 0) score = 0;
    if (score > 100) score = 100;
    return score;
}

void formatCurrentTimestamp(char *out, size_t out_size) {
    time_t now;
    struct tm *utc;

    if (out == NULL || out_size == 0) {
        return;
    }
    now = time(NULL);
    utc = gmtime(&now);
    if (utc != NULL) {
        strftime(out, out_size, "%Y-%m-%d %H:%M:%S", utc);
    } else {
        out[0] = '\0';
    }
}

void formatFutureTimestamp(int seconds_ahead, char *out, size_t out_size) {
    time_t target;
    struct tm *utc;

    if (out == NULL || out_size == 0) {
        return;
    }
    target = time(NULL) + (time_t)seconds_ahead;
    utc = gmtime(&target);
    if (utc != NULL) {
        strftime(out, out_size, "%Y-%m-%d %H:%M:%S", utc);
    } else {
        out[0] = '\0';
    }
}

/* ==========================================================================
 * UNION USAGE: SecondaryAuthContext + union AuthenticationMethod
 * Demonstrates safely reading/writing union members using an explicit
 * enum AuthMethodType tag (`active_type`).
 * ========================================================================== */

int initSecondaryAuthOtp(struct SecondaryAuthContext *ctx, const char *code, int ttl_seconds) {
    if (ctx == NULL || code == NULL || ttl_seconds <= 0) {
        return SA_ERR_INVALID_INPUT;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->active_type = AUTH_METHOD_OTP;
    strncpy(ctx->method.otp.code, code, sizeof(ctx->method.otp.code) - 1);
    ctx->method.otp.expires_at = (long long)time(NULL) + (long long)ttl_seconds;
    return SA_OK;
}

int initSecondaryAuthQuestion(struct SecondaryAuthContext *ctx, const char *question, const char *answer) {
    if (ctx == NULL || question == NULL || answer == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->active_type = AUTH_METHOD_SECURITY_QUESTION;
    strncpy(ctx->method.security_question.question, question,
            sizeof(ctx->method.security_question.question) - 1);
    return hashPasswordArgon2id(answer,
                                ctx->method.security_question.answer_hash,
                                sizeof(ctx->method.security_question.answer_hash));
}

int verifySecondaryAuthMethod(const struct SecondaryAuthContext *ctx, const char *response) {
    if (ctx == NULL || response == NULL) {
        return SA_ERR_INVALID_INPUT;
    }

    switch (ctx->active_type) {
        case AUTH_METHOD_OTP: {
            long long now = (long long)time(NULL);
            size_t a_len = strlen(ctx->method.otp.code);
            size_t b_len = strlen(response);
            if (now > ctx->method.otp.expires_at) {
                return SA_ERR_UNAUTHORIZED;
            }
            if (a_len == b_len &&
                sodium_memcmp(ctx->method.otp.code, response, a_len) == 0) {
                return SA_OK;
            }
            return SA_ERR_WRONG_PASSWORD;
        }
        case AUTH_METHOD_SECURITY_QUESTION: {
            if (verifyPassword(ctx->method.security_question.answer_hash, response) == SA_OK) {
                return SA_OK;
            }
            return SA_ERR_WRONG_PASSWORD;
        }
        case AUTH_METHOD_NONE:
        default:
            return SA_ERR_INVALID_INPUT;
    }
}
