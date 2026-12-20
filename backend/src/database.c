#include "project.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * MODULE 5: database.c
 * SQLite database initialization, parameterized queries, and CRUD helpers.
 * All SQL statements use sqlite3_prepare_v2() + sqlite3_bind_*() to prevent
 * SQL injection attacks completely.
 * ========================================================================== */

static sqlite3 *g_db = NULL;

static void copyStrSafe(char *dst, size_t dst_size, const unsigned char *src) {
    if (dst_size == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    strncpy(dst, (const char *)src, dst_size - 1);
    dst[dst_size - 1] = '\0';
}

sqlite3 *dbGetHandle(void) {
    return g_db;
}

int dbInit(const char *db_path) {
    auto int rc = SQLITE_OK;
    char *errmsg = NULL;

    const char *schema_sql =
        "PRAGMA foreign_keys = ON;"
        "PRAGMA journal_mode = WAL;"

        "CREATE TABLE IF NOT EXISTS users ("
        "    id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "    full_name TEXT NOT NULL,"
        "    username TEXT NOT NULL UNIQUE COLLATE NOCASE,"
        "    email TEXT NOT NULL UNIQUE COLLATE NOCASE,"
        "    password_hash TEXT NOT NULL,"
        "    role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),"
        "    failed_attempts INTEGER NOT NULL DEFAULT 0,"
        "    is_locked INTEGER NOT NULL DEFAULT 0,"
        "    created_at TEXT NOT NULL,"
        "    last_login TEXT DEFAULT ''"
        ");"

        "CREATE TABLE IF NOT EXISTS login_activity ("
        "    id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "    user_id INTEGER,"
        "    username TEXT NOT NULL,"
        "    event_type TEXT NOT NULL,"
        "    status TEXT NOT NULL,"
        "    timestamp TEXT NOT NULL,"
        "    ip_address TEXT DEFAULT '',"
        "    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL"
        ");"

        "CREATE TABLE IF NOT EXISTS sessions ("
        "    id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "    user_id INTEGER NOT NULL,"
        "    session_token_hash TEXT NOT NULL UNIQUE,"
        "    created_at TEXT NOT NULL,"
        "    expires_at TEXT NOT NULL,"
        "    revoked INTEGER NOT NULL DEFAULT 0,"
        "    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE"
        ");"

        "CREATE TABLE IF NOT EXISTS password_history ("
        "    id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "    user_id INTEGER NOT NULL,"
        "    password_hash TEXT NOT NULL,"
        "    created_at TEXT NOT NULL,"
        "    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE"
        ");"

        "CREATE INDEX IF NOT EXISTS idx_login_activity_user ON login_activity(user_id);"
        "CREATE INDEX IF NOT EXISTS idx_login_activity_time ON login_activity(timestamp);"
        "CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(session_token_hash);";

    if (db_path == NULL || db_path[0] == '\0') {
        return SA_ERR_INVALID_INPUT;
    }

    rc = sqlite3_open(db_path, &g_db);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "[DB] Failed to open database %s: %s\n",
                db_path, g_db ? sqlite3_errmsg(g_db) : "unknown error");
        if (g_db) {
            sqlite3_close(g_db);
            g_db = NULL;
        }
        return SA_ERR_DB;
    }

    sqlite3_busy_timeout(g_db, 5000);

    rc = sqlite3_exec(g_db, schema_sql, NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "[DB] Schema initialization error: %s\n", errmsg ? errmsg : "unknown");
        sqlite3_free(errmsg);
        sqlite3_close(g_db);
        g_db = NULL;
        return SA_ERR_DB;
    }

    return SA_OK;
}

void dbClose(void) {
    if (g_db != NULL) {
        sqlite3_close(g_db);
        g_db = NULL;
    }
}

int dbHasAnyAdmin(void) {
    sqlite3_stmt *stmt = NULL;
    int count = 0;
    const char *sql = "SELECT COUNT(*) FROM users WHERE role = 'admin';";

    if (g_db == NULL) {
        return 0;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        count = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return count > 0;
}

int dbCreateInitialAdmin(const char *full_name,
                         const char *username,
                         const char *email,
                         const char *password,
                         char *err_msg,
                         size_t err_size) {
    struct User admin;
    int rc;

    if (!full_name || !username || !email || !password) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "All admin fields are required.");
        }
        return SA_ERR_INVALID_INPUT;
    }

    if (!validateEmail(email)) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Invalid administrator email format.");
        }
        return SA_ERR_INVALID_INPUT;
    }

    if (!isValidUsernameChars(username)) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Invalid administrator username format.");
        }
        return SA_ERR_INVALID_INPUT;
    }

    rc = validatePasswordPolicy(password, err_msg, err_size);
    if (rc != SA_OK) {
        return rc;
    }

    if (dbUsernameExists(username) || dbEmailExists(email)) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Admin username or email already exists.");
        }
        return SA_ERR_EXISTS;
    }

    memset(&admin, 0, sizeof(admin));
    strncpy(admin.full_name, full_name, MAX_NAME_LEN - 1);
    strncpy(admin.username, username, MAX_USERNAME_LEN - 1);
    strncpy(admin.email, email, MAX_EMAIL_LEN - 1);
    strncpy(admin.role, "admin", MAX_ROLE_LEN - 1);
    admin.failed_attempts = 0;
    admin.is_locked = 0;
    formatCurrentTimestamp(admin.created_at, sizeof(admin.created_at));

    rc = hashPasswordArgon2id(password, admin.password_hash, sizeof(admin.password_hash));
    if (rc != SA_OK) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Failed to hash administrator password.");
        }
        return rc;
    }

    rc = dbCreateUser(&admin);
    if (rc != SA_OK) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Database error while creating administrator.");
        }
        return rc;
    }

    dbSavePasswordHistory(admin.id, admin.password_hash);
    saveLoginActivity(admin.id, admin.username, "ADMIN_INITIALIZED", "Successful", "local");
    return SA_OK;
}

int dbEnsureInitialAdminFromEnv(void) {
    const char *env_user  = getenv("SECUREAUTH_ADMIN_USERNAME");
    const char *env_email = getenv("SECUREAUTH_ADMIN_EMAIL");
    const char *env_pass  = getenv("SECUREAUTH_ADMIN_PASSWORD");
    const char *env_name  = getenv("SECUREAUTH_ADMIN_NAME");
    char err[256] = {0};

    if (env_user == NULL || env_email == NULL || env_pass == NULL ||
        env_user[0] == '\0' || env_email[0] == '\0' || env_pass[0] == '\0') {
        if (!dbHasAnyAdmin()) {
            printf("[SETUP] No administrator account found.\n");
            printf("[SETUP] Create one safely without hardcoding credentials:\n");
            printf("        secureauth_server --init-admin\n");
            printf("        (or set SECUREAUTH_ADMIN_USERNAME, SECUREAUTH_ADMIN_EMAIL, SECUREAUTH_ADMIN_PASSWORD)\n");
        }
        return SA_OK;
    }

    if (dbUsernameExists(env_user) || dbEmailExists(env_email)) {
        return SA_OK;
    }

    if (dbCreateInitialAdmin(env_name && env_name[0] ? env_name : "System Administrator",
                             env_user, env_email, env_pass, err, sizeof(err)) != SA_OK) {
        fprintf(stderr, "[SETUP] Could not create initial admin from env: %s\n", err);
        return SA_ERR_INVALID_INPUT;
    }

    printf("[SETUP] Initial administrator '%s' created safely from environment variables.\n", env_user);
    return SA_OK;
}

int dbUsernameExists(const char *username) {
    sqlite3_stmt *stmt = NULL;
    int exists = 0;
    const char *sql = "SELECT 1 FROM users WHERE username = ?1 LIMIT 1;";

    if (g_db == NULL || username == NULL || username[0] == '\0') {
        return 0;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_STATIC);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        exists = 1;
    }
    sqlite3_finalize(stmt);
    return exists;
}

int dbEmailExists(const char *email) {
    sqlite3_stmt *stmt = NULL;
    int exists = 0;
    const char *sql = "SELECT 1 FROM users WHERE email = ?1 LIMIT 1;";

    if (g_db == NULL || email == NULL || email[0] == '\0') {
        return 0;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_text(stmt, 1, email, -1, SQLITE_STATIC);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        exists = 1;
    }
    sqlite3_finalize(stmt);
    return exists;
}

int dbCreateUser(struct User *user) {
    sqlite3_stmt *stmt = NULL;
    int rc;
    const char *sql =
        "INSERT INTO users (full_name, username, email, password_hash, role, "
        "failed_attempts, is_locked, created_at, last_login) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);";

    if (g_db == NULL || user == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }

    sqlite3_bind_text(stmt, 1, user->full_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, user->username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, user->email, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, user->password_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, user->role[0] ? user->role : "user", -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 6, user->failed_attempts);
    sqlite3_bind_int(stmt, 7, user->is_locked);
    sqlite3_bind_text(stmt, 8, user->created_at, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, user->last_login, -1, SQLITE_TRANSIENT);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc == SQLITE_CONSTRAINT) {
        return SA_ERR_EXISTS;
    }
    if (rc != SQLITE_DONE) {
        return SA_ERR_DB;
    }

    user->id = (int)sqlite3_last_insert_rowid(g_db);
    return SA_OK;
}

static void populateUserFromRow(sqlite3_stmt *stmt, struct User *out_user) {
    memset(out_user, 0, sizeof(*out_user));
    out_user->id = sqlite3_column_int(stmt, 0);
    copyStrSafe(out_user->full_name, sizeof(out_user->full_name), sqlite3_column_text(stmt, 1));
    copyStrSafe(out_user->username, sizeof(out_user->username), sqlite3_column_text(stmt, 2));
    copyStrSafe(out_user->email, sizeof(out_user->email), sqlite3_column_text(stmt, 3));
    copyStrSafe(out_user->password_hash, sizeof(out_user->password_hash), sqlite3_column_text(stmt, 4));
    copyStrSafe(out_user->role, sizeof(out_user->role), sqlite3_column_text(stmt, 5));
    out_user->failed_attempts = sqlite3_column_int(stmt, 6);
    out_user->is_locked = sqlite3_column_int(stmt, 7);
    copyStrSafe(out_user->created_at, sizeof(out_user->created_at), sqlite3_column_text(stmt, 8));
    copyStrSafe(out_user->last_login, sizeof(out_user->last_login), sqlite3_column_text(stmt, 9));
}

int dbFindUserByIdentifier(const char *identifier, struct User *out_user) {
    sqlite3_stmt *stmt = NULL;
    int rc = SA_ERR_NOT_FOUND;
    const char *sql =
        "SELECT id, full_name, username, email, password_hash, role, "
        "failed_attempts, is_locked, created_at, last_login "
        "FROM users WHERE username = ?1 OR email = ?1 LIMIT 1;";

    if (g_db == NULL || identifier == NULL || out_user == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }
    sqlite3_bind_text(stmt, 1, identifier, -1, SQLITE_STATIC);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        populateUserFromRow(stmt, out_user);
        rc = SA_OK;
    }
    sqlite3_finalize(stmt);
    return rc;
}

int dbFindUserById(int user_id, struct User *out_user) {
    sqlite3_stmt *stmt = NULL;
    int rc = SA_ERR_NOT_FOUND;
    const char *sql =
        "SELECT id, full_name, username, email, password_hash, role, "
        "failed_attempts, is_locked, created_at, last_login "
        "FROM users WHERE id = ?1 LIMIT 1;";

    if (g_db == NULL || user_id <= 0 || out_user == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }
    sqlite3_bind_int(stmt, 1, user_id);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        populateUserFromRow(stmt, out_user);
        rc = SA_OK;
    }
    sqlite3_finalize(stmt);
    return rc;
}

int dbUpdateFailedAttempts(int user_id, int failed_attempts, int is_locked) {
    sqlite3_stmt *stmt = NULL;
    int rc;
    const char *sql = "UPDATE users SET failed_attempts = ?1, is_locked = ?2 WHERE id = ?3;";

    if (g_db == NULL || user_id <= 0) {
        return SA_ERR_INVALID_INPUT;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }
    sqlite3_bind_int(stmt, 1, failed_attempts);
    sqlite3_bind_int(stmt, 2, is_locked);
    sqlite3_bind_int(stmt, 3, user_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? SA_OK : SA_ERR_DB;
}

int dbSetLockStatus(int user_id, int is_locked, int failed_attempts) {
    return dbUpdateFailedAttempts(user_id, failed_attempts, is_locked);
}

int dbUpdateLastLogin(int user_id, const char *timestamp) {
    sqlite3_stmt *stmt = NULL;
    int rc;
    const char *sql = "UPDATE users SET last_login = ?1 WHERE id = ?2;";

    if (g_db == NULL || user_id <= 0 || timestamp == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }
    sqlite3_bind_text(stmt, 1, timestamp, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, user_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? SA_OK : SA_ERR_DB;
}

int dbUpdatePasswordHash(int user_id, const char *new_hash) {
    sqlite3_stmt *stmt = NULL;
    int rc;
    const char *sql = "UPDATE users SET password_hash = ?1 WHERE id = ?2;";

    if (g_db == NULL || user_id <= 0 || new_hash == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }
    sqlite3_bind_text(stmt, 1, new_hash, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, user_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? SA_OK : SA_ERR_DB;
}

int dbSavePasswordHistory(int user_id, const char *password_hash) {
    sqlite3_stmt *stmt = NULL;
    char ts[MAX_TIMESTAMP_LEN];
    int rc;
    const char *sql =
        "INSERT INTO password_history (user_id, password_hash, created_at) "
        "VALUES (?1, ?2, ?3);";

    if (g_db == NULL || user_id <= 0 || password_hash == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    formatCurrentTimestamp(ts, sizeof(ts));
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }
    sqlite3_bind_int(stmt, 1, user_id);
    sqlite3_bind_text(stmt, 2, password_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, ts, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? SA_OK : SA_ERR_DB;
}

int dbGetPasswordHistory(int user_id, char hashes[][MAX_HASH_LEN], int max_items) {
    sqlite3_stmt *stmt = NULL;
    int count = 0;
    const char *sql =
        "SELECT password_hash FROM password_history "
        "WHERE user_id = ?1 ORDER BY id DESC LIMIT ?2;";

    if (g_db == NULL || user_id <= 0 || hashes == NULL || max_items <= 0) {
        return 0;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_int(stmt, 1, user_id);
    sqlite3_bind_int(stmt, 2, max_items);
    while (sqlite3_step(stmt) == SQLITE_ROW && count < max_items) {
        copyStrSafe(hashes[count], MAX_HASH_LEN, sqlite3_column_text(stmt, 0));
        count++;
    }
    sqlite3_finalize(stmt);
    return count;
}

int dbCreateSession(int user_id, const char *token_hash,
                    const char *created_at, const char *expires_at) {
    sqlite3_stmt *stmt = NULL;
    int rc;
    const char *sql =
        "INSERT INTO sessions (user_id, session_token_hash, created_at, expires_at, revoked) "
        "VALUES (?1, ?2, ?3, ?4, 0);";

    if (g_db == NULL || user_id <= 0 || !token_hash || !created_at || !expires_at) {
        return SA_ERR_INVALID_INPUT;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }
    sqlite3_bind_int(stmt, 1, user_id);
    sqlite3_bind_text(stmt, 2, token_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, created_at, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, expires_at, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? SA_OK : SA_ERR_DB;
}

int dbFindActiveSession(const char *token_hash, struct SessionInfo *out_session) {
    sqlite3_stmt *stmt = NULL;
    char now[MAX_TIMESTAMP_LEN];
    int rc = SA_ERR_UNAUTHORIZED;
    const char *sql =
        "SELECT id, user_id, session_token_hash, created_at, expires_at, revoked "
        "FROM sessions WHERE session_token_hash = ?1 AND revoked = 0 LIMIT 1;";

    if (g_db == NULL || token_hash == NULL || out_session == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }
    sqlite3_bind_text(stmt, 1, token_hash, -1, SQLITE_STATIC);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        memset(out_session, 0, sizeof(*out_session));
        out_session->id = sqlite3_column_int(stmt, 0);
        out_session->user_id = sqlite3_column_int(stmt, 1);
        copyStrSafe(out_session->token_hash, sizeof(out_session->token_hash), sqlite3_column_text(stmt, 2));
        copyStrSafe(out_session->created_at, sizeof(out_session->created_at), sqlite3_column_text(stmt, 3));
        copyStrSafe(out_session->expires_at, sizeof(out_session->expires_at), sqlite3_column_text(stmt, 4));
        out_session->revoked = sqlite3_column_int(stmt, 5);

        formatCurrentTimestamp(now, sizeof(now));
        if (strcmp(out_session->expires_at, now) > 0) {
            rc = SA_OK;
        } else {
            /* Expired session: revoke it immediately */
            sqlite3_finalize(stmt);
            dbRevokeSession(token_hash);
            return SA_ERR_UNAUTHORIZED;
        }
    }
    sqlite3_finalize(stmt);
    return rc;
}

int dbRevokeSession(const char *token_hash) {
    sqlite3_stmt *stmt = NULL;
    int rc;
    const char *sql = "UPDATE sessions SET revoked = 1 WHERE session_token_hash = ?1;";

    if (g_db == NULL || token_hash == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }
    sqlite3_bind_text(stmt, 1, token_hash, -1, SQLITE_STATIC);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? SA_OK : SA_ERR_DB;
}

int dbRevokeAllUserSessions(int user_id, const char *except_token_hash) {
    sqlite3_stmt *stmt = NULL;
    int rc;

    if (g_db == NULL || user_id <= 0) {
        return SA_ERR_INVALID_INPUT;
    }

    if (except_token_hash && except_token_hash[0] != '\0') {
        const char *sql =
            "UPDATE sessions SET revoked = 1 "
            "WHERE user_id = ?1 AND session_token_hash != ?2 AND revoked = 0;";
        if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            return SA_ERR_DB;
        }
        sqlite3_bind_int(stmt, 1, user_id);
        sqlite3_bind_text(stmt, 2, except_token_hash, -1, SQLITE_STATIC);
    } else {
        const char *sql = "UPDATE sessions SET revoked = 1 WHERE user_id = ?1 AND revoked = 0;";
        if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            return SA_ERR_DB;
        }
        sqlite3_bind_int(stmt, 1, user_id);
    }

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? SA_OK : SA_ERR_DB;
}

int dbCountActiveSessions(int user_id) {
    sqlite3_stmt *stmt = NULL;
    char now[MAX_TIMESTAMP_LEN];
    int count = 0;
    const char *sql =
        "SELECT COUNT(*) FROM sessions "
        "WHERE user_id = ?1 AND revoked = 0 AND expires_at > ?2;";

    if (g_db == NULL || user_id <= 0) {
        return 0;
    }
    formatCurrentTimestamp(now, sizeof(now));
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_int(stmt, 1, user_id);
    sqlite3_bind_text(stmt, 2, now, -1, SQLITE_STATIC);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        count = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return count;
}

int dbListUserSessions(int user_id, struct SessionInfo *out_sessions, int max_items) {
    sqlite3_stmt *stmt = NULL;
    char now[MAX_TIMESTAMP_LEN];
    int count = 0;
    const char *sql =
        "SELECT id, user_id, session_token_hash, created_at, expires_at, revoked "
        "FROM sessions WHERE user_id = ?1 AND revoked = 0 AND expires_at > ?2 "
        "ORDER BY id DESC LIMIT ?3;";

    if (g_db == NULL || user_id <= 0 || !out_sessions || max_items <= 0) {
        return 0;
    }
    formatCurrentTimestamp(now, sizeof(now));
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_int(stmt, 1, user_id);
    sqlite3_bind_text(stmt, 2, now, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 3, max_items);
    while (sqlite3_step(stmt) == SQLITE_ROW && count < max_items) {
        out_sessions[count].id = sqlite3_column_int(stmt, 0);
        out_sessions[count].user_id = sqlite3_column_int(stmt, 1);
        copyStrSafe(out_sessions[count].token_hash, MAX_TOKEN_HEX_LEN, sqlite3_column_text(stmt, 2));
        copyStrSafe(out_sessions[count].created_at, MAX_TIMESTAMP_LEN, sqlite3_column_text(stmt, 3));
        copyStrSafe(out_sessions[count].expires_at, MAX_TIMESTAMP_LEN, sqlite3_column_text(stmt, 4));
        out_sessions[count].revoked = sqlite3_column_int(stmt, 5);
        count++;
    }
    sqlite3_finalize(stmt);
    return count;
}

int dbInsertLoginActivity(const struct LoginAttempt *attempt) {
    sqlite3_stmt *stmt = NULL;
    int rc;
    const char *sql =
        "INSERT INTO login_activity (user_id, username, event_type, status, timestamp, ip_address) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6);";

    if (g_db == NULL || attempt == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }
    if (attempt->user_id > 0) {
        sqlite3_bind_int(stmt, 1, attempt->user_id);
    } else {
        sqlite3_bind_null(stmt, 1);
    }
    sqlite3_bind_text(stmt, 2, attempt->username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, attempt->event_type, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, attempt->status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, attempt->timestamp, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, attempt->ip_address, -1, SQLITE_TRANSIENT);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? SA_OK : SA_ERR_DB;
}

int dbGetUsers(const char *search, struct User *out_users, int max_items) {
    sqlite3_stmt *stmt = NULL;
    int count = 0;
    char pattern[160];

    if (g_db == NULL || out_users == NULL || max_items <= 0) {
        return 0;
    }

    if (search && search[0] != '\0') {
        const char *sql =
            "SELECT id, full_name, username, email, '' AS password_hash, role, "
            "failed_attempts, is_locked, created_at, last_login "
            "FROM users WHERE username LIKE ?1 OR full_name LIKE ?1 OR email LIKE ?1 "
            "ORDER BY id DESC LIMIT ?2;";
        snprintf(pattern, sizeof(pattern), "%%%s%%", search);
        if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            return 0;
        }
        sqlite3_bind_text(stmt, 1, pattern, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, max_items);
    } else {
        const char *sql =
            "SELECT id, full_name, username, email, '' AS password_hash, role, "
            "failed_attempts, is_locked, created_at, last_login "
            "FROM users ORDER BY id DESC LIMIT ?1;";
        if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            return 0;
        }
        sqlite3_bind_int(stmt, 1, max_items);
    }

    while (sqlite3_step(stmt) == SQLITE_ROW && count < max_items) {
        populateUserFromRow(stmt, &out_users[count]);
        count++;
    }
    sqlite3_finalize(stmt);
    return count;
}

int dbGetLockedAccounts(struct User *out_users, int max_items) {
    sqlite3_stmt *stmt = NULL;
    int count = 0;
    const char *sql =
        "SELECT id, full_name, username, email, '' AS password_hash, role, "
        "failed_attempts, is_locked, created_at, last_login "
        "FROM users WHERE is_locked = 1 ORDER BY id DESC LIMIT ?1;";

    if (g_db == NULL || out_users == NULL || max_items <= 0) {
        return 0;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_int(stmt, 1, max_items);
    while (sqlite3_step(stmt) == SQLITE_ROW && count < max_items) {
        populateUserFromRow(stmt, &out_users[count]);
        count++;
    }
    sqlite3_finalize(stmt);
    return count;
}

int dbGetLoginStats(struct LoginStats *out_stats) {
    sqlite3_stmt *stmt = NULL;
    const char *sql_users =
        "SELECT COUNT(*), "
        "COALESCE(SUM(CASE WHEN is_locked = 0 THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN is_locked = 1 THEN 1 ELSE 0 END), 0) "
        "FROM users;";
    const char *sql_events =
        "SELECT COUNT(*), "
        "COALESCE(SUM(CASE WHEN event_type = 'LOGIN' AND status = 'Successful' THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN event_type = 'LOGIN' AND status = 'Failed' THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN status = 'Account Locked' THEN 1 ELSE 0 END), 0) "
        "FROM login_activity;";

    if (g_db == NULL || out_stats == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    memset(out_stats, 0, sizeof(*out_stats));

    if (sqlite3_prepare_v2(g_db, sql_users, -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            out_stats->total_users = sqlite3_column_int(stmt, 0);
            out_stats->active_accounts = sqlite3_column_int(stmt, 1);
            out_stats->locked_accounts = sqlite3_column_int(stmt, 2);
        }
        sqlite3_finalize(stmt);
    }

    if (sqlite3_prepare_v2(g_db, sql_events, -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            out_stats->total_events = sqlite3_column_int(stmt, 0);
            out_stats->total_successful_logins = sqlite3_column_int(stmt, 1);
            out_stats->total_failed_logins = sqlite3_column_int(stmt, 2);
            out_stats->total_lock_events = sqlite3_column_int(stmt, 3);
        }
        sqlite3_finalize(stmt);
    }

    return SA_OK;
}

int dbGetUserLoginCounts(int user_id, int *out_success, int *out_failed) {
    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "SELECT "
        "COALESCE(SUM(CASE WHEN event_type = 'LOGIN' AND status = 'Successful' THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN event_type = 'LOGIN' AND status = 'Failed' THEN 1 ELSE 0 END), 0) "
        "FROM login_activity WHERE user_id = ?1;";

    if (out_success) *out_success = 0;
    if (out_failed) *out_failed = 0;
    if (g_db == NULL || user_id <= 0) {
        return SA_ERR_INVALID_INPUT;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return SA_ERR_DB;
    }
    sqlite3_bind_int(stmt, 1, user_id);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        if (out_success) *out_success = sqlite3_column_int(stmt, 0);
        if (out_failed) *out_failed = sqlite3_column_int(stmt, 1);
    }
    sqlite3_finalize(stmt);
    return SA_OK;
}

static void bindActivityFilters(sqlite3_stmt *stmt,
                                int user_id_filter,
                                const char *search,
                                const char *status_filter,
                                const char *date_filter,
                                int *next_idx) {
    char like_search[160];
    char like_date[64];
    int idx = 1;

    if (user_id_filter > 0) {
        sqlite3_bind_int(stmt, idx++, user_id_filter);
    }
    if (search && search[0] != '\0') {
        snprintf(like_search, sizeof(like_search), "%%%s%%", search);
        sqlite3_bind_text(stmt, idx++, like_search, -1, SQLITE_TRANSIENT);
    }
    if (status_filter && status_filter[0] != '\0' && strcmp(status_filter, "All") != 0) {
        sqlite3_bind_text(stmt, idx++, status_filter, -1, SQLITE_TRANSIENT);
    }
    if (date_filter && date_filter[0] != '\0') {
        snprintf(like_date, sizeof(like_date), "%s%%", date_filter);
        sqlite3_bind_text(stmt, idx++, like_date, -1, SQLITE_TRANSIENT);
    }
    if (next_idx) {
        *next_idx = idx;
    }
}

int dbQueryLoginActivity(int user_id_filter,
                         const char *search,
                         const char *status_filter,
                         const char *date_filter,
                         int page,
                         int limit,
                         struct LoginAttempt *out_items,
                         int *out_total) {
    char where_buf[512] = "WHERE 1=1";
    char sql_count[640];
    char sql_data[768];
    sqlite3_stmt *stmt = NULL;
    int idx = 1;
    int param_num = 1;
    int count = 0;
    int offset = 0;

    if (g_db == NULL || out_items == NULL || out_total == NULL) {
        return 0;
    }
    *out_total = 0;
    if (page < 1) page = 1;
    if (limit < 1) limit = 10;
    if (limit > 100) limit = 100;
    offset = (page - 1) * limit;

    if (user_id_filter > 0) {
        char tmp[64];
        snprintf(tmp, sizeof(tmp), " AND user_id = ?%d", param_num++);
        strcat(where_buf, tmp);
    }
    if (search && search[0] != '\0') {
        char tmp[128];
        snprintf(tmp, sizeof(tmp),
                 " AND (username LIKE ?%d OR event_type LIKE ?%d OR status LIKE ?%d OR ip_address LIKE ?%d)",
                 param_num, param_num, param_num, param_num);
        param_num++;
        strcat(where_buf, tmp);
    }
    if (status_filter && status_filter[0] != '\0' && strcmp(status_filter, "All") != 0) {
        char tmp[64];
        snprintf(tmp, sizeof(tmp), " AND status = ?%d", param_num++);
        strcat(where_buf, tmp);
    }
    if (date_filter && date_filter[0] != '\0') {
        char tmp[64];
        snprintf(tmp, sizeof(tmp), " AND timestamp LIKE ?%d", param_num++);
        strcat(where_buf, tmp);
    }

    snprintf(sql_count, sizeof(sql_count), "SELECT COUNT(*) FROM login_activity %s;", where_buf);
    if (sqlite3_prepare_v2(g_db, sql_count, -1, &stmt, NULL) == SQLITE_OK) {
        bindActivityFilters(stmt, user_id_filter, search, status_filter, date_filter, NULL);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            *out_total = sqlite3_column_int(stmt, 0);
        }
        sqlite3_finalize(stmt);
    }

    snprintf(sql_data, sizeof(sql_data),
             "SELECT id, COALESCE(user_id, 0), username, event_type, status, timestamp, ip_address "
             "FROM login_activity %s ORDER BY id DESC LIMIT ?%d OFFSET ?%d;",
             where_buf, param_num, param_num + 1);

    if (sqlite3_prepare_v2(g_db, sql_data, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    bindActivityFilters(stmt, user_id_filter, search, status_filter, date_filter, &idx);
    sqlite3_bind_int(stmt, idx++, limit);
    sqlite3_bind_int(stmt, idx, offset);

    while (sqlite3_step(stmt) == SQLITE_ROW && count < limit) {
        out_items[count].id = sqlite3_column_int(stmt, 0);
        out_items[count].user_id = sqlite3_column_int(stmt, 1);
        copyStrSafe(out_items[count].username, MAX_USERNAME_LEN, sqlite3_column_text(stmt, 2));
        copyStrSafe(out_items[count].event_type, MAX_EVENT_LEN, sqlite3_column_text(stmt, 3));
        copyStrSafe(out_items[count].status, MAX_STATUS_LEN, sqlite3_column_text(stmt, 4));
        copyStrSafe(out_items[count].timestamp, MAX_TIMESTAMP_LEN, sqlite3_column_text(stmt, 5));
        copyStrSafe(out_items[count].ip_address, MAX_IP_LEN, sqlite3_column_text(stmt, 6));
        count++;
    }
    sqlite3_finalize(stmt);
    return count;
}

int dbGetAllLoginActivity(struct LoginAttempt *out_items, int max_items) {
    sqlite3_stmt *stmt = NULL;
    int count = 0;
    const char *sql =
        "SELECT id, COALESCE(user_id, 0), username, event_type, status, timestamp, ip_address "
        "FROM login_activity ORDER BY id DESC LIMIT ?1;";

    if (g_db == NULL || out_items == NULL || max_items <= 0) {
        return 0;
    }
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_int(stmt, 1, max_items);
    while (sqlite3_step(stmt) == SQLITE_ROW && count < max_items) {
        out_items[count].id = sqlite3_column_int(stmt, 0);
        out_items[count].user_id = sqlite3_column_int(stmt, 1);
        copyStrSafe(out_items[count].username, MAX_USERNAME_LEN, sqlite3_column_text(stmt, 2));
        copyStrSafe(out_items[count].event_type, MAX_EVENT_LEN, sqlite3_column_text(stmt, 3));
        copyStrSafe(out_items[count].status, MAX_STATUS_LEN, sqlite3_column_text(stmt, 4));
        copyStrSafe(out_items[count].timestamp, MAX_TIMESTAMP_LEN, sqlite3_column_text(stmt, 5));
        copyStrSafe(out_items[count].ip_address, MAX_IP_LEN, sqlite3_column_text(stmt, 6));
        count++;
    }
    sqlite3_finalize(stmt);
    return count;
}

int dbGetDailyActivityTrend(int user_id_filter, int days,
                            struct DailyActivity *out_days, int max_days) {
    sqlite3_stmt *stmt = NULL;
    int count = 0;
    const char *sql_user =
        "SELECT substr(timestamp, 1, 10) AS day, "
        "COALESCE(SUM(CASE WHEN event_type = 'LOGIN' AND status = 'Successful' THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN event_type = 'LOGIN' AND status = 'Failed' THEN 1 ELSE 0 END), 0) "
        "FROM login_activity "
        "WHERE user_id = ?1 "
        "GROUP BY day ORDER BY day DESC LIMIT ?2;";
    const char *sql_all =
        "SELECT substr(timestamp, 1, 10) AS day, "
        "COALESCE(SUM(CASE WHEN event_type = 'LOGIN' AND status = 'Successful' THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN event_type = 'LOGIN' AND status = 'Failed' THEN 1 ELSE 0 END), 0) "
        "FROM login_activity "
        "GROUP BY day ORDER BY day DESC LIMIT ?1;";

    if (g_db == NULL || out_days == NULL || max_days <= 0) {
        return 0;
    }
    if (days > max_days) days = max_days;

    if (user_id_filter > 0) {
        if (sqlite3_prepare_v2(g_db, sql_user, -1, &stmt, NULL) != SQLITE_OK) return 0;
        sqlite3_bind_int(stmt, 1, user_id_filter);
        sqlite3_bind_int(stmt, 2, days);
    } else {
        if (sqlite3_prepare_v2(g_db, sql_all, -1, &stmt, NULL) != SQLITE_OK) return 0;
        sqlite3_bind_int(stmt, 1, days);
    }

    while (sqlite3_step(stmt) == SQLITE_ROW && count < max_days) {
        copyStrSafe(out_days[count].day, sizeof(out_days[count].day), sqlite3_column_text(stmt, 0));
        out_days[count].successful = sqlite3_column_int(stmt, 1);
        out_days[count].failed = sqlite3_column_int(stmt, 2);
        count++;
    }
    sqlite3_finalize(stmt);

    /* Reverse in place so charts plot chronologically left-to-right */
    for (int i = 0; i < count / 2; i++) {
        struct DailyActivity tmp = out_days[i];
        out_days[i] = out_days[count - 1 - i];
        out_days[count - 1 - i] = tmp;
    }
    return count;
}
