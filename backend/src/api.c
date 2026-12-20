#include "project.h"
#include "mongoose.h"
#include "cJSON.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * MODULE 5: api.c
 * REST API routing, JSON parsing/serialization (cJSON), CORS handling,
 * HttpOnly session cookie handling, authentication & role-based middleware.
 * ========================================================================== */

#define SESSION_COOKIE_NAME "secureauth_session"

static void buildCorsHeaders(struct mg_http_message *hm, char *out, size_t out_size) {
    struct mg_str *origin = mg_http_get_header(hm, "Origin");
    const char *allow_origin = g_allowed_origin;

    /* Allow configured dev origins cleanly while supporting credentials */
    if (origin != NULL && origin->len > 0) {
        if (mg_strcmp(*origin, mg_str("http://localhost:5173")) == 0 ||
            mg_strcmp(*origin, mg_str("http://127.0.0.1:5173")) == 0 ||
            mg_strcmp(*origin, mg_str("http://localhost:4173")) == 0 ||
            mg_strcmp(*origin, mg_str("http://127.0.0.1:4173")) == 0 ||
            mg_strcmp(*origin, mg_str(g_allowed_origin)) == 0) {
            static char origin_buf[256];
            size_t copy_len = origin->len < sizeof(origin_buf) - 1 ? origin->len : sizeof(origin_buf) - 1;
            memcpy(origin_buf, origin->buf, copy_len);
            origin_buf[copy_len] = '\0';
            allow_origin = origin_buf;
        }
    }

    snprintf(out, out_size,
             "Access-Control-Allow-Origin: %s\r\n"
             "Access-Control-Allow-Credentials: true\r\n"
             "Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS\r\n"
             "Access-Control-Allow-Headers: Content-Type, Authorization\r\n"
             "Vary: Origin\r\n"
             "X-Content-Type-Options: nosniff\r\n"
             "X-Frame-Options: DENY\r\n",
             allow_origin);
}

static void sendJsonResponse(struct mg_connection *c,
                             struct mg_http_message *hm,
                             int status_code,
                             cJSON *json,
                             const char *extra_headers) {
    char cors[512];
    char headers[1024];
    char *body = cJSON_PrintUnformatted(json);

    buildCorsHeaders(hm, cors, sizeof(cors));
    snprintf(headers, sizeof(headers),
             "Content-Type: application/json; charset=utf-8\r\n"
             "Cache-Control: no-store\r\n"
             "%s%s",
             cors,
             extra_headers ? extra_headers : "");

    mg_http_reply(c, status_code, headers, "%s", body ? body : "{}");
    if (body) cJSON_free(body);
}

static void sendErrorJson(struct mg_connection *c,
                          struct mg_http_message *hm,
                          int status_code,
                          const char *message,
                          int remaining_attempts) {
    cJSON *root = cJSON_CreateObject();
    cJSON_AddBoolToObject(root, "success", 0);
    cJSON_AddStringToObject(root, "error", message ? message : "Request failed.");
    if (remaining_attempts >= 0) {
        cJSON_AddNumberToObject(root, "remainingAttempts", remaining_attempts);
    }
    sendJsonResponse(c, hm, status_code, root, NULL);
    cJSON_Delete(root);
}

static int isHttpMethod(struct mg_http_message *hm, const char *method) {
    return mg_strcmp(hm->method, mg_str(method)) == 0;
}

static void extractClientIp(struct mg_connection *c, char *out_ip, size_t out_size) {
    if (c == NULL || out_ip == NULL || out_size == 0) {
        return;
    }
    mg_snprintf(out_ip, out_size, "%M", mg_print_ip, &c->rem);
}

static const char *getJsonString(cJSON *obj, const char *key) {
    cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsString(item) && item->valuestring != NULL) {
        return item->valuestring;
    }
    return NULL;
}

static int getJsonBool(cJSON *obj, const char *key) {
    cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsTrue(item) ? 1 : 0;
}

static int getJsonInt(cJSON *obj, const char *key, int fallback) {
    cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsNumber(item)) {
        return item->valueint;
    }
    return fallback;
}

static cJSON *parseRequestJson(struct mg_http_message *hm) {
    char *copy;
    cJSON *json;

    if (hm->body.len == 0 || hm->body.len > 65536) {
        return NULL;
    }
    copy = (char *)malloc(hm->body.len + 1);
    if (!copy) return NULL;
    memcpy(copy, hm->body.buf, hm->body.len);
    copy[hm->body.len] = '\0';
    json = cJSON_Parse(copy);
    free(copy);
    return json;
}

/* Extracts the session token from HttpOnly Cookie or Authorization: Bearer header */
static int extractSessionToken(struct mg_http_message *hm, char *out_token, size_t out_size) {
    struct mg_str *cookie_hdr = mg_http_get_header(hm, "Cookie");
    struct mg_str *auth_hdr = mg_http_get_header(hm, "Authorization");

    out_token[0] = '\0';

    if (cookie_hdr != NULL && cookie_hdr->len > 0) {
        struct mg_str val = mg_http_get_header_var(*cookie_hdr, mg_str(SESSION_COOKIE_NAME));
        if (val.len > 0 && val.len < out_size) {
            memcpy(out_token, val.buf, val.len);
            out_token[val.len] = '\0';
            return 1;
        }
    }

    if (auth_hdr != NULL && auth_hdr->len > 7 &&
        mg_match(*auth_hdr, mg_str("Bearer *"), NULL)) {
        size_t tok_len = auth_hdr->len - 7;
        if (tok_len > 0 && tok_len < out_size) {
            memcpy(out_token, auth_hdr->buf + 7, tok_len);
            out_token[tok_len] = '\0';
            return 1;
        }
    }

    return 0;
}

/* Authentication Middleware */
static int requireAuth(struct mg_connection *c,
                       struct mg_http_message *hm,
                       struct AuthContext *out_ctx) {
    char token[128];
    int rc;

    if (!extractSessionToken(hm, token, sizeof(token))) {
        sendErrorJson(c, hm, 401, "Authentication required. Please log in.", -1);
        return 0;
    }

    rc = authenticateSessionToken(token, out_ctx);
    if (rc == SA_ERR_ACCOUNT_LOCKED) {
        sendErrorJson(c, hm, 423, "Account is locked. Please contact an administrator.", 0);
        return 0;
    }
    if (rc != SA_OK) {
        sendErrorJson(c, hm, 401, "Session expired or invalid. Please log in again.", -1);
        return 0;
    }
    return 1;
}

/* Role-Based Authorization Middleware (RBAC) */
static int requireAdmin(struct mg_connection *c,
                        struct mg_http_message *hm,
                        struct AuthContext *out_ctx) {
    if (!requireAuth(c, hm, out_ctx)) {
        return 0;
    }
    if (strcmp(out_ctx->user.role, "admin") != 0) {
        sendErrorJson(c, hm, 403, "Forbidden: Administrator privileges are required.", -1);
        return 0;
    }
    return 1;
}

/* Safe User JSON serializer — NEVER includes password_hash */
static cJSON *userToJson(const struct User *u) {
    cJSON *obj = cJSON_CreateObject();
    cJSON_AddNumberToObject(obj, "id", u->id);
    cJSON_AddStringToObject(obj, "fullName", u->full_name);
    cJSON_AddStringToObject(obj, "username", u->username);
    cJSON_AddStringToObject(obj, "email", u->email);
    cJSON_AddStringToObject(obj, "role", u->role);
    cJSON_AddNumberToObject(obj, "failedAttempts", u->failed_attempts);
    cJSON_AddBoolToObject(obj, "isLocked", u->is_locked != 0);
    cJSON_AddStringToObject(obj, "status", u->is_locked ? "Locked" : "Active");
    cJSON_AddStringToObject(obj, "createdAt", u->created_at);
    cJSON_AddStringToObject(obj, "lastLogin", u->last_login);
    return obj;
}

static cJSON *activityToJson(const struct LoginAttempt *a) {
    cJSON *obj = cJSON_CreateObject();
    char date_part[16] = "";
    char time_part[16] = "";

    if (strlen(a->timestamp) >= 19) {
        memcpy(date_part, a->timestamp, 10);
        date_part[10] = '\0';
        memcpy(time_part, a->timestamp + 11, 8);
        time_part[8] = '\0';
    }

    cJSON_AddNumberToObject(obj, "id", a->id);
    cJSON_AddNumberToObject(obj, "userId", a->user_id);
    cJSON_AddStringToObject(obj, "username", a->username);
    cJSON_AddStringToObject(obj, "eventType", a->event_type);
    cJSON_AddStringToObject(obj, "status", a->status);
    cJSON_AddStringToObject(obj, "timestamp", a->timestamp);
    cJSON_AddStringToObject(obj, "date", date_part);
    cJSON_AddStringToObject(obj, "time", time_part);
    cJSON_AddStringToObject(obj, "ipAddress", a->ip_address);
    return obj;
}

static void getQueryParam(struct mg_http_message *hm, const char *name, char *out, size_t out_size) {
    out[0] = '\0';
    if (hm->query.len > 0) {
        mg_http_get_var(&hm->query, name, out, out_size);
    }
}

static int getQueryInt(struct mg_http_message *hm, const char *name, int fallback) {
    char buf[32];
    getQueryParam(hm, name, buf, sizeof(buf));
    if (buf[0] == '\0') return fallback;
    return atoi(buf);
}

/* ==========================================================================
 * ROUTE HANDLERS
 * ========================================================================== */

static void handleHealth(struct mg_connection *c, struct mg_http_message *hm) {
    cJSON *root = cJSON_CreateObject();
    cJSON_AddBoolToObject(root, "success", 1);
    cJSON_AddStringToObject(root, "service", "SecureAuth C Backend");
    cJSON_AddStringToObject(root, "status", "running");
    cJSON_AddStringToObject(root, "hashAlgorithm", "Argon2id (libsodium)");
    cJSON_AddStringToObject(root, "database", "SQLite3");
    cJSON_AddBoolToObject(root, "adminConfigured", dbHasAnyAdmin());
    cJSON_AddNumberToObject(root, "maxFailedAttempts", g_max_failed_attempts);
    cJSON_AddNumberToObject(root, "minPasswordLength", g_min_password_length);
    cJSON_AddNumberToObject(root, "logFileEntries", countLogFileEntries());
    sendJsonResponse(c, hm, 200, root, NULL);
    cJSON_Delete(root);
}

static void handleRegister(struct mg_connection *c, struct mg_http_message *hm) {
    cJSON *body = parseRequestJson(hm);
    struct User created;
    char err[256] = {0};
    char ip[MAX_IP_LEN] = {0};
    int rc;

    if (!body) {
        sendErrorJson(c, hm, 400, "Invalid JSON request body.", -1);
        return;
    }

    extractClientIp(c, ip, sizeof(ip));
    rc = registerUser(getJsonString(body, "fullName"),
                      getJsonString(body, "username"),
                      getJsonString(body, "email"),
                      getJsonString(body, "password"),
                      getJsonString(body, "confirmPassword"),
                      ip,
                      &created,
                      err,
                      sizeof(err));
    cJSON_Delete(body);

    if (rc == SA_ERR_EXISTS) {
        sendErrorJson(c, hm, 409, err, -1);
        return;
    }
    if (rc == SA_ERR_WEAK_PASSWORD || rc == SA_ERR_INVALID_INPUT) {
        sendErrorJson(c, hm, 400, err, -1);
        return;
    }
    if (rc != SA_OK) {
        sendErrorJson(c, hm, 500, err[0] ? err : "Registration failed.", -1);
        return;
    }

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddStringToObject(resp, "message", "Account created successfully. You can now log in.");
    cJSON_AddItemToObject(resp, "user", userToJson(&created));
    sendJsonResponse(c, hm, 201, resp, NULL);
    cJSON_Delete(resp);
}

static void handleLogin(struct mg_connection *c, struct mg_http_message *hm) {
    cJSON *body = parseRequestJson(hm);
    struct User user;
    char token[MAX_TOKEN_HEX_LEN] = {0};
    char expires_at[MAX_TIMESTAMP_LEN] = {0};
    char err[256] = {0};
    char ip[MAX_IP_LEN] = {0};
    char cookie_hdr[256];
    int max_age = g_session_timeout_seconds;
    int remaining = -1;
    int remember = 0;
    const char *identifier;
    int rc;

    if (!body) {
        sendErrorJson(c, hm, 400, "Invalid JSON request body.", -1);
        return;
    }

    identifier = getJsonString(body, "identifier");
    if (!identifier) {
        identifier = getJsonString(body, "username");
    }
    remember = getJsonBool(body, "rememberMe");
    extractClientIp(c, ip, sizeof(ip));

    rc = validateLogin(identifier,
                       getJsonString(body, "password"),
                       remember,
                       ip,
                       &user,
                       token,
                       sizeof(token),
                       expires_at,
                       sizeof(expires_at),
                       &max_age,
                       &remaining,
                       err,
                       sizeof(err));
    cJSON_Delete(body);

    if (rc == SA_ERR_ACCOUNT_LOCKED) {
        sendErrorJson(c, hm, 423, err, 0);
        return;
    }
    if (rc == SA_ERR_WRONG_PASSWORD) {
        sendErrorJson(c, hm, 401, err, remaining);
        return;
    }
    if (rc == SA_ERR_INVALID_INPUT) {
        sendErrorJson(c, hm, 400, err, -1);
        return;
    }
    if (rc != SA_OK) {
        sendErrorJson(c, hm, 500, err[0] ? err : "Login failed.", -1);
        return;
    }

    snprintf(cookie_hdr, sizeof(cookie_hdr),
             "Set-Cookie: %s=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=%d\r\n",
             SESSION_COOKIE_NAME, token, max_age);

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddStringToObject(resp, "message", "Login successful.");
    cJSON_AddStringToObject(resp, "expiresAt", expires_at);
    cJSON_AddItemToObject(resp, "user", userToJson(&user));
    sendJsonResponse(c, hm, 200, resp, cookie_hdr);
    cJSON_Delete(resp);
}

static void handleLogout(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    char ip[MAX_IP_LEN] = {0};
    char clear_cookie[160];

    snprintf(clear_cookie, sizeof(clear_cookie),
             "Set-Cookie: %s=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0\r\n",
             SESSION_COOKIE_NAME);

    extractClientIp(c, ip, sizeof(ip));
    if (requireAuth(c, hm, &ctx)) {
        userLogout(&ctx, ip);
        cJSON *resp = cJSON_CreateObject();
        cJSON_AddBoolToObject(resp, "success", 1);
        cJSON_AddStringToObject(resp, "message", "Logged out securely.");
        sendJsonResponse(c, hm, 200, resp, clear_cookie);
        cJSON_Delete(resp);
    }
}

static void handleLogoutAll(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    char ip[MAX_IP_LEN] = {0};
    char clear_cookie[160];

    if (!requireAuth(c, hm, &ctx)) return;

    extractClientIp(c, ip, sizeof(ip));
    logoutAllUserSessions(&ctx, ip);

    snprintf(clear_cookie, sizeof(clear_cookie),
             "Set-Cookie: %s=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0\r\n",
             SESSION_COOKIE_NAME);

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddStringToObject(resp, "message", "All active sessions have been revoked.");
    sendJsonResponse(c, hm, 200, resp, clear_cookie);
    cJSON_Delete(resp);
}

static void handleMe(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    if (!requireAuth(c, hm, &ctx)) return;

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddItemToObject(resp, "user", userToJson(&ctx.user));
    sendJsonResponse(c, hm, 200, resp, NULL);
    cJSON_Delete(resp);
}

static void handleChangePassword(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    cJSON *body;
    char err[256] = {0};
    char ip[MAX_IP_LEN] = {0};
    int rc;

    if (!requireAuth(c, hm, &ctx)) return;

    body = parseRequestJson(hm);
    if (!body) {
        sendErrorJson(c, hm, 400, "Invalid JSON request body.", -1);
        return;
    }

    extractClientIp(c, ip, sizeof(ip));
    rc = changeUserPassword(&ctx,
                            getJsonString(body, "currentPassword"),
                            getJsonString(body, "newPassword"),
                            getJsonString(body, "confirmNewPassword"),
                            ip,
                            err,
                            sizeof(err));
    cJSON_Delete(body);

    if (rc == SA_ERR_WRONG_PASSWORD) {
        sendErrorJson(c, hm, 401, err, -1);
        return;
    }
    if (rc == SA_ERR_PASSWORD_REUSED || rc == SA_ERR_WEAK_PASSWORD || rc == SA_ERR_INVALID_INPUT) {
        sendErrorJson(c, hm, 400, err, -1);
        return;
    }
    if (rc != SA_OK) {
        sendErrorJson(c, hm, 500, err[0] ? err : "Failed to change password.", -1);
        return;
    }

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddStringToObject(resp, "message",
                            "Password updated successfully. All other active sessions have been signed out.");
    sendJsonResponse(c, hm, 200, resp, NULL);
    cJSON_Delete(resp);
}

static void handleUserProfile(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    int success_count = 0;
    int failed_count = 0;
    int active_sessions;

    if (!requireAuth(c, hm, &ctx)) return;

    dbGetUserLoginCounts(ctx.user.id, &success_count, &failed_count);
    active_sessions = dbCountActiveSessions(ctx.user.id);

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddItemToObject(resp, "user", userToJson(&ctx.user));
    cJSON_AddNumberToObject(resp, "successfulLogins", success_count);
    cJSON_AddNumberToObject(resp, "failedLogins", failed_count);
    cJSON_AddNumberToObject(resp, "activeSessions", active_sessions);
    sendJsonResponse(c, hm, 200, resp, NULL);
    cJSON_Delete(resp);
}

static void handleUserLoginHistory(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    char search[128], status[32], date[32];
    int page, limit, total = 0, count;
    struct LoginAttempt items[100];

    if (!requireAuth(c, hm, &ctx)) return;

    getQueryParam(hm, "search", search, sizeof(search));
    getQueryParam(hm, "status", status, sizeof(status));
    getQueryParam(hm, "date", date, sizeof(date));
    page = getQueryInt(hm, "page", 1);
    limit = getQueryInt(hm, "limit", 10);
    if (limit > 100) limit = 100;

    count = getUserLoginActivity(ctx.user.id, search, status, date, page, limit, items, &total);

    cJSON *arr = cJSON_CreateArray();
    for (int i = 0; i < count; i++) {
        cJSON_AddItemToArray(arr, activityToJson(&items[i]));
    }

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddItemToObject(resp, "records", arr);
    cJSON_AddNumberToObject(resp, "total", total);
    cJSON_AddNumberToObject(resp, "page", page < 1 ? 1 : page);
    cJSON_AddNumberToObject(resp, "limit", limit < 1 ? 10 : limit);
    cJSON_AddNumberToObject(resp, "totalPages", (total + limit - 1) / (limit < 1 ? 10 : limit));
    sendJsonResponse(c, hm, 200, resp, NULL);
    cJSON_Delete(resp);
}

static void handleUserSecurityStatus(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    struct AccountStatus status;
    struct LoginAttempt recent[5];
    struct DailyActivity trend[14];
    struct SessionInfo sessions[MAX_SESSIONS_ARRAY];
    int total_recent = 0, recent_count, trend_count, sess_count;

    if (!requireAuth(c, hm, &ctx)) return;

    memset(&status, 0, sizeof(status));
    status.user_id = ctx.user.id;
    strncpy(status.username, ctx.user.username, sizeof(status.username) - 1);
    status.is_locked = ctx.user.is_locked;
    status.failed_attempts = ctx.user.failed_attempts;
    status.remaining_attempts = g_max_failed_attempts - ctx.user.failed_attempts;
    if (status.remaining_attempts < 0) status.remaining_attempts = 0;
    strncpy(status.last_login, ctx.user.last_login, sizeof(status.last_login) - 1);
    strncpy(status.created_at, ctx.user.created_at, sizeof(status.created_at) - 1);
    strncpy(status.role, ctx.user.role, sizeof(status.role) - 1);

    dbGetUserLoginCounts(ctx.user.id, &status.total_successful_logins, &status.total_failed_logins);
    status.active_sessions = dbCountActiveSessions(ctx.user.id);
    status.security_score = computeSecurityScore(status.is_locked,
                                                 status.failed_attempts,
                                                 status.last_login[0] != '\0',
                                                 status.active_sessions);

    recent_count = getUserLoginActivity(ctx.user.id, "", "All", "", 1, 5, recent, &total_recent);
    trend_count = dbGetDailyActivityTrend(ctx.user.id, 7, trend, 14);
    sess_count = dbListUserSessions(ctx.user.id, sessions, MAX_SESSIONS_ARRAY);

    cJSON *recent_arr = cJSON_CreateArray();
    for (int i = 0; i < recent_count; i++) {
        cJSON_AddItemToArray(recent_arr, activityToJson(&recent[i]));
    }

    cJSON *trend_arr = cJSON_CreateArray();
    for (int i = 0; i < trend_count; i++) {
        cJSON *d = cJSON_CreateObject();
        cJSON_AddStringToObject(d, "day", trend[i].day);
        cJSON_AddNumberToObject(d, "successful", trend[i].successful);
        cJSON_AddNumberToObject(d, "failed", trend[i].failed);
        cJSON_AddItemToArray(trend_arr, d);
    }

    cJSON *sess_arr = cJSON_CreateArray();
    for (int i = 0; i < sess_count; i++) {
        cJSON *s = cJSON_CreateObject();
        char fingerprint[16];
        snprintf(fingerprint, sizeof(fingerprint), "%.8s...", sessions[i].token_hash);
        cJSON_AddNumberToObject(s, "id", sessions[i].id);
        cJSON_AddStringToObject(s, "tokenFingerprint", fingerprint);
        cJSON_AddStringToObject(s, "createdAt", sessions[i].created_at);
        cJSON_AddStringToObject(s, "expiresAt", sessions[i].expires_at);
        cJSON_AddBoolToObject(s, "isCurrent", sessions[i].id == ctx.session_id);
        cJSON_AddItemToArray(sess_arr, s);
    }

    cJSON *status_obj = cJSON_CreateObject();
    cJSON_AddNumberToObject(status_obj, "userId", status.user_id);
    cJSON_AddStringToObject(status_obj, "username", status.username);
    cJSON_AddBoolToObject(status_obj, "isLocked", status.is_locked != 0);
    cJSON_AddNumberToObject(status_obj, "failedAttempts", status.failed_attempts);
    cJSON_AddNumberToObject(status_obj, "remainingAttempts", status.remaining_attempts);
    cJSON_AddNumberToObject(status_obj, "maxAttempts", g_max_failed_attempts);
    cJSON_AddNumberToObject(status_obj, "securityScore", status.security_score);
    cJSON_AddNumberToObject(status_obj, "activeSessions", status.active_sessions);
    cJSON_AddNumberToObject(status_obj, "successfulLogins", status.total_successful_logins);
    cJSON_AddNumberToObject(status_obj, "failedLogins", status.total_failed_logins);
    cJSON_AddStringToObject(status_obj, "lastLogin", status.last_login);
    cJSON_AddStringToObject(status_obj, "createdAt", status.created_at);
    cJSON_AddStringToObject(status_obj, "hashAlgorithm", "Argon2id");
    cJSON_AddStringToObject(status_obj, "passwordPolicyStatus", "Compliant");
    cJSON_AddNumberToObject(status_obj, "passwordHistoryDepth", PASSWORD_HISTORY_LIMIT);

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddItemToObject(resp, "status", status_obj);
    cJSON_AddItemToObject(resp, "recentActivity", recent_arr);
    cJSON_AddItemToObject(resp, "activityTrend", trend_arr);
    cJSON_AddItemToObject(resp, "sessions", sess_arr);
    sendJsonResponse(c, hm, 200, resp, NULL);
    cJSON_Delete(resp);
}

/* ==========================================================================
 * ADMIN API HANDLERS (Protected by requireAdmin RBAC middleware)
 * ========================================================================== */

static void handleAdminDashboard(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    struct LoginStats stats;
    struct DailyActivity trend[14];
    struct LoginAttempt recent[8];
    int trend_count, recent_count, total_recent = 0;

    if (!requireAdmin(c, hm, &ctx)) return;

    getLoginStatistics(&stats);
    trend_count = dbGetDailyActivityTrend(0, 7, trend, 14);
    recent_count = getFilteredLoginActivity("", "All", "", 1, 8, recent, &total_recent);

    cJSON *stats_obj = cJSON_CreateObject();
    cJSON_AddNumberToObject(stats_obj, "totalUsers", stats.total_users);
    cJSON_AddNumberToObject(stats_obj, "activeAccounts", stats.active_accounts);
    cJSON_AddNumberToObject(stats_obj, "lockedAccounts", stats.locked_accounts);
    cJSON_AddNumberToObject(stats_obj, "totalSuccessfulLogins", stats.total_successful_logins);
    cJSON_AddNumberToObject(stats_obj, "totalFailedLogins", stats.total_failed_logins);
    cJSON_AddNumberToObject(stats_obj, "totalLockEvents", stats.total_lock_events);
    cJSON_AddNumberToObject(stats_obj, "totalEvents", stats.total_events);
    cJSON_AddNumberToObject(stats_obj, "logFileEntries", countLogFileEntries());

    cJSON *trend_arr = cJSON_CreateArray();
    for (int i = 0; i < trend_count; i++) {
        cJSON *d = cJSON_CreateObject();
        cJSON_AddStringToObject(d, "day", trend[i].day);
        cJSON_AddNumberToObject(d, "successful", trend[i].successful);
        cJSON_AddNumberToObject(d, "failed", trend[i].failed);
        cJSON_AddItemToArray(trend_arr, d);
    }

    cJSON *recent_arr = cJSON_CreateArray();
    for (int i = 0; i < recent_count; i++) {
        cJSON_AddItemToArray(recent_arr, activityToJson(&recent[i]));
    }

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddItemToObject(resp, "stats", stats_obj);
    cJSON_AddItemToObject(resp, "activityTrend", trend_arr);
    cJSON_AddItemToObject(resp, "recentActivity", recent_arr);
    sendJsonResponse(c, hm, 200, resp, NULL);
    cJSON_Delete(resp);
}

static void handleAdminUsers(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    struct User users[MAX_USERS];
    char search[128];
    int count;

    if (!requireAdmin(c, hm, &ctx)) return;

    getQueryParam(hm, "search", search, sizeof(search));
    count = dbGetUsers(search, users, MAX_USERS);

    cJSON *arr = cJSON_CreateArray();
    for (int i = 0; i < count; i++) {
        cJSON_AddItemToArray(arr, userToJson(&users[i]));
    }

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddItemToObject(resp, "users", arr);
    cJSON_AddNumberToObject(resp, "total", count);
    sendJsonResponse(c, hm, 200, resp, NULL);
    cJSON_Delete(resp);
}

static void handleAdminLoginActivity(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    char search[128], status[32], date[32];
    int page, limit, total = 0, count;
    struct LoginAttempt items[100];

    if (!requireAdmin(c, hm, &ctx)) return;

    getQueryParam(hm, "search", search, sizeof(search));
    getQueryParam(hm, "status", status, sizeof(status));
    getQueryParam(hm, "date", date, sizeof(date));
    page = getQueryInt(hm, "page", 1);
    limit = getQueryInt(hm, "limit", 15);
    if (limit > 100) limit = 100;

    count = getFilteredLoginActivity(search, status, date, page, limit, items, &total);

    cJSON *arr = cJSON_CreateArray();
    for (int i = 0; i < count; i++) {
        cJSON_AddItemToArray(arr, activityToJson(&items[i]));
    }

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddItemToObject(resp, "records", arr);
    cJSON_AddNumberToObject(resp, "total", total);
    cJSON_AddNumberToObject(resp, "page", page < 1 ? 1 : page);
    cJSON_AddNumberToObject(resp, "limit", limit < 1 ? 15 : limit);
    cJSON_AddNumberToObject(resp, "totalPages", (total + limit - 1) / (limit < 1 ? 15 : limit));
    sendJsonResponse(c, hm, 200, resp, NULL);
    cJSON_Delete(resp);
}

static void handleAdminLockedAccounts(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    struct User locked[MAX_USERS];
    int count;

    if (!requireAdmin(c, hm, &ctx)) return;

    count = dbGetLockedAccounts(locked, MAX_USERS);

    cJSON *arr = cJSON_CreateArray();
    for (int i = 0; i < count; i++) {
        cJSON_AddItemToArray(arr, userToJson(&locked[i]));
    }

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddItemToObject(resp, "lockedAccounts", arr);
    cJSON_AddNumberToObject(resp, "total", count);
    sendJsonResponse(c, hm, 200, resp, NULL);
    cJSON_Delete(resp);
}

static void handleAdminUnlockAccount(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    cJSON *body;
    int user_id;
    char err[256] = {0};
    char ip[MAX_IP_LEN] = {0};
    int rc;

    if (!requireAdmin(c, hm, &ctx)) return;

    body = parseRequestJson(hm);
    if (!body) {
        sendErrorJson(c, hm, 400, "Invalid JSON request body.", -1);
        return;
    }

    user_id = getJsonInt(body, "userId", 0);
    cJSON_Delete(body);

    if (user_id <= 0) {
        sendErrorJson(c, hm, 400, "A valid userId is required.", -1);
        return;
    }

    extractClientIp(c, ip, sizeof(ip));
    rc = unlockAccount(user_id, ctx.user.username, ip, err, sizeof(err));
    if (rc == SA_ERR_NOT_FOUND) {
        sendErrorJson(c, hm, 404, err, -1);
        return;
    }
    if (rc != SA_OK) {
        sendErrorJson(c, hm, 500, err[0] ? err : "Failed to unlock account.", -1);
        return;
    }

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "success", 1);
    cJSON_AddStringToObject(resp, "message", "Account unlocked and failed login counter reset to 0.");
    sendJsonResponse(c, hm, 200, resp, NULL);
    cJSON_Delete(resp);
}

static void handleAdminExportReport(struct mg_connection *c, struct mg_http_message *hm) {
    struct AuthContext ctx;
    char *csv = NULL;
    size_t csv_len = 0;
    char cors[512];
    char headers[1024];

    if (!requireAdmin(c, hm, &ctx)) return;

    if (exportLoginReport(&csv, &csv_len) != SA_OK || !csv) {
        sendErrorJson(c, hm, 500, "Failed to generate CSV report.", -1);
        return;
    }

    buildCorsHeaders(hm, cors, sizeof(cors));
    snprintf(headers, sizeof(headers),
             "Content-Type: text/csv; charset=utf-8\r\n"
             "Content-Disposition: attachment; filename=\"secureauth-login-activity.csv\"\r\n"
             "Cache-Control: no-store\r\n"
             "%s",
             cors);

    mg_http_reply(c, 200, headers, "%.*s", (int)csv_len, csv);
    free(csv);
}

/* ==========================================================================
 * CENTRAL REQUEST DISPATCHER
 * ========================================================================== */

void apiHandleHttpMessage(void *mg_conn, void *mg_http_msg) {
    struct mg_connection *c = (struct mg_connection *)mg_conn;
    struct mg_http_message *hm = (struct mg_http_message *)mg_http_msg;

    /* Handle CORS preflight requests */
    if (isHttpMethod(hm, "OPTIONS")) {
        char cors[512];
        buildCorsHeaders(hm, cors, sizeof(cors));
        mg_http_reply(c, 204, cors, "");
        return;
    }

    if (mg_match(hm->uri, mg_str("/api/health"), NULL) && isHttpMethod(hm, "GET")) {
        handleHealth(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/auth/register"), NULL) && isHttpMethod(hm, "POST")) {
        handleRegister(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/auth/login"), NULL) && isHttpMethod(hm, "POST")) {
        handleLogin(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/auth/logout"), NULL) && isHttpMethod(hm, "POST")) {
        handleLogout(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/auth/logout-all"), NULL) && isHttpMethod(hm, "POST")) {
        handleLogoutAll(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/auth/me"), NULL) && isHttpMethod(hm, "GET")) {
        handleMe(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/auth/change-password"), NULL) && isHttpMethod(hm, "POST")) {
        handleChangePassword(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/user/profile"), NULL) && isHttpMethod(hm, "GET")) {
        handleUserProfile(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/user/login-history"), NULL) && isHttpMethod(hm, "GET")) {
        handleUserLoginHistory(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/user/security-status"), NULL) && isHttpMethod(hm, "GET")) {
        handleUserSecurityStatus(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/admin/dashboard"), NULL) && isHttpMethod(hm, "GET")) {
        handleAdminDashboard(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/admin/users"), NULL) && isHttpMethod(hm, "GET")) {
        handleAdminUsers(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/admin/login-activity"), NULL) && isHttpMethod(hm, "GET")) {
        handleAdminLoginActivity(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/admin/locked-accounts"), NULL) && isHttpMethod(hm, "GET")) {
        handleAdminLockedAccounts(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/admin/unlock-account"), NULL) && isHttpMethod(hm, "POST")) {
        handleAdminUnlockAccount(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/admin/export-report"), NULL) && isHttpMethod(hm, "GET")) {
        handleAdminExportReport(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/*"), NULL)) {
        sendErrorJson(c, hm, 404, "API endpoint not found.", -1);
    } else if (isHttpMethod(hm, "GET") || isHttpMethod(hm, "HEAD")) {
        char index_path[300];
        struct mg_http_serve_opts opts;
        int has_dot = 0;

        memset(&opts, 0, sizeof(opts));
        opts.root_dir = g_static_dir;
        opts.extra_headers = "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n";

        snprintf(index_path, sizeof(index_path), "%s/index.html", g_static_dir);

        /* Serve SPA index.html (HTTP 200) for client-side React Router routes */
        for (size_t i = 0; i < hm->uri.len; i++) {
            if (hm->uri.buf[i] == '.') {
                has_dot = 1;
                break;
            }
        }
        if (!has_dot) {
            mg_http_serve_file(c, hm, index_path, &opts);
        } else {
            mg_http_serve_dir(c, hm, &opts);
        }
    } else {
        sendErrorJson(c, hm, 404, "Not found.", -1);
    }
}
