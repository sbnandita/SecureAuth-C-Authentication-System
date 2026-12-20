#ifndef SECUREAUTH_PROJECT_H
#define SECUREAUTH_PROJECT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "sqlite3.h"

/* ==========================================================================
 * SECUREAUTH - Password Security and User Authentication System
 * Shared Header File: include/project.h
 *
 * Demonstrates:
 *   - Structures (struct User, struct LoginAttempt, struct AccountStatus)
 *   - Union (union AuthenticationMethod with type tag)
 *   - Storage Class: extern (shared security configuration variables)
 *   - Pointer-based modular function prototypes
 * ========================================================================== */

/* Application limits and buffer sizes */
#define MAX_USERS                512
#define MAX_LOGIN_ATTEMPTS_ARRAY 512
#define MAX_SESSIONS_ARRAY       64
#define MAX_NAME_LEN             100
#define MAX_USERNAME_LEN         50
#define MAX_EMAIL_LEN            120
#define MAX_PASSWORD_LEN         128
#define MAX_HASH_LEN             256
#define MAX_ROLE_LEN             20
#define MAX_EVENT_LEN            40
#define MAX_STATUS_LEN           24
#define MAX_TIMESTAMP_LEN        32
#define MAX_IP_LEN               64
#define MAX_TOKEN_HEX_LEN        65
#define MAX_SUGGESTION_LEN       256
#define PASSWORD_HISTORY_LIMIT   5

/* Standard return codes for backend functions */
#define SA_OK                    0
#define SA_ERR_INVALID_INPUT    -1
#define SA_ERR_DB               -2
#define SA_ERR_EXISTS           -3
#define SA_ERR_WEAK_PASSWORD    -4
#define SA_ERR_NOT_FOUND        -5
#define SA_ERR_WRONG_PASSWORD   -6
#define SA_ERR_ACCOUNT_LOCKED   -7
#define SA_ERR_UNAUTHORIZED     -8
#define SA_ERR_FORBIDDEN        -9
#define SA_ERR_PASSWORD_REUSED  -10
#define SA_ERR_CRYPTO           -11
#define SA_ERR_FILE             -12

/* ==========================================================================
 * STORAGE CLASS: extern
 * These shared configuration variables are declared here and defined ONCE
 * inside src/security.c so every C module can read consistent security rules.
 * ========================================================================== */
extern int  g_max_failed_attempts;
extern int  g_min_password_length;
extern int  g_session_timeout_seconds;
extern int  g_remember_session_timeout_seconds;
extern char g_db_path[256];
extern char g_log_file_path[256];
extern char g_allowed_origin[256];
extern char g_static_dir[256];

/* ==========================================================================
 * MANDATORY STRUCTURES
 * ========================================================================== */

struct User {
    int  id;
    char full_name[MAX_NAME_LEN];
    char username[MAX_USERNAME_LEN];
    char email[MAX_EMAIL_LEN];
    char password_hash[MAX_HASH_LEN];
    char role[MAX_ROLE_LEN];
    int  failed_attempts;
    int  is_locked;
    char created_at[MAX_TIMESTAMP_LEN];
    char last_login[MAX_TIMESTAMP_LEN];
};

struct LoginAttempt {
    int  id;
    int  user_id;
    char username[MAX_USERNAME_LEN];
    char event_type[MAX_EVENT_LEN];
    char status[MAX_STATUS_LEN];
    char timestamp[MAX_TIMESTAMP_LEN];
    char ip_address[MAX_IP_LEN];
};

struct AccountStatus {
    int  user_id;
    char username[MAX_USERNAME_LEN];
    int  is_locked;
    int  failed_attempts;
    int  remaining_attempts;
    int  security_score;
    int  active_sessions;
    int  total_successful_logins;
    int  total_failed_logins;
    char last_login[MAX_TIMESTAMP_LEN];
    char created_at[MAX_TIMESTAMP_LEN];
    char role[MAX_ROLE_LEN];
};

/* Helper structures used by modules */
struct PasswordAnalysis {
    int  score;                         /* 0 to 100 */
    char level[20];                     /* Very Weak .. Very Strong */
    int  length;
    int  has_upper;
    int  has_lower;
    int  has_digit;
    int  has_special;
    int  meets_policy;                  /* 1 if valid, 0 otherwise */
    char suggestion[MAX_SUGGESTION_LEN];
};

struct LoginStats {
    int total_users;
    int active_accounts;
    int locked_accounts;
    int total_successful_logins;
    int total_failed_logins;
    int total_lock_events;
    int total_events;
};

struct SessionInfo {
    int  id;
    int  user_id;
    char token_hash[MAX_TOKEN_HEX_LEN];
    char created_at[MAX_TIMESTAMP_LEN];
    char expires_at[MAX_TIMESTAMP_LEN];
    int  revoked;
};

struct DailyActivity {
    char day[16];
    int  successful;
    int  failed;
};

/* ==========================================================================
 * MANDATORY UNION: AuthenticationMethod
 * Stores alternative secondary verification data in shared memory.
 * A separate type indicator (`active_type`) always identifies which member
 * is currently active to guarantee safe access.
 * ========================================================================== */

enum AuthMethodType {
    AUTH_METHOD_NONE = 0,
    AUTH_METHOD_OTP = 1,
    AUTH_METHOD_SECURITY_QUESTION = 2
};

union AuthenticationMethod {
    struct {
        char code[16];
        long long expires_at;
    } otp;
    struct {
        char question[128];
        char answer_hash[MAX_HASH_LEN];
    } security_question;
};

struct SecondaryAuthContext {
    enum AuthMethodType active_type;
    union AuthenticationMethod method;
};

/* Authenticated request context passed from middleware to API handlers */
struct AuthContext {
    struct User user;
    int  session_id;
    char session_token_hash[MAX_TOKEN_HEX_LEN];
};

/* ==========================================================================
 * MODULE 1: registration.c
 * ========================================================================== */
int validateEmail(const char *email);
int checkUsername(const char *username);
int saveUser(struct User *user);
int registerUser(const char *full_name,
                 const char *username,
                 const char *email,
                 const char *password,
                 const char *confirm_password,
                 const char *ip_address,
                 struct User *out_user,
                 char *err_msg,
                 size_t err_size);

/* ==========================================================================
 * MODULE 2: authentication.c
 * ========================================================================== */
int verifyPassword(const char *password_hash, const char *plain_password);
int createSession(int user_id,
                  int remember_me,
                  char *out_plain_token,
                  size_t token_size,
                  char *out_expires_at,
                  size_t expires_size,
                  int *out_max_age);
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
                  size_t err_size);
int authenticateSessionToken(const char *plain_token,
                             struct AuthContext *out_ctx);
int userLogout(const struct AuthContext *ctx, const char *ip_address);
int logoutAllUserSessions(const struct AuthContext *ctx, const char *ip_address);
int changeUserPassword(const struct AuthContext *ctx,
                       const char *current_password,
                       const char *new_password,
                       const char *confirm_password,
                       const char *ip_address,
                       char *err_msg,
                       size_t err_size);

/* ==========================================================================
 * MODULE 3: security.c
 * ========================================================================== */
int  securityInit(void);
void checkPasswordStrength(const char *password, struct PasswordAnalysis *out);
int  validatePasswordPolicy(const char *password, char *err_msg, size_t err_size);
int  hashPasswordArgon2id(const char *plain_password, char *out_hash, size_t out_size);
int  generateSecureToken(char *out_hex, size_t out_size);
int  hashSessionToken(const char *plain_token, char *out_hex, size_t out_size);
int  lockAccount(int user_id, const char *username, const char *ip_address);
int  unlockAccount(int user_id, const char *admin_username, const char *ip_address,
                   char *err_msg, size_t err_size);
int  computeSecurityScore(int is_locked, int failed_attempts, int has_recent_login, int active_sessions);
int  recordSecurityEventCounter(void); /* Demonstrates static local variable */
void formatCurrentTimestamp(char *out, size_t out_size);
void formatFutureTimestamp(int seconds_ahead, char *out, size_t out_size);
int  verifySecondaryAuthMethod(const struct SecondaryAuthContext *ctx, const char *response);
int  initSecondaryAuthOtp(struct SecondaryAuthContext *ctx, const char *code, int ttl_seconds);
int  initSecondaryAuthQuestion(struct SecondaryAuthContext *ctx, const char *question, const char *answer);
void trimString(char *str);
int  isValidUsernameChars(const char *username);

/* ==========================================================================
 * MODULE 4: reports.c
 * ========================================================================== */
int  saveLoginActivity(int user_id,
                       const char *username,
                       const char *event_type,
                       const char *status,
                       const char *ip_address);
int  displayLoginReport(struct LoginAttempt *buffer, int max_items);
int  getLoginStatistics(struct LoginStats *out_stats);
int  exportLoginReport(char **out_csv, size_t *out_len);
int  getUserLoginActivity(int user_id,
                          const char *search,
                          const char *status_filter,
                          const char *date_filter,
                          int page,
                          int limit,
                          struct LoginAttempt *out_items,
                          int *out_total);
int  getFilteredLoginActivity(const char *search,
                              const char *status_filter,
                              const char *date_filter,
                              int page,
                              int limit,
                              struct LoginAttempt *out_items,
                              int *out_total);
int  appendActivityLogFile(const struct LoginAttempt *entry);
int  countLogFileEntries(void);

/* ==========================================================================
 * MODULE 5: database.c
 * ========================================================================== */
int      dbInit(const char *db_path);
void     dbClose(void);
sqlite3 *dbGetHandle(void);
int      dbEnsureInitialAdminFromEnv(void);
int      dbCreateInitialAdmin(const char *full_name,
                              const char *username,
                              const char *email,
                              const char *password,
                              char *err_msg,
                              size_t err_size);
int      dbHasAnyAdmin(void);
int      dbUsernameExists(const char *username);
int      dbEmailExists(const char *email);
int      dbCreateUser(struct User *user);
int      dbFindUserByIdentifier(const char *identifier, struct User *out_user);
int      dbFindUserById(int user_id, struct User *out_user);
int      dbUpdateFailedAttempts(int user_id, int failed_attempts, int is_locked);
int      dbSetLockStatus(int user_id, int is_locked, int failed_attempts);
int      dbUpdateLastLogin(int user_id, const char *timestamp);
int      dbUpdatePasswordHash(int user_id, const char *new_hash);
int      dbSavePasswordHistory(int user_id, const char *password_hash);
int      dbGetPasswordHistory(int user_id, char hashes[][MAX_HASH_LEN], int max_items);
int      dbCreateSession(int user_id, const char *token_hash,
                         const char *created_at, const char *expires_at);
int      dbFindActiveSession(const char *token_hash, struct SessionInfo *out_session);
int      dbRevokeSession(const char *token_hash);
int      dbRevokeAllUserSessions(int user_id, const char *except_token_hash);
int      dbCountActiveSessions(int user_id);
int      dbListUserSessions(int user_id, struct SessionInfo *out_sessions, int max_items);
int      dbInsertLoginActivity(const struct LoginAttempt *attempt);
int      dbGetUsers(const char *search, struct User *out_users, int max_items);
int      dbGetLockedAccounts(struct User *out_users, int max_items);
int      dbGetLoginStats(struct LoginStats *out_stats);
int      dbGetUserLoginCounts(int user_id, int *out_success, int *out_failed);
int      dbQueryLoginActivity(int user_id_filter,
                              const char *search,
                              const char *status_filter,
                              const char *date_filter,
                              int page,
                              int limit,
                              struct LoginAttempt *out_items,
                              int *out_total);
int      dbGetAllLoginActivity(struct LoginAttempt *out_items, int max_items);
int      dbGetDailyActivityTrend(int user_id_filter, int days,
                                 struct DailyActivity *out_days, int max_days);

/* ==========================================================================
 * MODULE 5: api.c & server.c
 * ========================================================================== */
void apiHandleHttpMessage(void *mg_conn, void *mg_http_msg);
int  startHttpServer(const char *listen_url);

#endif /* SECUREAUTH_PROJECT_H */
