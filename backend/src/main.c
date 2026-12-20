#ifndef _WIN32
#define _XOPEN_SOURCE 700
#endif
#include "project.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#define MKDIR_DIR(p) _mkdir(p)
#else
#include <sys/stat.h>
#define MKDIR_DIR(p) mkdir(p, 0755)
#endif

/* ==========================================================================
 * Entry Point: main.c
 * Supports:
 *   ./secureauth_server                 -> start HTTP API on port 8080
 *   ./secureauth_server --port 9000     -> start on custom port
 *   ./secureauth_server --init-admin    -> safely create initial admin user
 * ========================================================================== */

static void readLineTrimmed(const char *prompt, char *buf, size_t size) {
    printf("%s", prompt);
    fflush(stdout);
    if (fgets(buf, (int)size, stdin) != NULL) {
        buf[strcspn(buf, "\r\n")] = '\0';
        trimString(buf);
    } else {
        buf[0] = '\0';
    }
}

static int runInitAdminInteractive(void) {
    char full_name[MAX_NAME_LEN];
    char username[MAX_USERNAME_LEN];
    char email[MAX_EMAIL_LEN];
    char password[MAX_PASSWORD_LEN + 1];
    char err[256] = {0};
    int rc;

    printf("=== SecureAuth Safe Initial Administrator Setup ===\n");
    readLineTrimmed("Full Name: ", full_name, sizeof(full_name));
    readLineTrimmed("Username:  ", username, sizeof(username));
    readLineTrimmed("Email:     ", email, sizeof(email));
    readLineTrimmed("Password (min 8 chars, upper/lower/digit/special): ", password, sizeof(password));

    rc = dbCreateInitialAdmin(full_name, username, email, password, err, sizeof(err));
    memset(password, 0, sizeof(password));

    if (rc != SA_OK) {
        fprintf(stderr, "[ERROR] %s\n", err[0] ? err : "Could not create admin account.");
        return 1;
    }

    printf("[OK] Initial administrator account '%s' created successfully.\n", username);
    return 0;
}

static void runSecondaryAuthUnionSelfTest(void) {
    struct SecondaryAuthContext ctx;
    if (initSecondaryAuthOtp(&ctx, "482910", 300) == SA_OK) {
        (void)verifySecondaryAuthMethod(&ctx, "482910");
    }
}

int main(int argc, char **argv) {
    int port = 8080;
    int init_admin = 0;
    const char *env_origin = getenv("SECUREAUTH_ALLOWED_ORIGIN");
    const char *env_db = getenv("SECUREAUTH_DB_PATH");
    const char *env_log = getenv("SECUREAUTH_LOG_PATH");
    const char *env_static = getenv("SECUREAUTH_STATIC_DIR");
    const char *env_port = getenv("PORT");
    char listen_url[64];

    if (env_port && env_port[0]) {
        int parsed = atoi(env_port);
        if (parsed >= 1 && parsed <= 65535) port = parsed;
    }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--init-admin") == 0) {
            init_admin = 1;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
            if (port < 1 || port > 65535) port = 8080;
        } else if (strcmp(argv[i], "--db") == 0 && i + 1 < argc) {
            strncpy(g_db_path, argv[++i], sizeof(g_db_path) - 1);
            g_db_path[sizeof(g_db_path) - 1] = '\0';
        }
    }

    if (env_origin && env_origin[0]) {
        strncpy(g_allowed_origin, env_origin, sizeof(g_allowed_origin) - 1);
        g_allowed_origin[sizeof(g_allowed_origin) - 1] = '\0';
    }
    if (env_db && env_db[0]) {
        strncpy(g_db_path, env_db, sizeof(g_db_path) - 1);
        g_db_path[sizeof(g_db_path) - 1] = '\0';
    }
    if (env_log && env_log[0]) {
        strncpy(g_log_file_path, env_log, sizeof(g_log_file_path) - 1);
        g_log_file_path[sizeof(g_log_file_path) - 1] = '\0';
    }
    if (env_static && env_static[0]) {
        strncpy(g_static_dir, env_static, sizeof(g_static_dir) - 1);
        g_static_dir[sizeof(g_static_dir) - 1] = '\0';
    }

    /* Resolve relative static directory (e.g. ../frontend/dist) to an absolute
     * path so Mongoose mg_http_serve_dir() never rejects ".." as traversal. */
    {
#ifdef _WIN32
        char resolved[256];
        if (_fullpath(resolved, g_static_dir, sizeof(resolved)) != NULL) {
            strncpy(g_static_dir, resolved, sizeof(g_static_dir) - 1);
            g_static_dir[sizeof(g_static_dir) - 1] = '\0';
        }
#else
        char *resolved = realpath(g_static_dir, NULL);
        if (resolved != NULL) {
            strncpy(g_static_dir, resolved, sizeof(g_static_dir) - 1);
            g_static_dir[sizeof(g_static_dir) - 1] = '\0';
            free(resolved);
        }
#endif
    }

    MKDIR_DIR("data");
    MKDIR_DIR("logs");

    if (securityInit() != SA_OK) {
        return 1;
    }

    if (dbInit(g_db_path) != SA_OK) {
        return 1;
    }

    runSecondaryAuthUnionSelfTest();

    if (init_admin) {
        int res = runInitAdminInteractive();
        dbClose();
        return res;
    }

    dbEnsureInitialAdminFromEnv();

    snprintf(listen_url, sizeof(listen_url), "http://0.0.0.0:%d", port);
    int server_rc = startHttpServer(listen_url);
    dbClose();
    return (server_rc == SA_OK) ? 0 : 1;
}
