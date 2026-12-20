#include "project.h"
#include "mongoose.h"
#include <signal.h>
#include <stdio.h>

/* ==========================================================================
 * MODULE 5: server.c
 * Starts and manages the Mongoose embedded C HTTP server.
 * ========================================================================== */

static volatile sig_atomic_t g_keep_running = 1;

static void handleSignal(int sig) {
    (void)sig;
    g_keep_running = 0;
}

static void eventHandler(struct mg_connection *c, int ev, void *ev_data) {
    if (ev == MG_EV_HTTP_MSG) {
        apiHandleHttpMessage(c, ev_data);
    }
}

int startHttpServer(const char *listen_url) {
    struct mg_mgr mgr;
    struct mg_connection *listener;

    signal(SIGINT, handleSignal);
    signal(SIGTERM, handleSignal);

    mg_mgr_init(&mgr);
    listener = mg_http_listen(&mgr, listen_url, eventHandler, NULL);
    if (listener == NULL) {
        fprintf(stderr, "[SERVER] Failed to bind listener on %s\n", listen_url);
        mg_mgr_free(&mgr);
        return SA_ERR_INVALID_INPUT;
    }

    printf("==========================================================\n");
    printf("  SECUREAUTH C REST API SERVER RUNNING\n");
    printf("  URL:      %s\n", listen_url);
    printf("  Database: %s\n", g_db_path);
    printf("  Log File: %s\n", g_log_file_path);
    printf("  Hashing:  Argon2id (libsodium)\n");
    printf("  Lockout:  %d consecutive failed attempts\n", g_max_failed_attempts);
    printf("  Press Ctrl+C to stop cleanly.\n");
    printf("==========================================================\n");
    fflush(stdout);

    while (g_keep_running) {
        mg_mgr_poll(&mgr, 100);
    }

    printf("\n[SERVER] Shutting down gracefully...\n");
    mg_mgr_free(&mgr);
    return SA_OK;
}
