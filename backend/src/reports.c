#include "project.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * MODULE 4: reports.c
 * Login activity recording, SQLite + flat-file audit logging (FILE *),
 * statistics computation, and CSV report export.
 *
 * SECURITY RULE:
 *   Plaintext passwords and session tokens are NEVER written to any log file.
 * ========================================================================== */

int appendActivityLogFile(const struct LoginAttempt *entry) {
    FILE *fp = NULL;

    if (entry == NULL) {
        return SA_ERR_INVALID_INPUT;
    }

    /* FILE * handling using fopen() / fprintf() / fclose() */
    fp = fopen(g_log_file_path, "a");
    if (fp == NULL) {
        return SA_ERR_FILE;
    }

    fprintf(fp, "%s | user=%s | user_id=%d | event=%s | status=%s | ip=%s\n",
            entry->timestamp,
            entry->username[0] ? entry->username : "unknown",
            entry->user_id,
            entry->event_type,
            entry->status,
            entry->ip_address[0] ? entry->ip_address : "unavailable");

    fclose(fp);
    return SA_OK;
}

/* Demonstrates reading the audit log file back with fopen() / fgets() / fclose() */
int countLogFileEntries(void) {
    FILE *fp = NULL;
    char line[512];
    auto int count = 0;

    fp = fopen(g_log_file_path, "r");
    if (fp == NULL) {
        return 0;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strlen(line) > 5) {
            count++;
        }
    }

    fclose(fp);
    return count;
}

int saveLoginActivity(int user_id,
                      const char *username,
                      const char *event_type,
                      const char *status,
                      const char *ip_address) {
    struct LoginAttempt entry;
    int db_rc;

    memset(&entry, 0, sizeof(entry));
    entry.user_id = user_id;
    strncpy(entry.username, username ? username : "unknown", sizeof(entry.username) - 1);
    strncpy(entry.event_type, event_type ? event_type : "EVENT", sizeof(entry.event_type) - 1);
    strncpy(entry.status, status ? status : "Unknown", sizeof(entry.status) - 1);
    strncpy(entry.ip_address, ip_address ? ip_address : "", sizeof(entry.ip_address) - 1);
    formatCurrentTimestamp(entry.timestamp, sizeof(entry.timestamp));

    db_rc = dbInsertLoginActivity(&entry);
    /* Best-effort append to text audit log file */
    appendActivityLogFile(&entry);

    return db_rc;
}

/* Uses an array of struct LoginAttempt to retrieve the latest report entries */
int displayLoginReport(struct LoginAttempt *buffer, int max_items) {
    if (buffer == NULL || max_items <= 0) {
        return 0;
    }
    return dbGetAllLoginActivity(buffer, max_items);
}

int getLoginStatistics(struct LoginStats *out_stats) {
    return dbGetLoginStats(out_stats);
}

int getUserLoginActivity(int user_id,
                         const char *search,
                         const char *status_filter,
                         const char *date_filter,
                         int page,
                         int limit,
                         struct LoginAttempt *out_items,
                         int *out_total) {
    return dbQueryLoginActivity(user_id, search, status_filter, date_filter,
                                page, limit, out_items, out_total);
}

int getFilteredLoginActivity(const char *search,
                             const char *status_filter,
                             const char *date_filter,
                             int page,
                             int limit,
                             struct LoginAttempt *out_items,
                             int *out_total) {
    return dbQueryLoginActivity(0, search, status_filter, date_filter,
                                page, limit, out_items, out_total);
}

static void csvEscapeAppend(char **buf, size_t *len, size_t *cap, const char *field) {
    const char *p = field ? field : "";
    int needs_quotes = 0;

    for (const char *q = p; *q; q++) {
        if (*q == ',' || *q == '"' || *q == '\n' || *q == '\r') {
            needs_quotes = 1;
            break;
        }
    }

    /* Prevent CSV formula injection in spreadsheet tools */
    if (*p == '=' || *p == '+' || *p == '-' || *p == '@') {
        needs_quotes = 1;
    }

    size_t needed = strlen(p) * 2 + 8;
    if (*len + needed >= *cap) {
        size_t new_cap = (*cap * 2) + needed;
        char *tmp = (char *)realloc(*buf, new_cap);
        if (!tmp) return;
        *buf = tmp;
        *cap = new_cap;
    }

    if (needs_quotes) (*buf)[(*len)++] = '"';
    if (*p == '=' || *p == '+' || *p == '-' || *p == '@') {
        (*buf)[(*len)++] = '\'';
    }
    for (const char *q = p; *q; q++) {
        if (*q == '"') {
            (*buf)[(*len)++] = '"';
        }
        (*buf)[(*len)++] = *q;
    }
    if (needs_quotes) (*buf)[(*len)++] = '"';
}

int exportLoginReport(char **out_csv, size_t *out_len) {
    struct LoginAttempt attempts[MAX_LOGIN_ATTEMPTS_ARRAY];
    int count;
    size_t cap = 4096;
    size_t len = 0;
    char *csv;

    if (out_csv == NULL || out_len == NULL) {
        return SA_ERR_INVALID_INPUT;
    }

    csv = (char *)malloc(cap);
    if (csv == NULL) {
        return SA_ERR_DB;
    }

    const char *header = "ID,User ID,Username,Event Type,Status,Timestamp (UTC),IP Address\n";
    strcpy(csv, header);
    len = strlen(header);

    count = displayLoginReport(attempts, MAX_LOGIN_ATTEMPTS_ARRAY);
    for (int i = 0; i < count; i++) {
        char num_buf[32];

        if (len + 512 >= cap) {
            cap *= 2;
            char *tmp = (char *)realloc(csv, cap);
            if (!tmp) {
                free(csv);
                return SA_ERR_DB;
            }
            csv = tmp;
        }

        snprintf(num_buf, sizeof(num_buf), "%d", attempts[i].id);
        csvEscapeAppend(&csv, &len, &cap, num_buf);
        csv[len++] = ',';

        snprintf(num_buf, sizeof(num_buf), "%d", attempts[i].user_id);
        csvEscapeAppend(&csv, &len, &cap, num_buf);
        csv[len++] = ',';

        csvEscapeAppend(&csv, &len, &cap, attempts[i].username);
        csv[len++] = ',';
        csvEscapeAppend(&csv, &len, &cap, attempts[i].event_type);
        csv[len++] = ',';
        csvEscapeAppend(&csv, &len, &cap, attempts[i].status);
        csv[len++] = ',';
        csvEscapeAppend(&csv, &len, &cap, attempts[i].timestamp);
        csv[len++] = ',';
        csvEscapeAppend(&csv, &len, &cap, attempts[i].ip_address);
        csv[len++] = '\n';
    }
    csv[len] = '\0';

    *out_csv = csv;
    *out_len = len;
    return SA_OK;
}
