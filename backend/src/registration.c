#include "project.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* ==========================================================================
 * MODULE 1: registration.c
 * User registration, input validation, unique username/email checking,
 * Argon2id hashing, and database persistence.
 * ========================================================================== */

int validateEmail(const char *email) {
    const char *at_ptr;
    const char *dot_ptr;
    register size_t i;
    size_t len;

    if (email == NULL) {
        return 0;
    }
    len = strlen(email);
    if (len < 5 || len >= MAX_EMAIL_LEN) {
        return 0;
    }

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)email[i];
        if (isspace(c) || c < 33 || c > 126) {
            return 0;
        }
    }

    at_ptr = strchr(email, '@');
    if (at_ptr == NULL || at_ptr == email) {
        return 0;
    }
    /* Reject multiple '@' characters */
    if (strchr(at_ptr + 1, '@') != NULL) {
        return 0;
    }

    dot_ptr = strrchr(at_ptr + 1, '.');
    if (dot_ptr == NULL || dot_ptr == at_ptr + 1 || *(dot_ptr + 1) == '\0') {
        return 0;
    }
    /* Domain extension must be at least 2 characters */
    if (strlen(dot_ptr + 1) < 2) {
        return 0;
    }

    return 1;
}

/*
 * Returns SA_OK if username is valid AND available (unique).
 * Returns SA_ERR_INVALID_INPUT if format is invalid.
 * Returns SA_ERR_EXISTS if username is already registered.
 */
int checkUsername(const char *username) {
    if (!isValidUsernameChars(username)) {
        return SA_ERR_INVALID_INPUT;
    }
    if (dbUsernameExists(username)) {
        return SA_ERR_EXISTS;
    }
    return SA_OK;
}

int saveUser(struct User *user) {
    int rc;
    if (user == NULL) {
        return SA_ERR_INVALID_INPUT;
    }
    rc = dbCreateUser(user);
    if (rc == SA_OK) {
        dbSavePasswordHistory(user->id, user->password_hash);
    }
    return rc;
}

int registerUser(const char *full_name,
                 const char *username,
                 const char *email,
                 const char *password,
                 const char *confirm_password,
                 const char *ip_address,
                 struct User *out_user,
                 char *err_msg,
                 size_t err_size) {
    auto int rc = SA_OK;
    char clean_name[MAX_NAME_LEN];
    char clean_user[MAX_USERNAME_LEN];
    char clean_email[MAX_EMAIL_LEN];
    struct User new_user;

    if (!full_name || !username || !email || !password || !confirm_password) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "All registration fields are required.");
        }
        return SA_ERR_INVALID_INPUT;
    }

    strncpy(clean_name, full_name, sizeof(clean_name) - 1);
    clean_name[sizeof(clean_name) - 1] = '\0';
    trimString(clean_name);

    strncpy(clean_user, username, sizeof(clean_user) - 1);
    clean_user[sizeof(clean_user) - 1] = '\0';
    trimString(clean_user);

    strncpy(clean_email, email, sizeof(clean_email) - 1);
    clean_email[sizeof(clean_email) - 1] = '\0';
    trimString(clean_email);

    if (strlen(clean_name) < 2 || strlen(clean_name) >= MAX_NAME_LEN) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Full name must be between 2 and 99 characters.");
        }
        return SA_ERR_INVALID_INPUT;
    }

    rc = checkUsername(clean_user);
    if (rc == SA_ERR_INVALID_INPUT) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size,
                     "Username must start with a letter and be 3-32 characters (letters, numbers, _, ., -).");
        }
        return rc;
    }
    if (rc == SA_ERR_EXISTS) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Username is already taken. Please choose another.");
        }
        return rc;
    }

    if (!validateEmail(clean_email)) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Please enter a valid email address.");
        }
        return SA_ERR_INVALID_INPUT;
    }

    if (dbEmailExists(clean_email)) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "An account with this email address already exists.");
        }
        return SA_ERR_EXISTS;
    }

    if (strcmp(password, confirm_password) != 0) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Password and confirmation password do not match.");
        }
        return SA_ERR_INVALID_INPUT;
    }

    rc = validatePasswordPolicy(password, err_msg, err_size);
    if (rc != SA_OK) {
        return rc;
    }

    memset(&new_user, 0, sizeof(new_user));
    strncpy(new_user.full_name, clean_name, sizeof(new_user.full_name) - 1);
    strncpy(new_user.username, clean_user, sizeof(new_user.username) - 1);
    strncpy(new_user.email, clean_email, sizeof(new_user.email) - 1);
    strcpy(new_user.role, "user");
    new_user.failed_attempts = 0;
    new_user.is_locked = 0;
    formatCurrentTimestamp(new_user.created_at, sizeof(new_user.created_at));

    /* Hash password with Argon2id — plaintext is NEVER stored or logged */
    rc = hashPasswordArgon2id(password, new_user.password_hash, sizeof(new_user.password_hash));
    if (rc != SA_OK) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Cryptographic error while securing password.");
        }
        return rc;
    }

    rc = saveUser(&new_user);
    if (rc == SA_ERR_EXISTS) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Username or email is already registered.");
        }
        return rc;
    }
    if (rc != SA_OK) {
        if (err_msg && err_size > 0) {
            snprintf(err_msg, err_size, "Failed to save account in the database.");
        }
        return rc;
    }

    saveLoginActivity(new_user.id, new_user.username, "REGISTER", "Successful", ip_address);
    recordSecurityEventCounter();

    if (out_user != NULL) {
        *out_user = new_user;
    }
    return SA_OK;
}
