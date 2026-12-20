# ==============================================================================
# SecureAuth C Backend Makefile
# Supports Windows (MinGW-w64 / WinLibs GCC) and Linux/macOS GCC
# ==============================================================================

CC       := gcc
CFLAGS   := -Wall -Wextra -std=gnu11 -O2 -Iinclude \
            -Ithird_party/mongoose -Ithird_party/cjson -Ithird_party/sqlite \
            -DMG_ENABLE_LINES=0 -DSQLITE_THREADSAFE=1

APP_SRCS := src/main.c \
            src/server.c \
            src/registration.c \
            src/authentication.c \
            src/security.c \
            src/reports.c \
            src/database.c \
            src/api.c

LIB_SRCS := third_party/mongoose/mongoose.c \
            third_party/cjson/cJSON.c \
            third_party/sqlite/sqlite3.c

ifeq ($(OS),Windows_NT)
  TARGET   := secureauth_server.exe
  CFLAGS   += -Ithird_party/libsodium/libsodium-win64/include
  LDFLAGS  := third_party/libsodium/libsodium-win64/lib/libsodium.dll.a -lws2_32 -lbcrypt
  POST_BUILD := copy /Y third_party\libsodium\libsodium-win64\bin\libsodium-26.dll . >NUL
  RM       := del /Q
else
  TARGET   := secureauth_server
  LDFLAGS  := -lsodium -lpthread -ldl -lm
  POST_BUILD := @true
  RM       := rm -f
endif

all: $(TARGET)

$(TARGET): $(APP_SRCS) $(LIB_SRCS) include/project.h
	$(CC) $(CFLAGS) $(APP_SRCS) $(LIB_SRCS) -o $(TARGET) $(LDFLAGS)
	$(POST_BUILD)

run: $(TARGET)
	./$(TARGET)

init-admin: $(TARGET)
	./$(TARGET) --init-admin

clean:
	$(RM) $(TARGET)
