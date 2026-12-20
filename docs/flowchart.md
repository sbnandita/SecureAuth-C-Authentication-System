# SecureAuth — System Flowcharts

## 1. Overall Authentication Flow

```mermaid
flowchart TD
    A["User Opens SecureAuth (React UI)"] --> B{"Has Account?"}
    B -- No --> C["Registration Page"]
    C --> D["POST /api/auth/register (C Backend)"]
    D --> E{"Valid & Unique?"}
    E -- No --> C
    E -- Yes --> F["Hash with Argon2id & Save to SQLite"]
    F --> G["Record REGISTER Event (DB + FILE *)"]
    G --> H["Login Page"]

    B -- Yes --> H
    H --> I["POST /api/auth/login (C Backend)"]
    I --> J{"Account Exists?"}
    J -- No --> K["Generic 401 + Log Failed"]
    J -- Yes --> L{"Is Account Locked?"}
    L -- Yes --> M["HTTP 423 Account Locked"]
    L -- No --> N{"Verify Argon2id Hash"}
    N -- Fail --> O["Increment failed_attempts"]
    O --> P{"Attempts >= 3?"}
    P -- Yes --> Q["Lock Account + Revoke Sessions (423)"]
    P -- No --> R["Return 401 + Remaining Attempts"]
    N -- Pass --> S["Reset failed_attempts = 0"]
    S --> T["Generate CSPRNG Token & Store SHA-256 Hash"]
    T --> U["Set HttpOnly Session Cookie"]
    U --> V{"Role == admin?"}
    V -- Yes --> W["Admin Console (/admin)"]
    V -- No --> X["User Dashboard (/dashboard)"]
```

## 2. Role-Based Admin Authorization & Unlock Flow

```mermaid
flowchart LR
    A["Client Request to /api/admin/*"] --> B["Extract Session Cookie / Bearer"]
    B --> C{"Valid Active Session?"}
    C -- No --> D["401 Unauthorized"]
    C -- Yes --> E{"user.role == 'admin'?"}
    E -- No --> F["403 Forbidden"]
    E -- Yes --> G["Execute Admin Action (Unlock / Export CSV / Analytics)"]
    G --> H["Record Audit Log (SQLite + FILE *)"]
    H --> I["Return JSON / CSV Response"]
```
