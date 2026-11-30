# -*- coding: utf-8 -*-
"""
Chapter 5: System Design Generator
Mount Kenya University - BBIT Project Documentation
Written in past tense according to MKU Guidelines
"""

def get_chapter_5_markdown():
    return """---
<div style="page-break-after: always;"></div>

# CHAPTER 5: SYSTEM DESIGN

### 5.1 High-Level Architecture: Zero-Trust Defense Rings

The Enterprise Zero-Trust IAM Portal was architected according to a multi-layered **Defense-in-Depth** model organized into five concentric defensive rings (Ring 0 through Ring 4). Each concentric ring enforces independent cryptographic boundaries, ensuring that the compromise of an outer ring does not compromise inner resources.

```mermaid
flowchart TD
    subgraph Ring4["Ring 4: Presentation & Incident Containment"]
        R4_1["Security Operations Dashboard (dashboard.php)"]
        R4_2["Emergency Lockdown Controller & Global Eviction HUD"]
        R4_3["Forensic Audit Explorer & Dynamic Welcome Banner"]
    end

    subgraph Ring3["Ring 3: Policy Enforcement & Dynamic Telemetry"]
        R3_1["Role-Based Access Control (RBAC) Matrix"]
        R3_2["Clearance Level Validator (Tier 1, 2, 3)"]
        R3_3["AI Sentinel Behavioral Anomaly Telemetry Engine"]
    end

    subgraph Ring2["Ring 2: Cryptographic Identity & Verification"]
        R2_1["Bcrypt Password Verification (Work Factor Cost 12)"]
        R2_2["RFC 6238 TOTP Engine & Sliding Window Intercept"]
        R2_3["HttpOnly, Secure, SameSite=Strict Session Cookies"]
    end

    subgraph Ring1["Ring 1: Network Transport & Domain Isolation"]
        R1_1["TLS 1.3 Cryptographic Cipher Suite Binding"]
        R1_2["Internal FQDN Isolation (iam.secure-defense.internal)"]
        R1_3["HTTP Strict Transport Security (HSTS) & 301 Redirect"]
    end

    subgraph Ring0["Ring 0: Host Operating System & Data Persistence"]
        R0_1["MariaDB Relational DBMS (InnoDB Engine)"]
        R0_2["Dedicated Least-Privilege DB Account (iam_db_user)"]
        R0_3["Air-Gapped Host File System Permissions"]
    end

    Ring4 --> Ring3
    Ring3 --> Ring2
    Ring2 --> Ring1
    Ring1 --> Ring0
```

**Figure 5.1: Multi-Layered Zero-Trust Defense-in-Depth Ring Architecture**

1. **Ring 0 (Host OS & Persistence Layer):** Houses the core MariaDB database server operating on the internal network. All database interactions are strictly restricted to a dedicated non-root application user (`iam_db_user`) possessing only `SELECT`, `INSERT`, and `UPDATE` privileges on the `iam_secure_portal` database. Root database access from remote hosts is completely disabled.
2. **Ring 1 (Network Transport & Domain Isolation Layer):** All inbound traffic is intercepted by the Apache 2.4 web server configured with OpenSSL 3.1. Cleartext HTTP requests (Port 80) are instantly 301-redirected to HTTPS (Port 443) enforcing TLS 1.3 encryption. Traffic is strictly bound to the internal Fully Qualified Domain Name `iam.secure-defense.internal`.
3. **Ring 2 (Cryptographic Identity Layer):** Governs primary and secondary authentication. Passwords are mathematically derived using Bcrypt at cost 12. Secondary verification enforces algorithmic RFC 6238 TOTP tokens over 30-second windows. Authenticated session identifiers are locked with `HttpOnly`, `Secure`, and `SameSite=Strict` cookie attributes.
4. **Ring 3 (Policy Enforcement & Behavioral Telemetry Layer):** Houses the Policy Enforcement Point (PEP) and Policy Decision Point (PDP). The RBAC engine continuously validates user permissions against database roles. Concurrently, the AI Sentinel telemetry module monitors access velocity, anomalous hours, and failed attempts to quantify real-time risk.
5. **Ring 4 (Presentation & Incident Containment Layer):** Delivers hardened user interfaces, including the primary authentication gate, the TOTP challenge HUD, and the administrative dashboard. Houses the Emergency Lockdown controller capable of globally severing non-admin access upon breach detection.

---

### 5.2 Database Architecture and Data Modeling

#### 5.2.1 Conceptual Data Model
The conceptual data model defines the core enterprise entities and their fundamental business relationships:
- **User:** Represents an authenticated enterprise employee, characterized by unique identifiers, corporate email, Bcrypt password hash, Base32 MFA secret, clearance tier, and operational status.
- **Role:** Represents an organizational role profile (Admin, Auditor, Staff) defining operational responsibilities.
- **Permission:** Defines discrete computational capabilities (e.g., `user.create`, `audit.view`, `lockdown.execute`).
- **Role_Permission:** Resolves the many-to-many relationship between Roles and Permissions.
- **AuditLog:** Records tamper-evident forensic event trails.
- **ApiKey:** Stores cryptographically hashed system-to-system access tokens.

#### 5.2.2 Logical Data Model and Third Normal Form (3NF) Normalization
To eliminate data redundancy, prevent update anomalies, and guarantee data integrity, the relational schema was systematically normalized through First, Second, and Third Normal Forms:

- **First Normal Form (1NF):** Eliminated repeating groups and multi-valued attributes. The legacy system stored assigned permissions as comma-delimited strings within a single column; in 1NF, permissions were extracted into discrete atomic rows within normalized tables.
- **Second Normal Form (2NF):** Eliminated partial functional dependencies. In composite relation tables (such as `role_permissions`), non-key attributes were verified to depend entirely on the full composite primary key (`role_id, permission_id`).
- **Third Normal Form (3NF):** Eliminated transitive dependencies. Non-key attributes depending on other non-key attributes were segregated into independent parent tables. For example, departmental attributes and clearance descriptions were normalized into role and user definitions rather than redundantly duplicated across individual audit records.

**Table 5.1: Database Entity Normalization Summary (1NF to 3NF)**

| Normal Form | Structural State Before Transformation | Engineering Action Executed | Outcome Achieved |
| :--- | :--- | :--- | :--- |
| **UNF** | Unstructured flat file logs and comma-delimited permission strings. | Identified core business entities and mapped primary attributes. | Defined discrete relational tables. |
| **1NF** | Multi-valued permission lists stored within single user rows. | Created atomic rows; established discrete primary keys (`user_id`, `role_id`). | All table fields contain strictly atomic scalar values. |
| **2NF** | Permission names redundantly duplicated across access assignment rows. | Segregated permissions into dedicated `permissions` table; linked via composite junction. | Zero partial key dependencies; composite keys fully functional. |
| **3NF** | Role descriptions and department strings duplicated across user records. | Bound user records to foreign keys referencing centralized `roles` table. | Zero transitive dependencies; 100% 3NF relational integrity achieved. |

Figure 5.2 illustrates the complete Entity-Relationship Diagram (ERD) modeled in Third Normal Form using Crow's Foot notation.

```mermaid
erDiagram
    USERS ||--o{ AUDIT_LOGS : generates
    USERS }|--|| ROLES : assigned
    USERS ||--o{ API_KEYS : owns
    ROLES ||--o{ ROLE_PERMISSIONS : contains
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : maps

    USERS {
        int user_id PK
        string email UK
        string password_hash
        string mfa_secret
        boolean mfa_enabled
        int role_id FK
        string clearance_level
        string full_name
        string department
        boolean is_active
        timestamp created_at
        timestamp updated_at
    }

    ROLES {
        int role_id PK
        string role_name UK
        string description
        int clearance_tier
    }

    PERMISSIONS {
        int permission_id PK
        string permission_name UK
        string description
    }

    ROLE_PERMISSIONS {
        int role_id PK,FK
        int permission_id PK,FK
    }

    AUDIT_LOGS {
        int log_id PK
        int user_id FK
        string event_type
        string action_description
        string ip_address
        string user_agent
        string severity
        timestamp created_at
    }

    API_KEYS {
        int key_id PK
        int user_id FK
        string key_hash UK
        string key_name
        string permissions_scope
        boolean is_active
        timestamp expires_at
        timestamp created_at
    }
```

**Figure 5.2: Entity-Relationship Diagram (ERD) in Third Normal Form (3NF)**

#### 5.2.3 Physical Data Dictionary
Tables 5.2 through 5.7 detail the comprehensive physical data dictionary defining all data types, constraints, default values, and operational descriptions across the MariaDB database.

**Table 5.2: Physical Data Dictionary: `users` Table**

| Column Name | Physical Data Type | Nullable | Key | Default Value | Engineering Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `user_id` | `INT(11)` | No | PK | `AUTO_INCREMENT` | Unique surrogate identifier for enterprise identity. |
| `first_name` | `VARCHAR(50)` | No | None | None | Employee legal given first name for audit and greeting. |
| `last_name` | `VARCHAR(50)` | No | None | None | Employee legal surname for formal identification. |
| `department` | `VARCHAR(100)` | No | None | `'General Operations'` | Enterprise functional department (e.g., SOC, Audit, Ops). |
| `job_title` | `VARCHAR(100)` | No | None | `'Staff Analyst'` | Organizational corporate job title. |
| `role` | `VARCHAR(50)` | No | None | `'Staff'` | Functional role descriptor (`Admin`, `Auditor`, `Staff`). |
| `security_clearance`| `VARCHAR(20)` | No | None | `'Tier 1'` | Hierarchical clearance tier classification (`Tier 1`, `Tier 2`, `Tier 3`). |
| `email` | `VARCHAR(100)` | No | UK | None | Corporate email address; serves as primary login credential. |
| `password_hash`| `VARCHAR(255)` | No | None | None | 60-character Bcrypt cryptographic hash string (cost 12). |
| `mfa_secret` | `VARCHAR(255)` | Yes | None | `NULL` | Base32-encoded 160-bit symmetric secret key for RFC 6238 TOTP. |
| `role_id` | `INT(11)` | Yes | FK | `NULL` | Foreign key referencing authorized role in `roles` table. |
| `is_active` | `TINYINT(1)` | Yes | None | `1` | Operational status flag; set to `0` during account suspension. |
| `created_at` | `TIMESTAMP` | No | None | `CURRENT_TIMESTAMP` | System record creation timestamp. |

**Table 5.3: Physical Data Dictionary: `roles` Table**

| Column Name | Physical Data Type | Nullable | Key | Default Value | Engineering Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `role_id` | `INT(11) UNSIGNED` | No | PK | `AUTO_INCREMENT` | Primary key identifier for organizational role. |
| `role_name` | `VARCHAR(32)` | No | UK | None | Unique role name (`admin`, `auditor`, `staff`). |
| `description` | `VARCHAR(255)` | Yes | None | `NULL` | Detailed description of role organizational responsibilities. |
| `clearance_tier`| `INT(2)` | No | None | `1` | Numerical clearance hierarchy ranking (`3`=Highest, `1`=Lowest). |

**Table 5.4: Physical Data Dictionary: `permissions` Table**

| Column Name | Physical Data Type | Nullable | Key | Default Value | Engineering Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `permission_id` | `INT(11) UNSIGNED` | No | PK | `AUTO_INCREMENT` | Primary key identifier for permission action. |
| `permission_name`| `VARCHAR(64)` | No | UK | None | Unique dot-notation permission string (e.g., `audit.view`). |
| `description` | `VARCHAR(255)` | Yes | None | `NULL` | Textual description of computational capability granted. |

**Table 5.5: Physical Data Dictionary: `role_permissions` Table**

| Column Name | Physical Data Type | Nullable | Key | Default Value | Engineering Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `role_id` | `INT(11) UNSIGNED` | No | PK, FK | None | Foreign key referencing `roles.role_id`. |
| `permission_id` | `INT(11) UNSIGNED` | No | PK, FK | None | Foreign key referencing `permissions.permission_id`. |

**Table 5.6: Physical Data Dictionary: `audit_logs` Table**

| Column Name | Physical Data Type | Nullable | Key | Default Value | Engineering Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `log_id` | `INT(11) UNSIGNED` | No | PK | `AUTO_INCREMENT` | Surrogate primary key for immutable audit entry. |
| `user_id` | `INT(11) UNSIGNED` | Yes | FK | `NULL` | Foreign key referencing acting user; null for unauthenticated events. |
| `event_type` | `VARCHAR(64)` | No | None | None | Standardized security event identifier (e.g., `AUTH_SUCCESS`). |
| `action_desc` | `TEXT` | No | None | None | Detailed textual description of identity event and context. |
| `ip_address` | `VARCHAR(45)` | No | None | None | Client IPv4 or IPv6 network address originating transaction. |
| `user_agent` | `VARCHAR(255)` | Yes | None | `NULL` | Browser or client application User-Agent header string. |
| `severity` | `ENUM(...)` | No | None | `'INFO'` | Risk severity level (`'INFO'`, `'WARNING'`, `'CRITICAL'`). |
| `created_at` | `TIMESTAMP` | No | None | `CURRENT_TIMESTAMP` | Precision timestamp recording exact moment of event. |

**Table 5.7: Physical Data Dictionary: `api_keys` Table**

| Column Name | Physical Data Type | Nullable | Key | Default Value | Engineering Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `key_id` | `INT(11) UNSIGNED` | No | PK | `AUTO_INCREMENT` | Surrogate primary key for provisioned API key. |
| `user_id` | `INT(11) UNSIGNED` | No | FK | None | Enterprise identity possessing ownership of API token. |
| `key_hash` | `CHAR(64)` | No | UK | None | SHA-256 cryptographic digest of plaintext API secret key. |
| `key_name` | `VARCHAR(64)` | No | None | None | Descriptive human-readable label for integration service. |
| `permissions_scope`| `VARCHAR(255)` | No | None | `'read'` | Scope string defining authorized API capabilities. |
| `is_active` | `TINYINT(1)` | No | None | `1` | Operational status flag for instant API token revocation. |
| `expires_at` | `DATETIME` | Yes | None | `NULL` | Hard expiration timestamp for automated key lifecycle management. |
| `created_at` | `TIMESTAMP` | No | None | `CURRENT_TIMESTAMP` | Generation timestamp. |

---

### 5.3 User Interface Architecture and Interaction Workflows

The user interface was engineered to provide high usability, zero cognitive ambiguity, and an authoritative cybersecurity posture utilizing TailwindCSS.

#### 5.3.1 Hardened Primary Authentication Portal (`index.php`)
The primary authentication gateway (Figure 5.3) presents an unadorned, hardened login card centered against a dark radial cybersecurity backdrop (`#0d1117`). In strict adherence to security sanitization guidelines:
- All static demonstration clues, test account shortcuts, and hardcoded email strings were completely excised.
- Form inputs feature balanced internal padding (`padding-left: 2.5rem`, `padding-right: 2.5rem`), cleanly embedding the leading lock icon and the trailing show/hide password visibility toggle without visual collision.
- The interface enforces generic error responses ("Invalid email address or password") to thwart username enumeration attacks.

```
+---------------------------------------------------------------+
|                      [ Shield Icon ]                          |
|                  Sign in to Enterprise IAM                    |
|             Enter your credentials to continue                |
|                                                               |
| EMAIL ADDRESS                                                 |
| [ @ | Enter your email                                      ] |
|                                                               |
| PASSWORD                                                      |
| [ * | Enter your password                             | (o) ] |
|                                                               |
| [                  Sign In ->                               ] |
|                                                               |
|         RFC 6238 TOTP STANDARD . ZERO-TRUST PROTECTED         |
+---------------------------------------------------------------+
```
**Figure 5.3: Hardened Primary Authentication Interface Wireframe Layout**

#### 5.3.2 Out-of-Band TOTP Verification HUD (`mfa_verify.php`)
Upon passing primary authentication, the user is intercepted by the secondary TOTP verification HUD (Figure 5.4).
- The interface displays the authenticated corporate identity badge (`john.njoroge@starnet.com`).
- The 6-digit input field is formatted with high-contrast, pure-white monospace typography (`style="color: #ffffff !important; font-family: 'Share Tech Mono', monospace; font-size: 1.75rem;"`) ensuring optimal legibility.
- An animated horizontal SVG countdown bar visually decrements the remaining seconds within the current 30-second rolling token window, providing immediate feedback on token freshness.

```
+---------------------------------------------------------------+
|                   [ Fingerprint HUD Icon ]                    |
|                    Two-Step Verification                      |
|    Enter the 6-digit passcode generated by authenticator app  |
|                                                               |
|             [ (user) john.njoroge@starnet.com ]               |
|                                                               |
|                     6-DIGIT SECURITY CODE                     |
|                   [   7  7  1  2  4  9   ]                    |
|                                                               |
| [===== 18s window remaining =====                ]            |
|                                                               |
| [                  Verify Identity                          ] |
|                                                               |
|                  <- Cancel and return to sign in              |
+---------------------------------------------------------------+
```
**Figure 5.4: Real-Time Out-of-Band TOTP Verification Interface Wireframe Layout**

#### 5.3.3 Enterprise Security Operations Dashboard (`dashboard.php`)
The administrative dashboard (Figure 5.5) delivers comprehensive situational awareness to authorized personnel:
- **Customized Dynamic Welcome HUD:** Renders upon fresh authentication, tailoring greetings with the user's verified name, corporate role, department, and clearance level.
- **Emergency Action Toolbar:** Prominently features the red "Emergency Lockdown" toggle button, enabling instant global threat containment.
- **Directory & Telemetry Tables:** Renders active identities, real-time AI Sentinel risk scores, and recent forensic audit records.

```
+---------------------------------------------------------------------------------------------------------+
| [Shield] Enterprise IAM  | [ Search users, roles, audit logs... (Ctrl+K) ] | [!] LOCKDOWN | (A) John Njoroge   |
+---------------------------------------------------------------------------------------------------------+
| [ Overview             ] | [ WELCOME HUD: John Njoroge | Role: Admin | Dept: SOC | Clearance: Tier 3 ]       |
| [ Authentication & MFA ] |------------------------------------------------------------------------------|
| [ Users & Directory    ] | TOTAL IDENTITIES: 3   | ACTIVE SESSIONS: 1   | RISK SCORE: 0/100 (NOMINAL)   |
| [ Roles & Permissions  ] |------------------------------------------------------------------------------|
| [ Access Policies      ] | USERS & DIRECTORY                                             [ + Add User ] |
| [ Audit Logs           ] | UID      ACCOUNT / IDENTITY              ROLE     CLEARANCE  MFA     STATUS      |
| [ Active Sessions      ] | UID-0001 john.njoroge@starnet.com (YOU) Admin    Tier 3     Valid   Active  [E] |
| [ System Settings      ] | UID-0005 Nderitupaul@starnet.com         Auditor  Tier 2     Valid   Active  [E] |
|                          | UID-0006 wambuijessica@starnet.com       Staff    Tier 1     Valid   Active  [E] |
|                          |------------------------------------------------------------------------------|
| [!] EMERGENCY LOCKDOWN   | RECENT AUDIT LOGS (Showing last 10 records)                [ Export Full Report ]|
| Active Clearance: Tier 3 | 2026-11-30 14:18:02 | AUTH_SUCCESS | TOTP verified for john.njoroge@starnet.com |
+---------------------------------------------------------------------------------------------------------+
```
**Figure 5.5: Enterprise Security Operations Dashboard Wireframe Layout**

---

### 5.4 Algorithmic and Mathematical Formulations

#### 5.4.1 RFC 6238 HMAC-SHA1 Dynamic Truncation Mathematical Derivation
The primary mathematical algorithm governing secondary identity verification in this project is the **Time-Based One-Time Password (TOTP)** algorithm, codified in RFC 6238. The mathematical generation and verification pipeline proceeds through seven deterministic steps:

1. **Temporal Step Calculation:**
   The current Unix epoch timestamp ($T_{\text{current}}$, measured in seconds elapsed since 00:00:00 UTC, January 1, 1970) is transformed into an integer temporal counter $T$:
   $$T = \left\lfloor \frac{T_{\text{current}} - T_0}{T_X} \right\rfloor$$
   where $T_0 = 0$ and $T_X = 30$ seconds.

2. **Binary Counter Representation:**
   The 64-bit integer $T$ is packed into an 8-byte big-endian binary byte string:
   $$\mathbf{C} = \text{pack}(\text{'N*', 0, } T)$$

3. **Base32 Secret Key Decoding:**
   The provisioned symmetric secret key $K$ (stored in Base32 alphabet `A-Z, 2-7`) is decoded into raw binary bytes:
   $$\mathbf{K}_{\text{raw}} = \text{Base32Decode}(K)$$

4. **Cryptographic HMAC-SHA1 Computation:**
   The Hash-Based Message Authentication Code (HMAC) is computed using the SHA-1 cryptographic hash function over the message $\mathbf{C}$ utilizing key $\mathbf{K}_{\text{raw}}$, producing a 20-byte (160-bit) hash digest:
   $$\mathbf{HS} = \text{HMAC-SHA1}(\mathbf{K}_{\text{raw}}, \mathbf{C}) = \{b_0, b_1, b_2, \dots, b_{19}\}$$

5. **Dynamic Truncation Offset Extraction:**
   The low-order 4 bits of the final byte ($b_{19}$) are extracted via a bitwise AND mask to determine a dynamic offset index $\text{Offset} \in [0, 15]$:
   $$\text{Offset} = b_{19} \ \& \ 0x0F$$

6. **Dynamic Binary Code (DBC) Extraction:**
   Four contiguous bytes starting from index $\text{Offset}$ are extracted. The most significant bit (MSB) of the first byte is masked with $0x7F$ to prevent sign-bit ambiguity, yielding a 31-bit unsigned integer $P$:
   $$P = ((b_{\text{Offset}} \ \& \ 0x7F) \ll 24) \ | \ ((b_{\text{Offset}+1} \ \& \ 0xFF) \ll 16) \ | \ ((b_{\text{Offset}+2} \ \& \ 0xFF) \ll 8) \ | \ (b_{\text{Offset}+3} \ \& \ 0xFF)$$

7. **Modulo Reduction and Zero-Padding:**
   The 31-bit integer $P$ is reduced modulo $10^6$ to produce the final 6-digit decimal passcode, left-padded with zeros if necessary:
   $$\text{TOTP} = \text{str\_pad}\left(P \pmod{10^6}, 6, \text{'0'}, \text{STR\_PAD\_LEFT}\right)$$

During verification (`mfa_helper.php`), the server computes this derivation across a sliding window of $\Delta T \in \{-1, 0, +1\}$ to accommodate up to $\pm 30$ seconds of clock drift between the client authenticator and the enterprise host server.

#### 5.4.2 Bcrypt Key Derivation and Salt Formulation
Primary credentials are protected using the **Bcrypt** adaptive key derivation function. Bcrypt utilizes a 128-bit cryptographically secure pseudorandom salt combined with the Eksblowfish (Expensive Key Schedule Blowfish) cipher:
$$\text{Hash} = \text{Bcrypt}(P_{\text{plain}}, \text{Salt}, \text{cost})$$
where $\text{cost} = 12$, mandating $2^{12} = 4,096$ key schedule iterations. Verification utilizes constant-time string comparison (`password_verify`) to prevent microarchitectural timing attacks.

#### 5.4.3 AI Sentinel Risk Scoring Heuristic Algorithm
The behavioral telemetry subsystem continuously calculates a composite risk score $S \in [0, 100]$:
$$S = \min\left(100, \sum_{i=1}^4 w_i \cdot x_i\right)$$
where the weighting coefficients and risk indicators are formally defined as:
- $w_1 = 20$: Weight for failed authentication attempts within the last 15 minutes ($x_1 = \min(5, N_{\text{failed}})$).
- $w_2 = 25$: Weight for anomalous off-hours access ($x_2 = 1$ if login time $\in [22:00, 05:00]$, else $0$).
- $w_3 = 30$: Weight for unverified IP address velocity ($x_3 = 1$ if client subnet deviates from historical profile, else $0$).
- $w_4 = 35$: Weight for privilege clearance escalation attempts ($x_4 = 1$ if low-tier account invokes high-tier resource, else $0$).

When $S \ge 75$, the account is automatically quarantined and an immediate administrative alert is dispatched to the SOC.

#### 5.4.4 Emergency System Lockdown State Transition Logic
The Emergency Lockdown controller operates as a deterministic finite state machine (FSM), diagrammed in Figure 5.6.

```mermaid
stateDiagram-v2
    [*] --> NORMAL_OPERATIONS : System Boot / Initial State

    NORMAL_OPERATIONS --> LOCKDOWN_PENDING : Admin Clicks Emergency Lockdown
    LOCKDOWN_PENDING --> NORMAL_OPERATIONS : Admin Cancels Action
    
    LOCKDOWN_PENDING --> LOCKDOWN_ACTIVE : Admin Confirms Execution
    note right of LOCKDOWN_ACTIVE
        1. Atomic DB update: lockdown_active = 1
        2. Invalidate non-admin active sessions
        3. Reject all Tier 1 and Tier 2 logins
        4. Render Red Alert HUD enterprise-wide
    end note

    LOCKDOWN_ACTIVE --> LOCKDOWN_RELEASE_PENDING : Admin Clicks Lift Lockdown
    LOCKDOWN_RELEASE_PENDING --> LOCKDOWN_ACTIVE : Admin Aborts Release
    LOCKDOWN_RELEASE_PENDING --> NORMAL_OPERATIONS : Admin Confirms Lift
    note left of NORMAL_OPERATIONS
        1. Atomic DB update: lockdown_active = 0
        2. Restore normal login availability
        3. Log Incident Resolution in audit_logs
    end note
```

**Figure 5.6: Emergency System Lockdown State Transition Diagram**
"""
