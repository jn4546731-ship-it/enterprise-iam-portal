# -*- coding: utf-8 -*-
"""
Chapter 4: System Analysis and Requirement Modeling Generator
Mount Kenya University - BBIT Project Documentation
Written in past tense according to MKU Guidelines
"""

def get_chapter_4_markdown():
    return """---
<div style="page-break-after: always;"></div>

# CHAPTER 4: SYSTEM ANALYSIS AND REQUIREMENT MODELING

### 4.1 Legacy Authentication System Analysis and Weaknesses

Prior to the commissioning of this engineering project, Starnet Technologies operated a legacy corporate intranet portal that served as the primary authentication gate for all internal applications. Meticulous architectural deconstruction of this legacy system revealed critical functional, structural, and cryptographic flaws that violated contemporary cybersecurity standards:

1. **Unmitigated Single-Factor Authentication (SFA):** The legacy portal relied exclusively on a static username and password combination. In the event an employee fell victim to credential harvesting or phishing, an unauthorized actor immediately obtained unrestricted access to internal enterprise resources without encountering secondary resistance.
2. **Absence of Real-Time Threat Context:** The legacy authentication handler evaluated submissions purely as binary inputs. It lacked the capacity to inspect telemetry context, such as rapid consecutive login failures, uncharacteristic access hours, or network IP anomalies.
3. **Monolithic, Unchecked Access Privileges:** Once a user successfully authenticated, the legacy application granted broad access permissions based on static, unsegmented database flags. There was no dynamic verification of clearance tiers or the Principle of Least Privilege.
4. **Lack of Centralized Emergency Containment:** In the event of a suspected credential breach or active insider threat, administrators had no automated mechanism to revoke active sessions. An adversary possessing an active cookie could continue lateral movement until the session naturally expired hours later.

Figure 4.1 illustrates the architectural and logical failure points inherent within Starnet Technologies' legacy authentication workflow.

```mermaid
flowchart TD
    Start([User Initiates Login]) --> InputCreds[Enter Username & Password]
    InputCreds --> PlaintextTrans[Transmission over Unhardened Channel]
    PlaintextTrans --> QueryLegacyDB[(Query Legacy Database)]
    QueryLegacyDB --> CheckPass{Password Matches?}
    CheckPass -- No --> FailAuth[Display Generic Error<br>No Anomaly Tracking]
    FailAuth --> EndFail([Access Denied])
    CheckPass -- Yes --> GrantBroadSession[Grant Monolithic Broad Session]
    GrantBroadSession --> UnmonitoredAccess[Unmonitored Enterprise Access<br>Zero Continuous Verification]
    UnmonitoredAccess --> LateralMove{Adversary Exploitation?}
    LateralMove -- Yes --> DataExfil[Unrestricted Lateral Movement & Data Exfiltration<br>No Rapid Lockdown Mechanism]
    LateralMove -- No --> NormalOp([Standard Operation])
```

**Figure 4.1: Flowchart of Legacy Authentication Deficiencies at Starnet Technologies**

---

### 4.2 System Requirements Modeling

To establish an immutable foundation for software engineering and empirical verification, formal requirements modeling was conducted, categorizing specifications into Functional Requirements (FR) and Non-Functional Requirements (NFR).

#### 4.2.1 Functional Requirements Specifications
Functional requirements define the specific operational behaviors, computational logic, and administrative capabilities engineered into the Enterprise Zero-Trust IAM Portal. Table 4.1 delineates the twelve primary functional requirements (FR-01 to FR-12) alongside their priority classification and operational descriptions.

**Table 4.1: Functional Requirements Traceability Matrix**

| Requirement ID | Requirement Classification | Operational Description and Acceptance Criteria | Architectural Priority |
| :--- | :--- | :--- | :---: |
| **FR-01** | Primary Authentication | The system must validate user credentials against stored Bcrypt password hashes (cost factor 12) via parameterized queries, rejecting unauthenticated traffic. | Mandatory (P1) |
| **FR-02** | TOTP MFA Challenge Intercept | Upon successful primary credential validation, the system must immediately redirect the user to an intermediate verification gate requiring a 6-digit RFC 6238 TOTP code before granting session tokens. | Mandatory (P1) |
| **FR-03** | Dynamic RBAC Enforcement | The system must enforce dynamic Role-Based Access Control, strictly restricting interface navigation and API invocation based on assigned roles (Admin, Auditor, Staff). | Mandatory (P1) |
| **FR-04** | Clearance Tier Validation | The system must validate hierarchical clearance tiers (Tier 3: Executive/Admin, Tier 2: Auditor, Tier 1: Staff), preventing unauthorized horizontal and vertical privilege escalation. | Mandatory (P1) |
| **FR-05** | Behavioral Anomaly Telemetry | The "AI Sentinel" module must continuously compute a dynamic risk score ($S \in [0, 100]$) based on failed login frequency, temporal access variance, IP velocity, and clearance tier deviations. | Mandatory (P1) |
| **FR-06** | Emergency System Lockdown | The system must provide a stateful administrative emergency toggle that instantaneously freezes all non-essential user accounts and revokes active sessions enterprise-wide within 2.0 seconds. | Mandatory (P1) |
| **FR-07** | Active Session Monitoring | The administrative dashboard must provide real-time visualization of all active authenticated sessions with the capability for targeted administrative session revocation. | High (P2) |
| **FR-08** | Immutable Forensic Audit Logging | All identity events (logins, MFA challenges, permission changes, lockdown toggles) must be recorded in a tamper-evident relational `audit_logs` table with timestamps, IP addresses, and user-agent strings. | Mandatory (P1) |
| **FR-09** | Identity Directory Management | Authorized administrators must possess capabilities to provision new enterprise identities, modify role assignments, toggle account status (Active/Suspended), and reset MFA secrets. | Mandatory (P1) |
| **FR-10** | Cryptographic API Key Management | The system must generate, display, and revoke SHA-256 hashed API tokens with specific permission scopes for automated system-to-system service integrations. | High (P2) |
| **FR-11** | Dynamic User Welcome HUD | Upon authenticated dashboard entry, the system must render a customized welcome HUD displaying the user's verified name, organizational role, department, and clearance level. | Medium (P3) |
| **FR-12** | Automated Inactivity Invalidation | The system must invalidate active user sessions and destroy session identifiers following fifteen (15) minutes of continuous user inactivity. | High (P2) |

#### 4.2.2 Non-Functional Requirements Specifications
Non-functional requirements specify the architectural qualities, security constraints, performance metrics, and compliance standards governing the system. Table 4.2 details these specifications.

**Table 4.2: Non-Functional Requirements Specifications**

| Requirement ID | Quality Attribute | Technical Specification and Quantitative Metric | Verification Method |
| :--- | :--- | :--- | :--- |
| **NFR-01** | Security & Cryptography | All communication must enforce TLS 1.3 encryption. Passwords must be hashed using Bcrypt (cost 12). TOTP secrets must be stored with Base32 encoding. Zero plain-text credentials stored. | Static code analysis & OpenSSL TLS cipher audit. |
| **NFR-02** | Transaction Latency | Authentication transactions, including Bcrypt derivation and TOTP HMAC computation, must complete within a total round-trip latency of less than 120 milliseconds. | Programmatic microsecond benchmarking harness. |
| **NFR-03** | System Availability | The on-premise portal must maintain 99.95% operational availability across internal enterprise business hours, supported by automated error recovery. | Host server uptime monitoring daemons. |
| **NFR-04** | Usability & Human Factors | User interfaces must adhere to a high-contrast dark cybersecurity aesthetic, providing clear input validation states, real-time TOTP countdown bars, and accessible typography. | User Acceptance Testing (UAT) heuristic evaluation. |
| **NFR-05** | Maintainability & Modularity | The codebase must adhere to strict modular separation: database abstraction (`db.php`), MFA math (`mfa_helper.php`), and behavioral AI logic (`ai_sentinel.php`). | Code maintainability index and peer review. |
| **NFR-06** | Portability & Open Standards | The system must operate seamlessly on open standard platforms (Apache, MariaDB, PHP) without reliance on proprietary vendor runtimes or external cloud dependencies. | Multi-environment deployment validation. |
| **NFR-07** | Scalability | The database and session handlers must comfortably support concurrent directory queries and access telemetry for up to 500 active enterprise identities with zero latency degradation. | Automated concurrent load simulation scripts. |
| **NFR-08** | Regulatory Compliance | The portal must satisfy all technical safeguard requirements codified within the Kenya Data Protection Act (2019) and NIST SP 800-207 Zero-Trust specifications. | Formal compliance gap audit matrix. |

---

### 4.3 Use Case Modeling

#### 4.3.1 Detailed Use Case Specifications
To capture the dynamic interactions between actors and the system, four representative use cases were formally specified.

**Table 4.3: Use Case Specification: UC-01 Multi-Factor Authentication**
- **Use Case ID:** UC-01
- **Use Case Name:** Multi-Factor Authentication & Verification
- **Primary Actor:** Enterprise Employee (Admin, Auditor, Staff)
- **Pre-Conditions:** User account is provisioned, active, and enrolled with an RFC 6238 mobile authenticator app.
- **Post-Conditions:** User receives an authenticated, role-bound session cookie and is redirected to the authorized dashboard.
- **Main Success Scenario:**
  1. User navigates to `https://iam.secure-defense.internal/`.
  2. User inputs corporate email address and password into the primary authentication portal.
  3. System validates input against stored Bcrypt hash; primary verification succeeds.
  4. System intercepts request and redirects user to `mfa_verify.php`, rendering an out-of-band TOTP prompt.
  5. User opens mobile authenticator application and inputs the 6-digit rolling passcode.
  6. System computes HMAC-SHA1 dynamic truncation across current, previous, and next 30s epochs.
  7. Passcode matches; system updates session state to fully verified, logs successful authentication in `audit_logs`, and redirects to `dashboard.php`.
- **Extensions / Exception Flows:**
  - *3a. Invalid Password:* System increments failed attempt counter, records audit event, displays generic error message.
  - *6a. Invalid TOTP Code:* System logs failed MFA challenge, increments AI Sentinel anomaly risk score, re-prompts user.
  - *6b. System in Lockdown:* System displays emergency lockdown suspension notice; session is immediately terminated.

**Table 4.4: Use Case Specification: UC-02 Dynamic RBAC Authorization**
- **Use Case ID:** UC-02
- **Use Case Name:** Dynamic RBAC Authorization and Directory Inspection
- **Primary Actor:** Authorized Administrator / Compliance Auditor
- **Pre-Conditions:** Actor possesses an active, fully MFA-verified session.
- **Post-Conditions:** System renders role-specific dashboard views strictly aligned with clearance tier permissions.
- **Main Success Scenario:**
  1. Authenticated user requests a protected administrative resource (e.g., User Directory, API Key Provisioning).
  2. Policy Enforcement Point (PEP) intercepts request and extracts role claim (`$_SESSION['role']`).
  3. Policy Decision Point (PDP) queries role-permission mapping.
  4. If user role possesses necessary permissions (e.g., Admin), requested resource is rendered.
  5. If user is an Auditor, read-only audit views are rendered while user mutation controls are hidden and blocked.
- **Extensions / Exception Flows:**
  - *3a. Unauthorized Access Attempt:* If Staff role attempts to access `api_management.php` or administrative APIs, system issues HTTP 403 Forbidden, logs security violation in `audit_logs`, and penalizes user risk score via AI Sentinel.

**Table 4.5: Use Case Specification: UC-03 Emergency System Lockdown**
- **Use Case ID:** UC-03
- **Use Case Name:** Emergency System Lockdown Activation & Deactivation
- **Primary Actor:** System Administrator (Tier 3 Clearance)
- **Pre-Conditions:** Administrator is authenticated with verified Tier 3 credentials.
- **Post-Conditions:** Enterprise portal transitions into Lockdown state; non-admin sessions are revoked; emergency banner displays.
- **Main Success Scenario:**
  1. Administrator detects active credential compromise or security breach via AI Sentinel telemetry.
  2. Administrator clicks the "Emergency Lockdown" button on the administrative action toolbar.
  3. System requests explicit administrative confirmation.
  4. Administrator confirms; system executes atomic database transaction updating system state to `lockdown = 1`.
  5. System immediately terminates all active sessions belonging to Auditor and Staff accounts.
  6. Login portal and active sessions display persistent red alert HUD informing users of administrative freeze.
  7. Threat is contained; Administrator clicks "Lift Lockdown", restoring normal enterprise access.
- **Extensions / Exception Flows:**
  - *1a. Non-Admin Invocation:* System rejects invocation, logs critical privilege violation, alerts SOC.

**Table 4.6: Use Case Specification: UC-04 Forensic Audit Inspection**
- **Use Case ID:** UC-04
- **Use Case Name:** Forensic Audit Log Inspection and Report Export
- **Primary Actor:** Compliance Auditor / System Administrator
- **Pre-Conditions:** Auditor possesses an active, MFA-verified Tier 2 or Tier 3 session.
- **Post-Conditions:** Filtered forensic logs are rendered or exported as structured security reports.
- **Main Success Scenario:**
  1. Auditor navigates to the Audit Logs module (`audit_report.php`).
  2. System queries `audit_logs` table, joining with `users` and `roles`.
  3. System renders paginated, color-coded tabular view of security events (Logins, MFA failures, Privilege Changes).
  4. Auditor applies dynamic filters (by date range, event severity, or target user UID).
  5. Auditor clicks "Export Full Report"; system streams sanitized CSV/PDF export.

#### 4.3.2 System Use Case Diagram
Figure 4.2 presents the comprehensive System Use Case Diagram, illustrating the interactions between system actors (Administrator, Auditor, Staff, and External Adversary) and core use case components.

```mermaid
flowchart LR
    subgraph Actors
        Admin((System Administrator<br>Tier 3))
        Auditor((Compliance Auditor<br>Tier 2))
        Staff((Operational Staff<br>Tier 1))
        Threat((Malicious Adversary /<br>Threat Actor))
    end

    subgraph IAM_Portal["Enterprise Zero-Trust IAM Portal"]
        UC1[UC-01: Authenticate via Primary Password]
        UC2[UC-02: Complete RFC 6238 TOTP MFA Challenge]
        UC3[UC-03: Access Dashboard & Customized Welcome HUD]
        UC4[UC-04: Manage User Directory & Clearances]
        UC5[UC-05: Provision & Revoke API Keys]
        UC6[UC-06: Inspect Forensic Audit Logs]
        UC7[UC-07: Trigger Emergency System Lockdown]
        UC8[UC-08: Continuous Behavioral Anomaly Scoring]
        UC9[UC-09: Block Lateral Movement & Brute-Force]
    end

    Staff --> UC1
    Auditor --> UC1
    Admin --> UC1

    UC1 -.->|<<include>>| UC2
    UC2 -.->|<<include>>| UC3

    Staff --> UC3
    Auditor --> UC3
    Auditor --> UC6
    Admin --> UC3
    Admin --> UC4
    Admin --> UC5
    Admin --> UC6
    Admin --> UC7

    UC3 -.->|<<include>>| UC8

    Threat -.->|Attempts Exploitation| UC1
    UC8 -.->|<<extend>>| UC9
    Threat -.->|Intercepted By| UC9
```

**Figure 4.2: Complete System Use Case Diagram**

---

### 4.4 Data Flow Modeling

#### 4.4.1 Context Diagram (DFD Level 0)
The Context Diagram (Figure 4.3) establishes the global external boundaries of the Zero-Trust IAM Portal, depicting inputs and outputs exchanged between external entities (Enterprise Users, Authenticator Applications, Host System) and the centralized IAM system.

```mermaid
flowchart TD
    User["Enterprise Employee / Administrator"]
    AuthApp["Mobile Authenticator App (RFC 6238)"]
    AdminSys["Administrative Monitoring Terminal"]
    IAM["Enterprise Zero-Trust IAM Portal<br>(iam.secure-defense.internal)"]

    User -->|"1. User Credentials (Email, Password)"| IAM
    IAM -->|"2. MFA Intercept Challenge Prompt"| User
    AuthApp -->|"3. 6-Digit Time-Based Passcode (TOTP)"| User
    User -->|"4. Submit TOTP Passcode"| IAM
    IAM -->|"5. Authenticated Session Token & Role HUD"| User

    AdminSys -->|"6. Emergency Lockdown Command / Directory Updates"| IAM
    IAM -->|"7. Real-Time Telemetry, Audit Logs & System Alerts"| AdminSys
```

**Figure 4.3: Context Diagram (DFD Level 0) of the Enterprise IAM Portal**

#### 4.4.2 Detailed Data Flow Diagram (DFD Level 1)
The Level 1 Data Flow Diagram (Figure 4.4) decomposes the monolithic IAM portal into its six core operational sub-processes, mapping data flows to persistent relational data stores (`users`, `roles`, `audit_logs`, `session_state`).

```mermaid
flowchart TD
    User([Enterprise User])
    Admin([System Administrator])

    subgraph DataStores["Relational Database Stores (MariaDB)"]
        D1[(D1: Users Store)]
        D2[(D2: Roles & Permissions Store)]
        D3[(D3: Audit Logs Store)]
        D4[(D4: Active Session Store)]
    end

    User -->|Email & Password| P1["1.0 Primary Bcrypt Authentication"]
    P1 -->|Fetch Hash| D1
    P1 -->|Log Login Attempt| D3

    P1 -->|Valid Hash: Issue Pending MFA Token| P2["2.0 Out-of-Band TOTP Verification"]
    User -->|Input 6-Digit TOTP| P2
    P2 -->|Fetch MFA Secret| D1
    P2 -->|Log MFA Result| D3

    P2 -->|Passcode Verified| P3["3.0 Dynamic RBAC Enforcement"]
    P3 -->|Query Role & Permissions| D2
    P3 -->|Store Active Session| D4
    P3 -->|Render Authorized Dashboard| User

    User -->|Access Telemetry: IP, Time, Action| P4["4.0 AI Sentinel Behavioral Telemetry"]
    P4 -->|Calculate Risk Score| D3
    P4 -->|Risk Exceeds Threshold| P5["5.0 Emergency Lockdown & Revocation"]

    Admin -->|Trigger Lockdown Toggle| P5
    P5 -->|Update System Lockdown State| D1
    P5 -->|Purge Non-Admin Sessions| D4
    P5 -->|Log Critical Lockdown Event| D3

    D3 -->|Stream Forensic Logs| P6["6.0 Forensic Audit Reporting"]
    P6 -->|Render Audit Views & Reports| Admin
```

**Figure 4.4: Detailed Data Flow Diagram (DFD Level 1)**

---

### 4.5 Process and Dynamic Behavioral Modeling

#### 4.5.1 Authentication and MFA Intercept Activity Flow
Figure 4.5 illustrates the sequential activity flow executed during an authentication transaction, detailing decision gates, Bcrypt verification, TOTP window validation, session creation, and error branches.

```mermaid
flowchart TD
    Start([User Requests Login Page]) --> LoadPage[Render Hardened Index Form]
    LoadPage --> SubmitForm[User Submits Email and Password]
    SubmitForm --> ParamQuery[Execute Parameterized SQL Query]
    ParamQuery --> UserExists{User Exists in Directory?}
    
    UserExists -- No --> LogFail1[Log Failed Attempt in audit_logs]
    LogFail1 --> GenericErr[Display Generic Authentication Failure]
    GenericErr --> EndFail([Halt Transaction])

    UserExists -- Yes --> CheckLock{System in Lockdown?}
    CheckLock -- Yes & Non-Admin --> ShowLock[Display Emergency Lockdown Notice]
    ShowLock --> EndFail

    CheckLock -- No or Admin --> VerifyBcrypt{Bcrypt Hash Verifies?}
    VerifyBcrypt -- No --> IncFail[Increment AI Sentinel Failed Attempts]
    IncFail --> LogFail2[Log Failed Password in audit_logs]
    LogFail2 --> GenericErr

    VerifyBcrypt -- Yes --> SetPending[Set $_SESSION['pending_user_id']]
    SetPending --> CheckMFAActive{User Has MFA Secret?}
    
    CheckMFAActive -- No --> PromptEnroll[Redirect to setup_mfa.php]
    CheckMFAActive -- Yes --> RedirectMFA[Redirect to mfa_verify.php]

    RedirectMFA --> InputTOTP[User Submits 6-Digit Code]
    InputTOTP --> DecodeBase32[Decode Base32 Secret Key]
    DecodeBase32 --> CalcHMAC[Compute HMAC-SHA1 across T-1, T, T+1]
    CalcHMAC --> TOTPMatch{Passcode Matches Token?}

    TOTPMatch -- No --> LogMFAFail[Log MFA Failure in audit_logs]
    LogMFAFail --> IncRisk[Increment AI Sentinel Risk Score]
    IncRisk --> PromptRetry[Display Code Verification Error]
    PromptRetry --> RedirectMFA

    TOTPMatch -- Yes --> ClearPending[Unset $_SESSION['pending_user_id']]
    ClearPending --> GrantSession[Provision Verified Session & Role Claims]
    GrantSession --> SetFreshLogin[Set $_SESSION['fresh_login'] = true]
    SetFreshLogin --> LogSuccess[Log Successful MFA Auth in audit_logs]
    LogSuccess --> RedirectDash[Redirect to dashboard.php]
    RedirectDash --> EndSuccess([Session Active])
```

**Figure 4.5: Activity Diagram for Zero-Trust Authentication and MFA Intercept**

#### 4.5.2 Emergency Lockdown and Session Revocation Sequence Flow
Figure 4.6 details the sequence of operational messages exchanged between the Administrator, the Web Application Controller, the MariaDB Database, the Session Store, and Connected Enterprise Users during an Emergency Lockdown event.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as System Administrator (Tier 3)
    participant Ctrl as Dashboard / Lockdown Controller
    participant DB as MariaDB Enterprise Store
    participant Sess as Active Session Handler
    actor Staff as Connected Staff (Tier 1)

    Note over Admin,Ctrl: Incident Detected: Active Credential Compromise
    Admin->>Ctrl: Click Emergency Lockdown Button
    Ctrl->>Admin: Prompt Confirmation Dialog
    Admin->>Ctrl: Confirm Lockdown Execution
    Ctrl->>DB: UPDATE system_settings SET lockdown_active = 1
    DB-->>Ctrl: Transaction Committed (1 Row Affected)
    Ctrl->>DB: INSERT INTO audit_logs (event: 'EMERGENCY_LOCKDOWN_TRIGGERED')
    Ctrl->>Sess: Invalidate Non-Admin Session Identifiers
    Ctrl-->>Admin: Render Active Lockdown Alert HUD

    Note over Staff,Ctrl: Staff Navigates or Refreshes Page
    Staff->>Ctrl: GET /dashboard.php (Protected Resource)
    Ctrl->>DB: SELECT lockdown_active FROM system_settings
    DB-->>Ctrl: lockdown_active = 1
    Ctrl->>Ctrl: Verify User Clearance (User == Tier 1)
    Ctrl->>Sess: Destroy $_SESSION (session_destroy())
    Ctrl-->>Staff: Redirect to index.php?error=lockdown_active
    Note over Staff: Access Denied: Immediate Enterprise Containment Achieved
```

**Figure 4.6: Sequence Diagram for Emergency Lockdown and Global Session Eviction**
"""
