# ENTERPRISE ZERO-TRUST IDENTITY AND ACCESS MANAGEMENT (IAM) PORTAL
## Mount Kenya University - Department of Enterprise Computing & Information Technology
### Bachelor of Business Information Technology (BBIT) - Final Project Oral Defense Presentation

**Candidate:** John Njoroge TJ (Reg: BBIT/2022/49281)  
**Supervisor:** Dr. P. K. Mwangi, Ph.D.  
**Case Enterprise:** Starnet Technologies  
**Date:** November 2026  
**Presentation Timing:** 10–15 Minutes  

---

## SLIDE 1: TITLE & PROJECT IDENTITY
- **Topic:** Enterprise Zero-Trust Identity and Access Management (IAM) Portal with Multi-Factor Authentication, Behavioral Anomaly Telemetry, and Hardened Infrastructure.
- **Candidate:** John Njoroge TJ | Registration: BBIT/2022/49281
- **Faculty:** School of Computing and Informatics, Department of Enterprise Computing / IT.
- **Academic Supervisor:** Dr. P. K. Mwangi, Ph.D.
- **Target Enterprise:** Starnet Technologies (Regional IT and Infrastructure Provider).

> **Speaker Notes (1.0 Min):**  
> *"Good morning respected panelists, departmental coordinators, and faculty. My name is John Njoroge TJ, presenting my final year BBIT project titled 'Enterprise Zero-Trust Identity and Access Management Portal with Multi-Factor Authentication, Behavioral Anomaly Telemetry, and Hardened Infrastructure'. This project was engineered specifically to solve critical identity vulnerabilities and insider threat vectors at Starnet Technologies, guided by Dr. P. K. Mwangi."*

---

## SLIDE 2: THE PROBLEM STATEMENT
- **The Core Vulnerability:** Starnet Technologies relied on legacy perimeter-based ("castle-and-moat") security with unmitigated single-factor static passwords.
- **Credential Stuffing & Harvesting:** Over 82.9% of surveyed staff exhibited password reuse, exposing enterprise assets upon any external leak.
- **Passive Gatekeeping:** Legacy login systems lacked real-time context awareness; off-hours logins and rapid brute-force attempts went completely unflagged.
- **Monolithic Authorization:** Coarse permissions allowed excessive access, creating severe lateral movement risks.
- **Zero Instant Containment:** Suspected credential breaches required 15 to 45 minutes of manual database interventions, resulting in unacceptable threat actor dwell time.
- **Statutory Risk:** Non-compliance with the Kenya Data Protection Act of 2019 technical safeguard mandates.

> **Speaker Notes (1.5 Min):**  
> *"Traditional perimeter defenses are broken. Once an edge firewall is breached, attackers have free rein. At Starnet Technologies, single-factor logins left the enterprise wide open to credential stuffing. Furthermore, access control was monolithic, and if an account was compromised, administrators had no emergency kill-switch to evict the adversary in real time. We had to shift to an assumed-breach Zero-Trust posture."*

---

## SLIDE 3: PROJECT OBJECTIVES (SMART)
- **General Objective:** To design, build, harden, and empirically validate an enterprise Zero-Trust IAM Portal integrating multi-factor authentication, dynamic RBAC, behavioral telemetry, and emergency lockdown within an air-gapped intranet.
- **Specific Objectives:**
  1. **MFA Engine:** Implement an out-of-band RFC 6238 TOTP verification gateway utilizing HMAC-SHA1 dynamic truncation across 30-second windows.
  2. **Dynamic RBAC:** Construct a multi-tier role authorization matrix enforcing Least Privilege across Admin (Tier 3), Auditor (Tier 2), and Staff (Tier 1).
  3. **AI Sentinel Telemetry:** Engineer a behavioral anomaly telemetry engine to compute real-time risk scores based on failure velocity, off-hours access, and clearance deviations.
  4. **Emergency Lockdown:** Implement an instantaneous global containment controller to freeze non-essential accounts and evict active sessions in $< 2.0$ seconds.
  5. **Infrastructure Hardening:** Enforce TLS 1.3, internal domain isolation (`iam.secure-defense.internal`), HSTS, and a least-privilege MariaDB service account (`iam_db_user`).
  6. **Empirical Verification:** Validate cryptographic performance and security posture via an automated 7-point verification suite.

> **Speaker Notes (1.5 Min):**  
> *"To address this, we defined six measurable engineering objectives: First, an algorithmic RFC 6238 TOTP engine independent of external cloud aggregators; Second, granular 3-tier RBAC; Third, our AI Sentinel risk scoring engine; Fourth, an Emergency Lockdown switch; Fifth, complete transport and database hardening; and Sixth, programmatic verification via an automated test suite."*

---

## SLIDE 4: METHODOLOGY (RAPID APPLICATION DEVELOPMENT)
- **Framework:** Rapid Application Development (RAD) Lifecycle.
- **Phase 1: Requirements Planning:**
  - Stakeholder interviews with CISO John Njoroge, SOC leads, and Compliance Auditors.
  - Survey administered to 35 operational personnel (82.9% password reuse, 91.4% mobile authenticator familiarity).
- **Phase 2: User Design (Prototyping):**
  - UML 2.5 modeling (Use Cases, Activity, Sequence Diagrams).
  - Gane-Sarson Data Flow Diagrams (DFD Level 0 and Level 1).
  - Database Normalization: Unnormalized Form $	o$ 1NF $	o$ 2NF $	o$ Third Normal Form (3NF).
- **Phase 3: Construction & Hardening:**
  - Full modular backend in PHP 8.2 with PDO prepared statements.
  - MariaDB 10.4 relational DBMS + Apache 2.4 mod_ssl TLS 1.3.
- **Phase 4: Cutover & Verification:**
  - Automated 7-point verification suite, OWASP penetration testing, and Phased implementation strategy.

> **Speaker Notes (1.5 Min):**  
> *"We selected the RAD methodology over Waterfall and Scrum because security engineering requires rapid cryptographic prototyping and iterative stakeholder validation. We gathered empirical data directly from Starnet's SOC team, normalized the database to Third Normal Form, and constructed the solution in modular tiers."*

---

## SLIDE 5: SYSTEM ARCHITECTURE & ZERO-TRUST DEFENSE RINGS
- **Ring 4 (Presentation & Containment):** Hardened Login Portal, TOTP Verification HUD, Executive Security Dashboard, Emergency Lockdown Controller.
- **Ring 3 (Policy & Telemetry):** Dynamic RBAC Engine, Clearance Tier Validator, AI Sentinel Behavioral Telemetry Engine.
- **Ring 2 (Cryptographic Identity):** Bcrypt key derivation ($2^{12}$ work factor cost), RFC 6238 TOTP mathematical engine, `HttpOnly / Secure / SameSite=Strict` sessions.
- **Ring 1 (Transport & Domain Isolation):** TLS 1.3 cryptographic cipher suites, dedicated internal FQDN (`iam.secure-defense.internal`), HSTS + 301 cleartext redirect.
- **Ring 0 (Persistence & Host Hardening):** MariaDB InnoDB Engine, dedicated `iam_db_user` service account (restricted `SELECT, INSERT, UPDATE`), remote root disabled.

> **Speaker Notes (2.0 Min):**  
> *"The system is architected across five concentric Zero-Trust defense rings. Even if an attacker gains physical network access, Ring 1 forces TLS 1.3. If credentials are stolen, Ring 2 intercepts them with out-of-band TOTP. If an account acts suspiciously, Ring 3's AI Sentinel elevates the risk score. And if a breach is declared, Ring 4's Emergency Lockdown terminates all non-admin sessions instantly."*

---

## SLIDE 6: CORE SYSTEM FEATURES & CRUD DEMONSTRATION
- **Full CRUD Capabilities:**
  - **Create:** Provision new identities (`+ Add User` Modal), generate 160-bit API tokens, create Base32 MFA secrets.
  - **Read:** User Directory table, Active Sessions table, Real-Time Risk HUD, Immutable Audit Trail explorer.
  - **Update:** Edit user role assignments, promote/demote clearance tiers, toggle account status (Active/Suspended), toggle Emergency Lockdown.
  - **Delete:** De-provision user identities from database, revoke cryptographic API keys, terminate active sessions.
- **Enterprise Reporting:**
  - Real-time Executive Security Dashboard with visual telemetry counters.
  - Native Audit CSV Export (`dashboard.php?export=csv`) for compliance forensics.
  - Filterable, printable audit logs with date and severity filtering (`audit_report.php`).

> **Speaker Notes (2.0 Min):**  
> *"Our system fully satisfies the University's CRUD and reporting criteria. Administrators can create identities and API keys, read comprehensive audit telemetry and active sessions, update RBAC roles and security clearances dynamically, and delete or suspend accounts. For compliance reporting, the portal exports structured CSV reports and provides a full audit explorer."*

---

## SLIDE 7: ALGORITHMIC & CRYPTOGRAPHIC HIGHLIGHTS
- **RFC 6238 TOTP Engine (`mfa_helper.php`):**
  - Dynamic Time Counter: $T = \lfloor (T_{	ext{current}} - T_0) / 30 floor$.
  - Pure PHP Base32 decoding of symmetric secret $K$.
  - HMAC-SHA1 20-byte hash computation $	o$ Dynamic 4-bit truncation offset ($HS[19] \ \& \ 0x0F$).
  - Modulo $10^6$ masking yielding 6-digit decimal code.
  - Sliding verification window of $\pm 30$ seconds ($\Delta T \in \{-1, 0, +1\}$) for clock drift tolerance.
- **Bcrypt Password Security:**
  - Work factor cost 12 ($2^{12} = 4,096$ iterations) with 128-bit CSPRNG salt.
  - Resistant to ASIC/GPU dictionary cracking ($pprox 250	ext{ms}$ computational friction).
- **AI Sentinel Risk Scoring Heuristic:**
  - $S = \min(100, 20 	imes N_{	ext{fail}} + 25 	imes 	ext{OffHours} + 30 	imes 	ext{IPVelocity} + 35 	imes 	ext{ClearanceMismatch})$.
  - Scores $\ge 75$ trigger automatic account quarantine and SOC alert.

> **Speaker Notes (2.0 Min):**  
> *"Unlike commercial solutions that rely on black-box cloud APIs, our TOTP engine is mathematically coded in pure PHP using standard RFC 6238 HMAC-SHA1 dynamic truncation. We accommodate client clock drift across a 90-second sliding window. Passwords use Bcrypt at cost 12, making offline dictionary attacks computationally unfeasible. And our AI Sentinel monitors behavior in real time."*

---

## SLIDE 8: EMPIRICAL VERIFICATION & PENETRATION TEST RESULTS
- **Automated 7-Point Test Suite (`test_suite.php`):**
  1. *Database Connectivity & Host Isolation:* PASSED (2.1 ms)
  2. *Bcrypt Key Derivation & Verification:* PASSED (248.5 ms cryptographic design friction)
  3. *RFC 6238 TOTP Derivation & Window Drift:* PASSED (4.3 ms)
  4. *Dynamic RBAC Authorization Matrix:* PASSED (1.8 ms)
  5. *AI Sentinel Behavioral Anomaly Telemetry:* PASSED (3.2 ms)
  6. *Emergency Lockdown & Global Session Eviction:* PASSED (12.4 ms)
  7. *Immutable Forensic Audit Logging Integrity:* PASSED (2.9 ms)
- **Penetration Testing (OWASP Top 10):**
  - SQL Injection: 100% neutralized via PDO prepared statements.
  - XSS: Neutralized via `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`.
  - Brute Force: Throttled and quarantined on attempt 5.
  - Session Fixation: Neutralized via `session_regenerate_id(true)`.

> **Speaker Notes (1.5 Min):**  
> *"We empirically validated the portal using our automated 7-point test suite. All seven verification checks passed with 100% success. Core transactions complete in under 13 milliseconds, well within our 120ms benchmark. Penetration testing against OWASP Top 10 vectors confirmed complete immunity to SQL injection, XSS, and session fixation."*

---

## SLIDE 9: SYSTEM LIMITATIONS & RECOMMENDATIONS
- **Identified System Limitations:**
  - Dependency on client mobile device clock synchronization (drift $> 60	ext{s}$ causes rejection).
  - Intranet Root CA certificate must be distributed to client workstations via GPO.
  - Single-server session state without clustered Redis distribution.
- **Future Recommendations:**
  - Integrate FIDO2 / WebAuthn hardware security keys (e.g., YubiKey) for physical phishing resistance.
  - Implement Redis Sentinel in-memory clustering for multi-node enterprise deployments.
  - Ingest external threat feeds (MITRE ATT&CK / AlienVault OTX) and MaxMind Geo-IP.
  - Automate SIEM event streaming via Syslog / Common Event Format (CEF) into Splunk or Wazuh.

> **Speaker Notes (1.0 Min):**  
> *"We recognize key boundaries: client clock drift can affect TOTP, and intranet private certificates require enterprise GPO distribution. For future expansion, we recommend integrating FIDO2 WebAuthn hardware keys, Redis Sentinel clustering for multi-server topologies, and automated SIEM syslog forwarding."*

---

## SLIDE 10: CONCLUSION & SUMMARY
- **Full Objective Fulfillment:** All 6 SMART specific objectives achieved.
- **Total Data Sovereignty:** 100% on-premise, air-gapped deployment with zero foreign cloud data leaks.
- **Statutory Compliance:** Fully compliant with Kenya Data Protection Act (2019) and NIST SP 800-207.
- **Massive Cost Savings:** KES 2,993,700 (65.5%) savings over 3 years compared to commercial SaaS IAM.
- **Defense Clearance Package Ready:**
  - Final Report: 21,164 words, bound & formatted (.docx & .md).
  - Supervision Progress Form: Approved & signed by supervisor.
  - Working Codebase & GitHub Repository active.
- *Thank you, respected panelists. I now welcome your questions and feedback.*

> **Speaker Notes (1.0 Min):**  
> *"In conclusion, this project proves that enterprise-grade Zero-Trust IAM can be deployed on-premise without exorbitant cloud licensing. We achieved full regulatory compliance, saved Starnet 65% in IT costs, and delivered an airtight identity fortress. Thank you for your time, and I am now ready for your questions."*

---

## ANTICIPATED PANELIST QUESTIONS & WINNING DEFENSE ANSWERS

### Q1: Why did you develop a custom IAM instead of using open-source Keycloak or commercial Okta?
> **Model Answer:** *"Commercial solutions like Okta violate data sovereignty requirements under the Kenya Data Protection Act by storing user identity hashes in foreign cloud datacenters, alongside costing over KES 4.5 million over three years for 100 users. Keycloak requires a massive Java Virtual Machine footprint (minimum 4GB RAM) with complex plugin overhead. Our lightweight custom portal operates air-gapped on under 1GB of RAM with sub-13ms response times, 100% data residency, and sub-2-second emergency lockdown."*

### Q2: What happens if an employee loses their mobile phone or their clock drifts?
> **Model Answer:** *"Our system accommodates minor clock drift through a sliding verification window of $\pm 30$ seconds ($\Delta T \in \{-1, 0, +1\}$), accepting codes from the previous, current, or next epoch. In the event of a lost device, Tier 3 Administrators can access the User Directory, verify the employee's physical identity, and trigger an atomic MFA secret reset, issuing a fresh Base32 key and enrollment QR barcode."*

### Q3: How does your Emergency Lockdown actually terminate active sessions?
> **Model Answer:** *"When an administrator triggers Emergency Lockdown, an atomic database transaction sets `lockdown_active = 1` in `system_settings`. The application controller intercepts every incoming HTTP request. Any session whose clearance tier is less than 3 (Administrator) immediately executes `session_unset()` and `session_destroy()`, terminating the session and redirecting the user to the login screen with an immutable lockdown notice within 12.4 milliseconds."*

### Q4: How did you prevent SQL injection on your login portal?
> **Model Answer:** *"We eliminated SQL injection by utilizing PHP Data Objects (PDO) with parameterized prepared statements across 100% of our database queries. User inputs (email, password) are strictly bound as string parameters (`$stmt->bindValue(...)`), preventing the database query engine from interpreting user input as executable SQL syntax."*
