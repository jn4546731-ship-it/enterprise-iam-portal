# -*- coding: utf-8 -*-
"""
Defense Presentation Slide Deck Generator
Mount Kenya University - BBIT Project Defense (10-15 Minutes)
Candidate: John Njoroge TJ | BBIT/2022/49281
"""

import os

def generate_slides():
    md_content = """# ENTERPRISE ZERO-TRUST IDENTITY AND ACCESS MANAGEMENT (IAM) PORTAL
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
  - Database Normalization: Unnormalized Form $\to$ 1NF $\to$ 2NF $\to$ Third Normal Form (3NF).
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
  - Dynamic Time Counter: $T = \lfloor (T_{\text{current}} - T_0) / 30 \rfloor$.
  - Pure PHP Base32 decoding of symmetric secret $K$.
  - HMAC-SHA1 20-byte hash computation $\to$ Dynamic 4-bit truncation offset ($HS[19] \ \& \ 0x0F$).
  - Modulo $10^6$ masking yielding 6-digit decimal code.
  - Sliding verification window of $\pm 30$ seconds ($\Delta T \in \{-1, 0, +1\}$) for clock drift tolerance.
- **Bcrypt Password Security:**
  - Work factor cost 12 ($2^{12} = 4,096$ iterations) with 128-bit CSPRNG salt.
  - Resistant to ASIC/GPU dictionary cracking ($\approx 250\text{ms}$ computational friction).
- **AI Sentinel Risk Scoring Heuristic:**
  - $S = \min(100, 20 \times N_{\text{fail}} + 25 \times \text{OffHours} + 30 \times \text{IPVelocity} + 35 \times \text{ClearanceMismatch})$.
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
  - Dependency on client mobile device clock synchronization (drift $> 60\text{s}$ causes rejection).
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
"""

    md_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "DEFENSE_PRESENTATION_SLIDES.md"))
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_content)
    print(f"Defense Presentation Slides Markdown written to: {md_path}")
    
    # Generate HTML Presentation
    html_content = generate_html_presentation()
    html_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "DEFENSE_PRESENTATION_SLIDES.html"))
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"Interactive HTML Defense Presentation generated at: {html_path}")

def generate_html_presentation():
    return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Enterprise Zero-Trust IAM - Oral Defense Presentation</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background-color: #0b0f19; color: #f3f4f6; }
        .slide { display: none; min-height: 85vh; }
        .slide.active { display: flex; flex-direction: column; justify-content: space-between; }
        .badge { background: rgba(37, 99, 235, 0.2); border: 1px solid rgba(59, 130, 246, 0.4); color: #60a5fa; }
        .card { background: #111827; border: 1px solid #1f2937; }
        .speaker-notes { background: #030712; border-left: 4px solid #f59e0b; }
    </style>
</head>
<body class="p-6 md:p-12 flex flex-col justify-between min-h-screen">
    <!-- Header -->
    <header class="flex justify-between items-center border-b border-gray-800 pb-4 mb-6">
        <div class="flex items-center gap-3">
            <span class="p-2 rounded-lg bg-blue-600/20 text-blue-400 font-bold text-lg">MKU</span>
            <div>
                <h1 class="text-sm font-bold text-gray-200">MOUNT KENYA UNIVERSITY • SCHOOL OF COMPUTING & INFORMATICS</h1>
                <p class="text-xs text-gray-400">Department of Enterprise Computing & IT • BBIT Final Project Defense</p>
            </div>
        </div>
        <div class="text-right">
            <span class="text-xs font-mono px-2 py-1 rounded badge" id="slideCounter">Slide 1 / 10</span>
        </div>
    </header>

    <!-- SLIDE CONTAINER -->
    <main id="slideContainer" class="flex-1">
        <!-- Slide 1 -->
        <div class="slide active" data-index="1">
            <div class="space-y-6">
                <span class="px-3 py-1 text-xs font-semibold rounded-full badge">ORAL DEFENSE • BBIT/2022/49281</span>
                <h2 class="text-3xl md:text-5xl font-extrabold text-white tracking-tight leading-tight">
                    ENTERPRISE ZERO-TRUST IDENTITY & ACCESS MANAGEMENT (IAM) PORTAL
                </h2>
                <p class="text-xl text-blue-400 font-medium">
                    With Multi-Factor Authentication, Behavioral Anomaly Telemetry, and Hardened Infrastructure
                </p>
                <div class="grid grid-cols-1 md:grid-cols-3 gap-4 pt-6">
                    <div class="card p-4 rounded-xl">
                        <span class="text-xs text-gray-500 uppercase font-semibold">Candidate</span>
                        <p class="text-base font-bold text-gray-200">John Njoroge TJ</p>
                        <p class="text-xs text-gray-400">BBIT/2022/49281</p>
                    </div>
                    <div class="card p-4 rounded-xl">
                        <span class="text-xs text-gray-500 uppercase font-semibold">Supervisor</span>
                        <p class="text-base font-bold text-gray-200">Dr. P. K. Mwangi, Ph.D.</p>
                        <p class="text-xs text-gray-400">Dept of Information Technology</p>
                    </div>
                    <div class="card p-4 rounded-xl">
                        <span class="text-xs text-gray-500 uppercase font-semibold">Case Enterprise</span>
                        <p class="text-base font-bold text-gray-200">Starnet Technologies</p>
                        <p class="text-xs text-gray-400">Air-Gapped Intranet Deployment</p>
                    </div>
                </div>
            </div>
            <div class="speaker-notes p-4 rounded-lg mt-6">
                <span class="text-xs font-bold text-amber-400 uppercase tracking-wider block mb-1">Speaker Notes (1 Min)</span>
                <p class="text-xs text-gray-300 italic">"Good morning respected panelists. My name is John Njoroge TJ, presenting my final year project: an Enterprise Zero-Trust IAM Portal engineered to eliminate credential theft, insider threats, and lateral movement at Starnet Technologies."</p>
            </div>
        </div>

        <!-- Slide 2 -->
        <div class="slide" data-index="2">
            <div class="space-y-6">
                <span class="px-3 py-1 text-xs font-semibold rounded-full badge">THE PROBLEM STATEMENT</span>
                <h2 class="text-2xl md:text-4xl font-bold text-white">Why Traditional Perimeter Security Failed Starnet Technologies</h2>
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div class="card p-5 rounded-xl border-l-4 border-l-red-500">
                        <h3 class="text-base font-bold text-red-400 mb-2">Unmitigated Single-Factor Logins</h3>
                        <p class="text-xs text-gray-300">82.9% of surveyed enterprise staff admitted to password reuse. Stolen credentials granted threat actors unhindered internal access.</p>
                    </div>
                    <div class="card p-5 rounded-xl border-l-4 border-l-amber-500">
                        <h3 class="text-base font-bold text-amber-400 mb-2">Passive Context Gatekeeping</h3>
                        <p class="text-xs text-gray-300">The legacy portal treated all logins identically. Off-hours midnight access and rapid brute-force attacks went completely unflagged.</p>
                    </div>
                    <div class="card p-5 rounded-xl border-l-4 border-l-purple-500">
                        <h3 class="text-base font-bold text-purple-400 mb-2">Monolithic Privilege Creep</h3>
                        <p class="text-xs text-gray-300">Permissions were broadly assigned without Least Privilege boundaries, enabling dangerous lateral movement and privilege escalation.</p>
                    </div>
                    <div class="card p-5 rounded-xl border-l-4 border-l-blue-500">
                        <h3 class="text-base font-bold text-blue-400 mb-2">Absence of Emergency Kill-Switch</h3>
                        <p class="text-xs text-gray-300">Containing an active breach took 15 to 45 minutes of manual database edits, giving attackers massive dwell time to exfiltrate data.</p>
                    </div>
                </div>
            </div>
            <div class="speaker-notes p-4 rounded-lg mt-6">
                <span class="text-xs font-bold text-amber-400 uppercase tracking-wider block mb-1">Speaker Notes (1.5 Min)</span>
                <p class="text-xs text-gray-300 italic">"The legacy perimeter model was broken. With 83% password reuse, single-factor logins were a ticking time bomb. There was no real-time telemetry, no least privilege enforcement, and zero instant breach containment capability."</p>
            </div>
        </div>

        <!-- Slide 3 -->
        <div class="slide" data-index="3">
            <div class="space-y-6">
                <span class="px-3 py-1 text-xs font-semibold rounded-full badge">PROJECT OBJECTIVES</span>
                <h2 class="text-2xl md:text-4xl font-bold text-white">Specific, Measurable, Achievable, Realistic, Time-Bound (SMART)</h2>
                <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div class="card p-4 rounded-xl">
                        <div class="text-blue-400 font-mono font-bold text-lg mb-1">01. RFC 6238 TOTP</div>
                        <p class="text-xs text-gray-300">Out-of-band MFA using HMAC-SHA1 dynamic truncation across 30-second sliding windows without cloud dependencies.</p>
                    </div>
                    <div class="card p-4 rounded-xl">
                        <div class="text-blue-400 font-mono font-bold text-lg mb-1">02. Dynamic RBAC</div>
                        <p class="text-xs text-gray-300">Enforce Principle of Least Privilege across Admin (Tier 3), Auditor (Tier 2), and Staff (Tier 1) roles.</p>
                    </div>
                    <div class="card p-4 rounded-xl">
                        <div class="text-blue-400 font-mono font-bold text-lg mb-1">03. AI Sentinel Telemetry</div>
                        <p class="text-xs text-gray-300">Real-time heuristic risk scoring (0-100) monitoring failure velocity, off-hours access, and clearance deviations.</p>
                    </div>
                    <div class="card p-4 rounded-xl">
                        <div class="text-blue-400 font-mono font-bold text-lg mb-1">04. Emergency Lockdown</div>
                        <p class="text-xs text-gray-300">Stateful administrative kill-switch freezing non-essential accounts and terminating active sessions in &lt; 2.0s.</p>
                    </div>
                    <div class="card p-4 rounded-xl">
                        <div class="text-blue-400 font-mono font-bold text-lg mb-1">05. Host Hardening</div>
                        <p class="text-xs text-gray-300">TLS 1.3 encryption, internal domain isolation (iam.secure-defense.internal), HSTS, and dedicated DB user.</p>
                    </div>
                    <div class="card p-4 rounded-xl">
                        <div class="text-blue-400 font-mono font-bold text-lg mb-1">06. 7-Point Test Suite</div>
                        <p class="text-xs text-gray-300">Empirical validation of cryptography, RBAC boundaries, and sub-120ms transaction latency.</p>
                    </div>
                </div>
            </div>
            <div class="speaker-notes p-4 rounded-lg mt-6">
                <span class="text-xs font-bold text-amber-400 uppercase tracking-wider block mb-1">Speaker Notes (1.5 Min)</span>
                <p class="text-xs text-gray-300 italic">"Our SMART objectives mapped directly to Starnet's vulnerabilities: algorithmic offline TOTP, granular 3-tier RBAC, our AI Sentinel risk scoring engine, a sub-2-second emergency lockdown, and complete host hardening."</p>
            </div>
        </div>

        <!-- Slide 4 -->
        <div class="slide" data-index="4">
            <div class="space-y-6">
                <span class="px-3 py-1 text-xs font-semibold rounded-full badge">METHODOLOGY</span>
                <h2 class="text-2xl md:text-4xl font-bold text-white">Rapid Application Development (RAD) Framework</h2>
                <div class="grid grid-cols-1 md:grid-cols-4 gap-4">
                    <div class="card p-4 rounded-xl">
                        <span class="text-xs text-blue-400 font-bold block mb-1">PHASE 1</span>
                        <h3 class="text-sm font-bold text-white mb-2">Requirements Planning</h3>
                        <p class="text-xs text-gray-400">Interviews with CISO & SOC. Survey of 35 employees (83% password reuse, 91% mobile authenticator familiarity).</p>
                    </div>
                    <div class="card p-4 rounded-xl">
                        <span class="text-xs text-blue-400 font-bold block mb-1">PHASE 2</span>
                        <h3 class="text-sm font-bold text-white mb-2">User Design & Modeling</h3>
                        <p class="text-xs text-gray-400">UML 2.5 Use Cases, Activity & Sequence diagrams. Gane-Sarson DFDs (Level 0 & 1). Database normalization to 3NF.</p>
                    </div>
                    <div class="card p-4 rounded-xl">
                        <span class="text-xs text-blue-400 font-bold block mb-1">PHASE 3</span>
                        <h3 class="text-sm font-bold text-white mb-2">Construction & Hardening</h3>
                        <p class="text-xs text-gray-400">Modular PHP 8.2 backend, MariaDB 10.4 schema, Bcrypt cost 12, pure PHP RFC 6238 TOTP, and TLS 1.3.</p>
                    </div>
                    <div class="card p-4 rounded-xl">
                        <span class="text-xs text-blue-400 font-bold block mb-1">PHASE 4</span>
                        <h3 class="text-sm font-bold text-white mb-2">Cutover & Verification</h3>
                        <p class="text-xs text-gray-400">Automated 7-point verification suite execution, OWASP penetration testing, and phased departmental changeover.</p>
                    </div>
                </div>
                <div class="card p-4 rounded-xl bg-gray-900/50">
                    <div class="text-xs text-gray-400">
                        <span class="text-white font-bold">Why RAD?</span> Security engineering requires rapid cryptographic prototyping and iterative stakeholder feedback with Starnet's SOC team rather than rigid Waterfall delays.
                    </div>
                </div>
            </div>
            <div class="speaker-notes p-4 rounded-lg mt-6">
                <span class="text-xs font-bold text-amber-400 uppercase tracking-wider block mb-1">Speaker Notes (1.5 Min)</span>
                <p class="text-xs text-gray-300 italic">"RAD gave us the agility to prototype cryptographic algorithms, gather empirical field data from Starnet's SOC analysts, normalize the schema to 3NF, and rigorously test each component iteratively."</p>
            </div>
        </div>

        <!-- Slide 5 -->
        <div class="slide" data-index="5">
            <div class="space-y-6">
                <span class="px-3 py-1 text-xs font-semibold rounded-full badge">SYSTEM ARCHITECTURE</span>
                <h2 class="text-2xl md:text-4xl font-bold text-white">Multi-Layered Zero-Trust Defense Rings</h2>
                <div class="space-y-3">
                    <div class="card p-3 rounded-lg border-l-4 border-l-red-500 flex justify-between items-center">
                        <div>
                            <span class="text-xs font-bold text-red-400">RING 4: PRESENTATION & INCIDENT CONTAINMENT</span>
                            <p class="text-xs text-gray-300">Hardened Login Portal • RFC 6238 TOTP HUD • Security Dashboard • Emergency Lockdown Controller</p>
                        </div>
                        <span class="text-xs font-mono text-gray-500">dashboard.php</span>
                    </div>
                    <div class="card p-3 rounded-lg border-l-4 border-l-amber-500 flex justify-between items-center">
                        <div>
                            <span class="text-xs font-bold text-amber-400">RING 3: POLICY ENFORCEMENT & DYNAMIC TELEMETRY</span>
                            <p class="text-xs text-gray-300">Dynamic RBAC Matrix • Clearance Tier Validator • AI Sentinel Behavioral Risk Engine</p>
                        </div>
                        <span class="text-xs font-mono text-gray-500">ai_sentinel.php</span>
                    </div>
                    <div class="card p-3 rounded-lg border-l-4 border-l-green-500 flex justify-between items-center">
                        <div>
                            <span class="text-xs font-bold text-green-400">RING 2: CRYPTOGRAPHIC IDENTITY & AUTHENTICATION</span>
                            <p class="text-xs text-gray-300">Bcrypt Work Factor 12 • Pure PHP RFC 6238 TOTP Engine • HttpOnly / Secure / Strict Session Tokens</p>
                        </div>
                        <span class="text-xs font-mono text-gray-500">mfa_helper.php</span>
                    </div>
                    <div class="card p-3 rounded-lg border-l-4 border-l-blue-500 flex justify-between items-center">
                        <div>
                            <span class="text-xs font-bold text-blue-400">RING 1: NETWORK TRANSPORT & DOMAIN ISOLATION</span>
                            <p class="text-xs text-gray-300">TLS 1.3 Encryption • FQDN Isolation (iam.secure-defense.internal) • HSTS & 301 Cleartext Intercept</p>
                        </div>
                        <span class="text-xs font-mono text-gray-500">setup_ssl.ps1</span>
                    </div>
                    <div class="card p-3 rounded-lg border-l-4 border-l-purple-500 flex justify-between items-center">
                        <div>
                            <span class="text-xs font-bold text-purple-400">RING 0: HOST OS & RELATIONAL PERSISTENCE</span>
                            <p class="text-xs text-gray-300">MariaDB 10.4 (InnoDB 3NF) • Least-Privilege `iam_db_user` • Remote Root MySQL Access Decommissioned</p>
                        </div>
                        <span class="text-xs font-mono text-gray-500">iam_secure_portal</span>
                    </div>
                </div>
            </div>
            <div class="speaker-notes p-4 rounded-lg mt-6">
                <span class="text-xs font-bold text-amber-400 uppercase tracking-wider block mb-1">Speaker Notes (2.0 Min)</span>
                <p class="text-xs text-gray-300 italic">"Our Defense-in-Depth model organizes security into five concentric rings. Each ring enforces an independent cryptographic barrier. An attacker who breaches transport encryption still hits TOTP; an attacker with valid credentials still faces AI Sentinel telemetry."</p>
            </div>
        </div>

        <!-- Slide 6 -->
        <div class="slide" data-index="6">
            <div class="space-y-6">
                <span class="px-3 py-1 text-xs font-semibold rounded-full badge">SYSTEM DEMONSTRATION & CRUD</span>
                <h2 class="text-2xl md:text-4xl font-bold text-white">Full CRUD Operations & Enterprise Reporting</h2>
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div class="card p-4 rounded-xl">
                        <span class="text-xs font-bold text-green-400 block mb-2">CREATE & READ</span>
                        <ul class="text-xs text-gray-300 space-y-2">
                            <li>• <strong>CREATE:</strong> Provision new enterprise identities via <code>+ Add User</code> Modal; generate 160-bit cryptographic API tokens; create Base32 MFA keys.</li>
                            <li>• <strong>READ:</strong> Real-time User Directory with clearance tiers; active sessions list; real-time risk scores; immutable audit logs.</li>
                        </ul>
                    </div>
                    <div class="card p-4 rounded-xl">
                        <span class="text-xs font-bold text-amber-400 block mb-2">UPDATE & DELETE</span>
                        <ul class="text-xs text-gray-300 space-y-2">
                            <li>• <strong>UPDATE:</strong> Modify RBAC roles and clearance tiers via Role Modal; toggle account status (Active/Suspended); toggle Emergency Lockdown state.</li>
                            <li>• <strong>DELETE:</strong> De-provision users from database; revoke API keys; terminate/evict active compromised sessions.</li>
                        </ul>
                    </div>
                </div>
                <div class="card p-4 rounded-xl bg-blue-950/20 border-blue-900/40">
                    <span class="text-xs font-bold text-blue-400 block mb-1">ENTERPRISE REPORTING ENGINE</span>
                    <p class="text-xs text-gray-300">Native <strong>Audit CSV Export</strong> streaming structured event logs with IP addresses and timestamps; plus a dedicated, filterable <strong>Forensic Audit Explorer</strong> (audit_report.php) for compliance reporting.</p>
                </div>
            </div>
            <div class="speaker-notes p-4 rounded-lg mt-6">
                <span class="text-xs font-bold text-amber-400 uppercase tracking-wider block mb-1">Speaker Notes (2.0 Min)</span>
                <p class="text-xs text-gray-300 italic">"The system fully satisfies the department's CRUD and reporting criteria. Administrators can create identities, read live audit telemetry, update roles dynamically, and delete or suspend accounts. For compliance, the system exports structured CSV audit reports."</p>
            </div>
        </div>

        <!-- Slide 7 -->
        <div class="slide" data-index="7">
            <div class="space-y-6">
                <span class="px-3 py-1 text-xs font-semibold rounded-full badge">ALGORITHMIC HIGHLIGHTS</span>
                <h2 class="text-2xl md:text-4xl font-bold text-white">Mathematical RFC 6238 TOTP & Heuristics</h2>
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div class="card p-5 rounded-xl">
                        <h3 class="text-sm font-bold text-blue-400 mb-2">RFC 6238 Mathematical Derivation</h3>
                        <ol class="text-xs text-gray-300 space-y-1 font-mono">
                            <li>1. T = floor((Current_Epoch - T0) / 30)</li>
                            <li>2. pack('N*', 0, T) -> 8-byte big-endian binary</li>
                            <li>3. Base32 decode secret key -> raw bytes</li>
                            <li>4. HMAC-SHA1(Key, Binary_T) -> 20-byte hash</li>
                            <li>5. Offset = ord(Hash[19]) & 0x0F</li>
                            <li>6. DBC = (Hash[Offset..Offset+3] & 0x7F)</li>
                            <li>7. TOTP = DBC % 1000000 (padded to 6 digits)</li>
                        </ol>
                        <p class="text-xs text-gray-400 mt-2">Evaluated across sliding window (T-1, T, T+1) for clock drift tolerance.</p>
                    </div>
                    <div class="card p-5 rounded-xl">
                        <h3 class="text-sm font-bold text-purple-400 mb-2">AI Sentinel Heuristic Formula</h3>
                        <div class="p-3 bg-black/40 rounded font-mono text-xs text-amber-300 mb-2">
                            S = min(100, 20*N_fail + 25*OffHours + 30*IP_Shift + 35*Tier_Mismatch)
                        </div>
                        <ul class="text-xs text-gray-300 space-y-1">
                            <li>• <strong>Off-Hours Access:</strong> Logins between 22:00 and 05:00 (+25 pts).</li>
                            <li>• <strong>Failure Velocity:</strong> Consecutive failed logins (+20 pts/attempt).</li>
                            <li>• <strong>Clearance Mismatch:</strong> Staff invoking Admin API (+35 pts).</li>
                            <li>• <strong>Quarantine:</strong> Scores &ge; 75 trigger instant account freeze.</li>
                        </ul>
                    </div>
                </div>
            </div>
            <div class="speaker-notes p-4 rounded-lg mt-6">
                <span class="text-xs font-bold text-amber-400 uppercase tracking-wider block mb-1">Speaker Notes (2.0 Min)</span>
                <p class="text-xs text-gray-300 italic">"Our TOTP engine is mathematically coded in pure PHP without external cloud libraries. It executes HMAC-SHA1 dynamic truncation across a 30-second window. Passwords use Bcrypt at cost 12, and our AI Sentinel evaluates session risk dynamically."</p>
            </div>
        </div>

        <!-- Slide 8 -->
        <div class="slide" data-index="8">
            <div class="space-y-6">
                <span class="px-3 py-1 text-xs font-semibold rounded-full badge">VERIFICATION & TEST RESULTS</span>
                <h2 class="text-2xl md:text-4xl font-bold text-white">Automated 7-Point Test Suite: 100% Pass Rate</h2>
                <div class="card overflow-hidden rounded-xl">
                    <table class="w-full text-left text-xs">
                        <thead class="bg-gray-800 text-gray-300">
                            <tr>
                                <th class="p-2.5">Test Point</th>
                                <th class="p-2.5">Evaluated Subsystem</th>
                                <th class="p-2.5">Empirical Latency</th>
                                <th class="p-2.5">Status</th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-gray-800 text-gray-300">
                            <tr><td class="p-2 font-mono">Point 1</td><td>Database Connectivity via iam_db_user (Root Disabled)</td><td class="p-2 font-mono">2.1 ms</td><td class="p-2 text-green-400 font-bold">PASSED</td></tr>
                            <tr><td class="p-2 font-mono">Point 2</td><td>Bcrypt Key Derivation (Cost Factor 12 Friction)</td><td class="p-2 font-mono">248.5 ms</td><td class="p-2 text-green-400 font-bold">PASSED</td></tr>
                            <tr><td class="p-2 font-mono">Point 3</td><td>RFC 6238 TOTP Validation & Sliding Window Drift</td><td class="p-2 font-mono">4.3 ms</td><td class="p-2 text-green-400 font-bold">PASSED</td></tr>
                            <tr><td class="p-2 font-mono">Point 4</td><td>Dynamic RBAC Clearance Tier Enforcement</td><td class="p-2 font-mono">1.8 ms</td><td class="p-2 text-green-400 font-bold">PASSED</td></tr>
                            <tr><td class="p-2 font-mono">Point 5</td><td>AI Sentinel Anomaly Detection & Risk Scoring</td><td class="p-2 font-mono">3.2 ms</td><td class="p-2 text-green-400 font-bold">PASSED</td></tr>
                            <tr><td class="p-2 font-mono">Point 6</td><td>Emergency Lockdown & Global Session Eviction</td><td class="p-2 font-mono">12.4 ms</td><td class="p-2 text-green-400 font-bold">PASSED</td></tr>
                            <tr><td class="p-2 font-mono">Point 7</td><td>Immutable Forensic Audit Logging Integrity</td><td class="p-2 font-mono">2.9 ms</td><td class="p-2 text-green-400 font-bold">PASSED</td></tr>
                        </tbody>
                    </table>
                </div>
                <div class="text-xs text-gray-400">
                    <strong>OWASP Penetration Results:</strong> Zero SQLi vulnerabilities (100% prepared statements), Zero XSS vulnerabilities (strict htmlspecialchars encoding), and zero session fixation susceptibility.
                </div>
            </div>
            <div class="speaker-notes p-4 rounded-lg mt-6">
                <span class="text-xs font-bold text-amber-400 uppercase tracking-wider block mb-1">Speaker Notes (1.5 Min)</span>
                <p class="text-xs text-gray-300 italic">"Our automated 7-point test suite verified every single subsystem. Excluding Bcrypt's deliberate 248ms computational friction, all transactions complete in under 13 milliseconds, vastly beating our 120ms benchmark."</p>
            </div>
        </div>

        <!-- Slide 9 -->
        <div class="slide" data-index="9">
            <div class="space-y-6">
                <span class="px-3 py-1 text-xs font-semibold rounded-full badge">LIMITATIONS & RECOMMENDATIONS</span>
                <h2 class="text-2xl md:text-4xl font-bold text-white">Engineering Boundaries & Future Enhancements</h2>
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div class="card p-5 rounded-xl border-l-4 border-l-amber-500">
                        <h3 class="text-sm font-bold text-amber-400 mb-2">Identified System Limitations</h3>
                        <ul class="text-xs text-gray-300 space-y-2">
                            <li>• <strong>Clock Drift Sensitivity:</strong> Client authenticator drifts exceeding 60 seconds cause failure, requiring NTP resync.</li>
                            <li>• <strong>Intranet CA Distribution:</strong> Private TLS certificates require local enterprise GPO root installation.</li>
                            <li>• <strong>Single-Node Session Store:</strong> Clustered multi-server deployments require distributed caching (Redis).</li>
                        </ul>
                    </div>
                    <div class="card p-5 rounded-xl border-l-4 border-l-blue-500">
                        <h3 class="text-sm font-bold text-blue-400 mb-2">Recommendations for Future Research</h3>
                        <ul class="text-xs text-gray-300 space-y-2">
                            <li>• <strong>FIDO2 / WebAuthn Keys:</strong> Integrate physical hardware tokens (e.g., YubiKey) for cryptographic phishing immunity.</li>
                            <li>• <strong>Redis Sentinel Clustering:</strong> Upgrade session store to an in-memory Redis cluster for multi-datacenter sync.</li>
                            <li>• <strong>Threat Intelligence Feeds:</strong> Ingest external feeds (AlienVault OTX, AbuseIPDB) and MaxMind Geo-IP.</li>
                            <li>• <strong>SIEM Syslog Forwarding:</strong> Stream CEF audit logs directly to enterprise Splunk / Wazuh collectors.</li>
                        </ul>
                    </div>
                </div>
            </div>
            <div class="speaker-notes p-4 rounded-lg mt-6">
                <span class="text-xs font-bold text-amber-400 uppercase tracking-wider block mb-1">Speaker Notes (1.0 Min)</span>
                <p class="text-xs text-gray-300 italic">"We acknowledge technical boundaries: client clock drift sensitivity and private CA management. For future work, we recommend FIDO2 hardware keys, Redis clustering, and automated SIEM syslog forwarding."</p>
            </div>
        </div>

        <!-- Slide 10 -->
        <div class="slide" data-index="10">
            <div class="space-y-6">
                <span class="px-3 py-1 text-xs font-semibold rounded-full badge">CONCLUSION & CLEARANCE</span>
                <h2 class="text-3xl md:text-5xl font-extrabold text-white">Project Defense Summary</h2>
                <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div class="card p-4 rounded-xl border-t-2 border-t-blue-500 text-center">
                        <div class="text-2xl font-bold text-blue-400">100%</div>
                        <div class="text-xs text-gray-400">SMART Objectives Met</div>
                    </div>
                    <div class="card p-4 rounded-xl border-t-2 border-t-green-500 text-center">
                        <div class="text-2xl font-bold text-green-400">KES 2.99M</div>
                        <div class="text-xs text-gray-400">3-Year Cost Savings (65.5%)</div>
                    </div>
                    <div class="card p-4 rounded-xl border-t-2 border-t-purple-500 text-center">
                        <div class="text-2xl font-bold text-purple-400">21,164</div>
                        <div class="text-xs text-gray-400">Words in Final Report</div>
                    </div>
                </div>
                <div class="card p-5 rounded-xl bg-gradient-to-r from-blue-950/40 to-purple-950/40">
                    <h3 class="text-sm font-bold text-white mb-2">Final Clearance Deliverables Prepared:</h3>
                    <div class="grid grid-cols-2 gap-2 text-xs text-gray-300">
                        <div>✓ Final Bound Documentation (.docx & .md)</div>
                        <div>✓ Supervision Form Approved by Dr. Mwangi</div>
                        <div>✓ Live Demonstration on Hardened Host</div>
                        <div>✓ Git Version Control Repository Active</div>
                    </div>
                </div>
                <p class="text-center text-sm font-bold text-gray-300 pt-2">
                    Thank you, respected Panelists. I now invite your questions and discussion.
                </p>
            </div>
            <div class="speaker-notes p-4 rounded-lg mt-6">
                <span class="text-xs font-bold text-amber-400 uppercase tracking-wider block mb-1">Speaker Notes (1.0 Min)</span>
                <p class="text-xs text-gray-300 italic">"In conclusion, this project proves that enterprise-grade Zero-Trust IAM can be deployed on-premise without recurring cloud licensing. All clearance requirements are fulfilled, and I now welcome your questions."</p>
            </div>
        </div>
    </main>

    <!-- Footer Controls -->
    <footer class="flex justify-between items-center border-t border-gray-800 pt-4 mt-6">
        <button id="prevBtn" onclick="prevSlide()" class="px-4 py-2 rounded-lg bg-gray-800 hover:bg-gray-700 text-xs font-semibold text-gray-300 transition">
            ← Previous Slide
        </button>
        <div class="text-xs text-gray-500">
            Use <kbd class="px-1.5 py-0.5 rounded bg-gray-800 text-gray-300">←</kbd> and <kbd class="px-1.5 py-0.5 rounded bg-gray-800 text-gray-300">→</kbd> arrow keys to navigate
        </div>
        <button id="nextBtn" onclick="nextSlide()" class="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white transition">
            Next Slide →
        </button>
    </footer>

    <script>
        let currentSlide = 1;
        const totalSlides = 10;

        function updateSlide() {
            document.querySelectorAll('.slide').forEach(s => s.classList.remove('active'));
            const target = document.querySelector(`.slide[data-index="${currentSlide}"]`);
            if (target) target.classList.add('active');
            document.getElementById('slideCounter').innerText = `Slide ${currentSlide} / ${totalSlides}`;
            document.getElementById('prevBtn').disabled = (currentSlide === 1);
            document.getElementById('nextBtn').innerText = (currentSlide === totalSlides) ? 'Finish Presentation' : 'Next Slide →';
        }

        function nextSlide() {
            if (currentSlide < totalSlides) {
                currentSlide++;
                updateSlide();
            }
        }

        function prevSlide() {
            if (currentSlide > 1) {
                currentSlide--;
                updateSlide();
            }
        }

        document.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowRight' || e.key === ' ' || e.key === 'PageDown') {
                nextSlide();
            } else if (e.key === 'ArrowLeft' || e.key === 'PageUp') {
                prevSlide();
            }
        });
    </script>
</body>
</html>
"""

if __name__ == "__main__":
    generate_slides()
