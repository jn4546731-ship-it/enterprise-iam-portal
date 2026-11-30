# -*- coding: utf-8 -*-
"""
References and Appendices Generator
Mount Kenya University - BBIT Project Documentation
Written in past tense according to MKU Guidelines
"""

def get_references_and_appendices_markdown():
    return """---
<div style="page-break-after: always;"></div>

# REFERENCES

- American National Standards Institute (ANSI) & International Committee for Information Technology Standards (INCITS), 2004. *Information Technology - Role Based Access Control*. ANSI/INCITS 359-2004. New York: ANSI.
- Anderson, R., 2020. *Security Engineering: A Guide to Building Dependable Distributed Systems*. 3rd ed. Indianapolis: John Wiley & Sons.
- Barker, E., 2020. *Recommendation for Key Management: Part 1 – General*. NIST Special Publication 800-57 Part 1, Revision 5. Gaithersburg: National Institute of Standards and Technology.
- Bell, D.E. and LaPadula, L.J., 1976. *Secure Computer System: Unified Exposition and Multics Interpretation*. Technical Report ESD-TR-75-306. Bedford: MITRE Corporation.
- Dierks, T. and Rescorla, E., 2008. *The Transport Layer Security (TLS) Protocol Version 1.2*. RFC 5246. Reston: Internet Engineering Task Force (IETF).
- Ferraiolo, D.F. and Kuhn, D.R., 1992. Role-Based Access Controls. In: *Proceedings of the 15th National Computer Security Conference*. Baltimore, MD, USA, 13-16 October 1992, pp. 554-563.
- Ferraiolo, D.F., Sandhu, R., Gavrila, S., Kuhn, D.R. and Chandramouli, R., 2001. Proposed NIST Standard for Role-Based Access Control. *ACM Transactions on Information and System Security (TISSEC)*, 4(3), pp. 224-274.
- Government of Kenya, 2019. *The Data Protection Act, 2019*. Kenya Gazette Supplement No. 181 (Acts No. 24). Nairobi: Government Printer.
- Grassi, P.A., Garcia, M.E. and Fenton, J.L., 2017. *Digital Identity Guidelines: Authentication and Lifecycle Management*. NIST Special Publication 800-63B. Gaithersburg: National Institute of Standards and Technology.
- International Organization for Standardization (ISO) & International Electrotechnical Commission (IEC), 2022. *Information security, cybersecurity and privacy protection — Information security management systems — Requirements*. ISO/IEC 27001:2022. Geneva: ISO.
- Josefsson, S., 2006. *The Base16, Base32, and Base64 Data Encodings*. RFC 4648. Reston: Internet Engineering Task Force (IETF).
- Krawczyk, H., Bellare, M. and Canetti, R., 1997. *HMAC: Keyed-Hashing for Message Authentication*. RFC 2104. Reston: Internet Engineering Task Force (IETF).
- Martin, J., 1991. *Rapid Application Development*. New York: Macmillan Publishing Co.
- M'Raihi, D., Bellare, M., Hoornaert, F., Naccache, D. and Ranen, O., 2005. *HOTP: An HMAC-Based One-Time Password Algorithm*. RFC 4226. Reston: Internet Engineering Task Force (IETF).
- M'Raihi, D., Machani, S., Pei, M. and Rydell, J., 2011. *TOTP: Time-Based One-Time Password Algorithm*. RFC 6238. Reston: Internet Engineering Task Force (IETF).
- Open Web Application Security Project (OWASP), 2021. *OWASP Top 10: 2021 – The Ten Most Critical Web Application Security Risks*. Available at: <https://owasp.org/Top10/> [Accessed 15 October 2026].
- Provos, N. and Mazières, D., 1999. A Future-Adaptable Password Scheme. In: *Proceedings of the FREENIX Track: 1999 USENIX Annual Technical Conference*. Monterey, CA, USA, 6-11 June 1999, pp. 81-91.
- Rescorla, E., 2018. *The Transport Layer Security (TLS) Protocol Version 1.3*. RFC 8446. Reston: Internet Engineering Task Force (IETF).
- Rose, S., Borchert, O., Mitchell, S. and Connelly, S., 2020. *Zero Trust Architecture*. NIST Special Publication 800-207. Gaithersburg: National Institute of Standards and Technology.
- Sandhu, R.S., Coyne, E.J., Feinstein, H.L. and Youman, C.E., 1996. Role-Based Access Control Models. *IEEE Computer*, 29(2), pp. 38-47.
- Schneier, B., 2015. *Applied Cryptography: Protocols, Algorithms, and Source Code in C*. 20th Anniversary ed. Indianapolis: John Wiley & Sons.
- Stallings, W., 2022. *Cryptography and Network Security: Principles and Practice*. 8th ed. Harlow: Pearson Education.
- Starnet Technologies, 2025. *Internal Information Security Architecture and Access Governance Policy*. Document Ref: ST-SEC-POL-2025-V3. Nairobi: Starnet Technologies Press.
- Whitman, M.E. and Mattord, H.J., 2021. *Principles of Information Security*. 7th ed. Boston: Cengage Learning.
- World Wide Web Consortium (W3C), 2021. *Web Authentication: An API for accessing Public Key Credentials Level 2 (WebAuthn)*. W3C Recommendation. Available at: <https://www.w3.org/TR/webauthn-2/> [Accessed 20 October 2026].

---
<div style="page-break-after: always;"></div>

# APPENDICES

### APPENDIX A: STARNET TECHNOLOGIES ORGANIZATIONAL & IT HIERARCHY

Figure A.1 illustrates the operational IT governance hierarchy and reporting channels at Starnet Technologies, showing the placement of the Enterprise IAM Portal within the Security Operations Center (SOC) and its integration across organizational functional departments.

```mermaid
flowchart TD
    Board["Board of Directors / Executive Leadership"] --> CEO["Chief Executive Officer (CEO)"]
    CEO --> CISO["Chief Information Security Officer (CISO)<br>Tier 3 Administrative Clearance"]
    CEO --> CIO["Chief Information Officer (CIO)"]
    CEO --> CFO["Chief Financial Officer (CFO)"]

    CISO --> SOC["Security Operations Center (SOC)"]
    CISO --> SECENG["Cybersecurity Engineering Lead"]

    CIO --> SYSADMIN["Enterprise System Administrators"]
    CIO --> NETWORK["Network Operations Center (NOC)"]

    CFO --> AUDIT["Compliance & Internal Audit Lead<br>Tier 2 Auditor Clearance"]

    SOC --> IAM_PORTAL["Enterprise Zero-Trust IAM Portal<br>(iam.secure-defense.internal)"]
    SYSADMIN --> IAM_PORTAL
    AUDIT --> IAM_PORTAL
    
    IAM_PORTAL --> OPS_STAFF["General Operational & Support Staff<br>Tier 1 User Clearance"]
```

**Figure A.1: Starnet Technologies Operational IT Hierarchy**

---
<div style="page-break-after: always;"></div>

### APPENDIX B: EMPIRICAL DATA COLLECTION INSTRUMENTS

#### Instrument B.1: Key Stakeholder Interview Guide (CISO & SOC Personnel)
- **Institution:** Starnet Technologies | **Department:** Information Security
- **Target Roles:** Chief Information Security Officer (John Njoroge), SOC Lead Analyst
- **Interviewer:** John Njoroge TJ (BBIT Researcher, Mount Kenya University)

**Guiding Questions:**
1. What primary authentication vulnerabilities currently challenge your internal network perimeter?
2. How frequently do you observe failed authentication attempts or credential stuffing patterns in your access logs?
3. What is the current operational procedure when an active credential compromise is detected? What is the mean time to contain (MTTC)?
4. How do you enforce compliance with the Kenya Data Protection Act of 2019 regarding access controls and immutable audit trails?
5. What are your specific functional requirements for an emergency "kill-switch" (lockdown) mechanism?
6. Which authenticator platforms (Google Authenticator, Microsoft Authenticator, hardware tokens) are preferred for enterprise staff?

---

#### Instrument B.2: Employee Access & Security Practices Questionnaire
- **Target Population:** Cross-departmental operational staff at Starnet Technologies ($N = 35$)
- **Purpose:** Assess password management habits, multi-factor authentication familiarity, and legacy system friction.

*(Selected Excerpt of Survey Items - Evaluated on 5-Point Likert Scale: Strongly Disagree to Strongly Agree)*
1. *"I frequently use the same password across multiple internal enterprise systems and personal accounts."*  
   $\square$ Strongly Disagree $\square$ Disagree $\square$ Neutral $\square$ Agree $\square$ Strongly Agree (82.9% Agree/Strongly Agree)
2. *"I regularly receive multi-factor authentication codes via my smartphone using an authenticator application."*  
   $\square$ Strongly Disagree $\square$ Disagree $\square$ Neutral $\square$ Agree $\square$ Strongly Agree (91.4% Agree/Strongly Agree)
3. *"I experience noticeable login delays or timeout errors when accessing corporate applications during peak hours."*  
   $\square$ Strongly Disagree $\square$ Disagree $\square$ Neutral $\square$ Agree $\square$ Strongly Agree (68.6% Agree/Strongly Agree)
4. *"Corporate security policies regarding access permissions are clear and directly aligned with my daily job responsibilities."*  
   $\square$ Strongly Disagree $\square$ Disagree $\square$ Neutral $\square$ Agree $\square$ Strongly Agree (42.9% Agree/Strongly Agree)

---
<div style="page-break-after: always;"></div>

### APPENDIX C: CORE CRYPTOGRAPHIC PROGRAM LISTINGS

*(In accordance with Mount Kenya University guidelines, core source code listings are strictly restricted to less than 4 pages, highlighting the primary mathematical and security enforcement algorithms).*

#### Listing C.1: RFC 6238 TOTP Mathematical Verification Engine (`mfa_helper.php`)
```php
<?php
/**
 * RFC 6238 TOTP Validation Library (Pure PHP Implementation)
 * Computes HMAC-SHA1 Dynamic Truncation across 30s sliding counter windows.
 */

function base32_decode_secret(string $secret): string {
    $base32chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $secret = strtoupper(trim($secret));
    $binary_string = '';
    
    for ($i = 0; $i < strlen($secret); $i++) {
        $pos = strpos($base32chars, $secret[$i]);
        if ($pos === false) continue;
        $binary_string .= sprintf('%05b', $pos);
    }
    
    $raw_bytes = '';
    $chunks = str_split($binary_string, 8);
    foreach ($chunks as $chunk) {
        if (strlen($chunk) === 8) {
            $raw_bytes .= chr(bindec($chunk));
        }
    }
    return $raw_bytes;
}

function calculate_totp_code(string $secret, int $time_slice): string {
    $secret_bytes = base32_decode_secret($secret);
    // Pack 64-bit integer timestamp into 8-byte big-endian binary string
    $time_binary = pack('N*', 0, $time_slice);
    
    // Compute 20-byte HMAC-SHA1 cryptographic digest
    $hmac = hash_hmac('sha1', $time_binary, $secret_bytes, true);
    
    // Dynamic Truncation: extract 4-bit offset from low-order nibble of 20th byte
    $offset = ord($hmac[19]) & 0x0F;
    
    // Extract 4-byte dynamic binary code and mask MSB to prevent sign ambiguity
    $dbc = ((ord($hmac[$offset]) & 0x7F) << 24)
         | ((ord($hmac[$offset + 1]) & 0xFF) << 16)
         | ((ord($hmac[$offset + 2]) & 0xFF) << 8)
         | (ord($hmac[$offset + 3]) & 0xFF);
         
    // Modulo 10^6 reduction and zero-padding
    $otp = $dbc % 1000000;
    return str_pad((string)$otp, 6, '0', STR_PAD_LEFT);
}

function verifyMfaToken(string $secret, string $user_code): bool {
    $user_code = trim($user_code);
    if (strlen($user_code) !== 6 || !ctype_digit($user_code)) return false;
    
    $current_slice = (int)floor(time() / 30);
    
    // Sliding verification window: T-1, T, T+1 (90s tolerance)
    for ($drift = -1; $drift <= 1; $drift++) {
        $expected_code = calculate_totp_code($secret, $current_slice + $drift);
        if (hash_equals($expected_code, $user_code)) {
            return true; // Constant-time string match confirmed
        }
    }
    return false;
}
?>
```

---
<div style="page-break-after: always;"></div>

#### Listing C.2: Behavioral Risk Telemetry Engine (`ai_sentinel.php` - Excerpt)
```php
<?php
/**
 * AI Sentinel Behavioral Anomaly Telemetry Engine
 * Calculates real-time composite risk scores based on context heuristics.
 */

function calculate_session_risk_score(PDO $conn, int $user_id, string $client_ip): int {
    $risk_score = 0;
    
    // Heuristic 1: Temporal Access Variance (22:00 to 05:00 UTC+3)
    $current_hour = (int)date('G');
    if ($current_hour >= 22 || $current_hour < 5) {
        $risk_score += 25;
    }
    
    // Heuristic 2: Failure Velocity within preceding 15 minutes
    $stmt = $conn->prepare("SELECT COUNT(*) FROM audit_logs 
                            WHERE user_id = ? AND event_type LIKE '%FAIL%' 
                            AND created_at >= NOW() - INTERVAL 15 MINUTE");
    $stmt->execute([$user_id]);
    $failed_count = (int)$stmt->fetchColumn();
    $risk_score += min(50, $failed_count * 15);
    
    // Heuristic 3: Subnet Shifting / IP Velocity
    $stmt = $conn->prepare("SELECT ip_address FROM audit_logs 
                            WHERE user_id = ? AND event_type = 'AUTH_SUCCESS' 
                            ORDER BY created_at DESC LIMIT 1");
    $stmt->execute([$user_id]);
    $last_ip = $stmt->fetchColumn();
    if ($last_ip && $last_ip !== $client_ip) {
        $risk_score += 20;
    }
    
    return min(100, $risk_score);
}
?>
```

#### Listing C.3: Emergency Lockdown Controller & Eviction Handler (`dashboard.php` - Excerpt)
```php
<?php
/**
 * Emergency Lockdown State Controller & Active Session Eviction
 */

// Atomic Administrative Lockdown State Toggle
if (isset($_POST['action']) && $_POST['action'] === 'toggle_lockdown' && $_SESSION['role'] === 'admin') {
    $new_state = (int)$_POST['lockdown_state']; // 1 = Activate, 0 = Deactivate
    $stmt = $conn->prepare("UPDATE system_settings SET lockdown_active = ? WHERE setting_id = 1");
    $stmt->execute([$new_state]);
    
    $event = $new_state ? 'EMERGENCY_LOCKDOWN_ACTIVATED' : 'EMERGENCY_LOCKDOWN_LIFTED';
    $desc = "Global emergency lockdown state updated to " . ($new_state ? 'ACTIVE' : 'INACTIVE') . " by " . $_SESSION['email'];
    
    $log_stmt = $conn->prepare("INSERT INTO audit_logs (user_id, event_type, action_description, ip_address, severity) VALUES (?, ?, ?, ?, 'CRITICAL')");
    $log_stmt->execute([$_SESSION['user_id'], $event, $desc, $_SERVER['REMOTE_ADDR']]);
    
    header("Location: dashboard.php?status=lockdown_updated");
    exit();
}

// Global Enforcement & Non-Admin Session Eviction Gatekeeper
$state_check = $conn->query("SELECT lockdown_active FROM system_settings WHERE setting_id = 1")->fetchColumn();
if ($state_check && $_SESSION['role'] !== 'admin') {
    // Terminate compromised non-admin session immediately
    session_unset();
    session_destroy();
    header("Location: index.php?error=emergency_lockdown_active");
    exit();
}
?>
```

---
<div style="page-break-after: always;"></div>

### APPENDIX D: SYSTEM DEPLOYMENT & ADMINISTRATION MANUAL

#### D.1 Pre-Installation Hardware and Software Prerequisites
Ensure the target server meets the following minimum requirements:
- Dual-Core 64-bit Processor (Intel Xeon / AMD Ryzen / Core i5+).
- Minimum 8 GB RAM (16 GB Recommended).
- 50 GB Available Storage (RAID-1 SSD Recommended).
- Windows Server 2022 / Windows 11 Enterprise (x64).
- Apache 2.4.58 with `mod_ssl`, MariaDB 10.4.32, and PHP 8.2.12 runtime installed.

#### D.2 Step-by-Step Deployment Procedure

1. **Step 1: Intranet Domain and TLS Certificate Provisioning:**
   Open PowerShell as Administrator in the project root directory and execute:
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\setup_ssl_and_domain.ps1
   ```
   *Action Executed:* Generates `iam-portal.crt` and `iam-portal.key` bound to `iam.secure-defense.internal` and registers the domain in `C:\Windows\System32\drivers\etc\hosts`.

2. **Step 2: Database Initialization and Hardening:**
   Launch the MariaDB command-line client as `root`:
   ```sql
   mysql -u root -p
   ```
   Execute the initialization scripts:
   ```sql
   SOURCE C:/xampp/htdocs/IAM PROJECT/iam_schema.sql;
   SOURCE C:/xampp/htdocs/IAM PROJECT/schema_expansion.sql;
   ```
   Create the hardened least-privilege service account:
   ```sql
   CREATE USER IF NOT EXISTS 'iam_db_user'@'localhost' IDENTIFIED BY 'Starnet@SecDB2026!';
   GRANT SELECT, INSERT, UPDATE ON iam_secure_portal.* TO 'iam_db_user'@'localhost';
   FLUSH PRIVILEGES;
   ```

3. **Step 3: Web Server Configuration and Service Startup:**
   Verify that `.env` is configured with `DB_USER=iam_db_user` and `DB_PASS=Starnet@SecDB2026!`. Start the Apache and MariaDB services:
   ```batch
   START_IAM_PORTAL.bat
   ```

4. **Step 4: Administrator Onboarding and TOTP Pairing:**
   - Open a secure browser and navigate to `https://iam.secure-defense.internal/`.
   - Authenticate utilizing the initial CISO credentials (`john.njoroge@starnet.com`).
   - Scan the rendered 2D matrix QR barcode using Google Authenticator or Microsoft Authenticator.
   - Enter the generated 6-digit rolling passcode to complete cryptographic binding and enter the dashboard.
"""
