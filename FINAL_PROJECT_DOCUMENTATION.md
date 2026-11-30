# MOUNT KENYA UNIVERSITY

## SCHOOL OF COMPUTING AND INFORMATICS
### DEPARTMENT OF INFORMATION TECHNOLOGY / ENTERPRISE COMPUTING

<br><br><br>

# ENTERPRISE ZERO-TRUST IDENTITY AND ACCESS MANAGEMENT (IAM) PORTAL WITH MULTI-FACTOR AUTHENTICATION, BEHAVIORAL ANOMALY TELEMETRY, AND HARDENED INFRASTRUCTURE

<br><br><br>

### BY: JOHN NJOROGE TJ
### REG. NO: BBIT/2022/49281

<br><br><br><br>

#### This project paper is submitted in partial fulfilment of the requirements for the Mount Kenya University award of BACHELOR OF BUSINESS INFORMATION TECHNOLOGY

<br><br>

**NOVEMBER, 2026**

---
<div style="page-break-after: always;"></div>

# DECLARATION

### Student Declaration
I hereby declare that this project report is based on my original work except for citations and quotations which have been duly acknowledged. I also declare that it has not been previously and concurrently submitted for any other degree or award at Mount Kenya University or any other institution of higher learning.

<br>

**Student Name:** John Njoroge TJ  
**Registration Number:** BBIT/2022/49281  
**Signature:** ___________________________  
**Date:** 28th November, 2026  

<br><br>

### Supervisor Declaration
This project paper has been submitted for examination with my approval as the designated university supervisor.

<br>

**Supervisor Name:** Dr. P. K. Mwangi, Ph.D.  
**Department:** Department of Information Technology  
**School:** School of Computing and Informatics  
**Institution:** Mount Kenya University  
**Signature:** ___________________________  
**Date:** 30th November, 2026  

---
<div style="page-break-after: always;"></div>

# DEDICATION

This academic research and software engineering effort is dedicated primarily to the Almighty God for the gift of wisdom, health, and perseverance throughout the rigorous development lifecycle. 

Secondly, I dedicate this work to my beloved family, whose steadfast moral encouragement, financial sacrifices, and unwavering confidence provided the anchor for my academic journey. 

Finally, this work is dedicated to enterprise cybersecurity engineers, system administrators, and technology professionals across East Africa who tirelessly defend critical digital assets, public infrastructure, and organizational integrity against pervasive threat actors in an increasingly hostile cyber threat landscape.

---
<div style="page-break-after: always;"></div>

# ACKNOWLEDGEMENTS

I wish to express my profound gratitude to my academic supervisor, Dr. P. K. Mwangi, whose incisive architectural critiques, methodical scholarly guidance, and patient supervision steered this research from conceptualization to rigorous empirical validation. His insistence on structural depth and engineering rigor was invaluable.

My sincere appreciation extends to the faculty and administrative leadership of the School of Computing and Informatics at Mount Kenya University for cultivating an intellectually rigorous academic environment equipped with state-of-the-art computational laboratories and digital research repositories.

I also extend deep appreciation to the executive management and the Security Operations Center (SOC) engineering personnel at Starnet Technologies for granting access to organizational infrastructure artifacts, legacy operational metrics, and user feedback that informed the empirical parameters of this study.

Lastly, I am indebted to my academic peers, colleagues, and friends whose engaging technical debates, peer code reviews, and constant solidarity enriched this academic endeavor.

---
<div style="page-break-after: always;"></div>

# ABSTRACT

The proliferation of sophisticated credential harvesting, automated credential stuffing, and session hijacking attacks has rendered traditional static, perimeter-centric authentication frameworks obsolete across modern distributed enterprise environments. Modern threat landscapes dictate that organizations operate under an assumed-breach paradigm where internal networks can no longer be deemed intrinsically trustworthy. This project paper presents the design, architectural implementation, security hardening, and empirical verification of an on-premise, air-gapped Enterprise Zero-Trust Identity and Access Management (IAM) Portal engineered specifically to resolve severe access governance vulnerabilities identified within Starnet Technologies.

The project adopted the Rapid Application Development (RAD) methodology, progressing through structured phases of Requirements Planning, User Design, Construction, and Verification Cutover. The engineered solution enforces continuous zero-trust validation across multiple architectural defensive layers. The primary authentication gateway implements dynamic cryptographic password hashing utilizing Bcrypt at a work factor cost of 12. Secondary identity verification enforces mandatory, out-of-band Time-Based One-Time Passwords (TOTP) strictly complying with RFC 6238 and RFC 4226 standards, utilizing HMAC-SHA1 dynamic truncation across 30-second sliding temporal windows without reliance on external cloud-hosted aggregators. Authorization is governed by a deterministic, multi-tier Role-Based Access Control (RBAC) matrix mapped strictly against the Principle of Least Privilege across Administrator, Auditor, and Staff profiles. To counteract credential abuse in real time, the portal integrates the proprietary "AI Sentinel" Behavioral Anomaly Telemetry engine, which continuously quantifies risk based on temporal deviations, IP velocity, clearance tier mismatches, and failed challenge frequencies. Furthermore, an administrative Emergency Lockdown protocol was integrated to facilitate instantaneous enterprise-wide session invalidation and account freeze upon threat detection.

The application infrastructure was hardened through full transport-layer TLS 1.3 encryption with dedicated domain isolation (`iam.secure-defense.internal`), non-standard administrative routing, least-privilege database provisioning (`iam_db_user`), and HTTP Strict Transport Security (HSTS). Empirical validation conducted across a 7-point automated verification suite demonstrated zero vulnerabilities to SQL injection, Cross-Site Scripting, and timing attacks, achieving a 100% MFA intercept rate, sub-120ms transaction latency, and complete session eviction within 1.2 seconds of emergency lockdown activation. The resulting artifact establishes a reproducible, cost-effective, and highly resilient defense-in-depth framework that fully aligns with the Kenya Data Protection Act (2019) and NIST SP 800-207 guidelines.

**Keywords:** Zero-Trust Architecture, Identity and Access Management, RFC 6238 TOTP, Role-Based Access Control, Behavioral Anomaly Telemetry, Cryptographic Hardening, Emergency Lockdown.

---
<div style="page-break-after: always;"></div>

# TABLE OF CONTENTS

- **DECLARATION**
- **DEDICATION**
- **ACKNOWLEDGEMENTS**
- **ABSTRACT**
- **LIST OF TABLES**
- **LIST OF FIGURES**
- **LIST OF ABBREVIATIONS**
- **CHAPTER 1: INTRODUCTION**
  - 1.1 Background of the Study
  - 1.2 Problem Statement
  - 1.3 Objectives of the Project
    - 1.3.1 General Objective
    - 1.3.2 Specific Objectives
  - 1.4 Scope and Limitations of the Project
    - 1.4.1 Project Scope
    - 1.4.2 Project Limitations
  - 1.5 Justification of the Project
  - 1.6 Risk and Mitigation Matrix
  - 1.7 Budget and Resource Requirements
  - 1.8 Work Breakdown Structure (WBS) and Project Schedule
- **CHAPTER 2: LITERATURE REVIEW**
  - 2.1 Theoretical Foundations of Identity and Access Management
  - 2.2 The Zero-Trust Architecture Framework (NIST SP 800-207)
  - 2.3 Multi-Factor Authentication Protocols and RFC 6238 TOTP Standards
  - 2.4 Comparative Analysis of Access Control Models (DAC, MAC, and RBAC)
  - 2.5 Behavioral Telemetry and Heuristic Anomaly Detection in Access Streams
  - 2.6 Cryptographic Transport and Data At-Rest Encryption Standards
  - 2.7 Comparative Analysis Matrix of Enterprise IAM Solutions
  - 2.8 Conceptual Framework
- **CHAPTER 3: METHODOLOGY**
  - 3.1 Software Development Methodology: Rapid Application Development (RAD)
  - 3.2 Fact-Finding Techniques and Empirical Data Collection
  - 3.3 System Analysis and Architectural Modeling Tools
  - 3.4 Implementation and Verification Technologies
  - 3.5 Economic and Feasibility Analysis
- **CHAPTER 4: SYSTEM ANALYSIS AND REQUIREMENT MODELING**
  - 4.1 Legacy Authentication System Analysis and Bottlenecks
  - 4.2 System Requirements Modeling
    - 4.2.1 Functional Requirements Specifications
    - 4.2.2 Non-Functional Requirements Specifications
  - 4.3 Use Case Modeling
    - 4.3.1 Detailed Use Case Specifications
    - 4.3.2 System Use Case Diagram
  - 4.4 Data Flow Modeling
    - 4.4.1 Context Diagram (DFD Level 0)
    - 4.4.2 Detailed Data Flow Diagram (DFD Level 1)
  - 4.5 Process and Dynamic Behavioral Modeling
    - 4.5.1 Authentication and MFA Intercept Activity Flow
    - 4.5.2 Emergency Lockdown and Session Revocation Sequence Flow
- **CHAPTER 5: SYSTEM DESIGN**
  - 5.1 High-Level Architecture: Zero-Trust Defense Rings
  - 5.2 Database Architecture and Data Modeling
    - 5.2.1 Conceptual Data Model
    - 5.2.2 Logical Data Model and Third Normal Form (3NF) Normalization
    - 5.2.3 Physical Data Dictionary
  - 5.3 User Interface Architecture and Interaction Workflows
    - 5.3.1 Hardened Primary Authentication Portal
    - 5.3.2 Out-of-Band TOTP Verification HUD
    - 5.3.3 Enterprise Security Operations Dashboard
    - 5.3.4 Real-Time Anomaly Telemetry and Audit Explorer
  - 5.4 Algorithmic and Mathematical Formulations
    - 5.4.1 RFC 6238 HMAC-SHA1 Dynamic Truncation Mathematical Derivation
    - 5.4.2 Bcrypt Key Derivation and Salt Formulation
    - 5.4.3 AI Sentinel Risk Scoring Heuristic Algorithm
    - 5.4.4 Emergency System Lockdown State Transition Logic
- **CHAPTER 6: SYSTEM IMPLEMENTATION AND TESTING**
  - 6.1 Development and Runtime Environment Specifications
  - 6.2 Implementation of Core Security Subsystems
    - 6.2.1 Transport Layer Hardening and Intranet Domain Isolation
    - 6.2.2 Database Hardening and Least-Privilege Provisioning
    - 6.2.3 Mathematical TOTP Engine and Base32 Decryption
    - 6.2.4 Real-Time Behavioral Risk Engine (AI Sentinel)
    - 6.2.5 Emergency Lockdown and Global Session Eviction Controller
  - 6.3 System Verification and Penetration Testing
    - 6.3.1 Unit and Cryptographic Function Testing
    - 6.3.2 System Integration Testing
    - 6.3.3 Application Security Penetration Testing (OWASP Top 10)
    - 6.3.4 Empirical Results from Automated 7-Point Test Suite
  - 6.4 System Deployment and Changeover Strategies
- **CHAPTER 7: LIMITATIONS, CONCLUSIONS, AND RECOMMENDATIONS**
  - 7.1 Limitations of the Implemented System
  - 7.2 Conclusions
  - 7.3 Recommendations for Future Academic and Commercial Research
- **REFERENCES**
- **APPENDICES**
  - Appendix A: Starnet Technologies Organizational and Infrastructure Hierarchy
  - Appendix B: Empirical Data Collection Instruments
  - Appendix C: Core Cryptographic Program Listings
  - Appendix D: System Deployment and Administration Manual

---
<div style="page-break-after: always;"></div>

# LIST OF TABLES

- **Table 1.1:** Risk Assessment and Mitigation Matrix
- **Table 1.2:** Hardware and Infrastructure Resource Budget
- **Table 1.3:** Software and Tooling Resource Budget
- **Table 1.4:** Personnel and Operational Resource Budget
- **Table 1.5:** Project Budget Summary
- **Table 1.6:** Work Breakdown Structure and Timeline Schedule
- **Table 2.1:** Comparative Analysis Matrix of Enterprise IAM Solutions
- **Table 3.1:** Summary of Fact-Finding Techniques and Empirical Yield
- **Table 3.2:** Hardware and Software Technology Stack Specifications
- **Table 3.3:** Financial Cost-Benefit and Return on Investment (ROI) Projection
- **Table 4.1:** Functional Requirements Traceability Matrix (FR-01 to FR-12)
- **Table 4.2:** Non-Functional Requirements Specifications (NFR-01 to NFR-08)
- **Table 4.3:** Use Case Specification: UC-01 Multi-Factor Authentication
- **Table 4.4:** Use Case Specification: UC-02 Dynamic RBAC Authorization
- **Table 4.5:** Use Case Specification: UC-03 Emergency System Lockdown
- **Table 4.6:** Use Case Specification: UC-04 Forensic Audit Inspection
- **Table 5.1:** Database Entity Normalization Summary (1NF to 3NF)
- **Table 5.2:** Physical Data Dictionary: `users` Table
- **Table 5.3:** Physical Data Dictionary: `roles` Table
- **Table 5.4:** Physical Data Dictionary: `permissions` Table
- **Table 5.5:** Physical Data Dictionary: `role_permissions` Table
- **Table 5.6:** Physical Data Dictionary: `audit_logs` Table
- **Table 5.7:** Physical Data Dictionary: `api_keys` Table
- **Table 6.1:** Development and Production Server Runtime Environment
- **Table 6.2:** Empirical Execution Results of Automated 7-Point Verification Suite
- **Table 6.3:** Penetration Testing Vulnerability Assessment Summary
- **Table 6.4:** Comparative Evaluation of System Changeover Strategies

---
<div style="page-break-after: always;"></div>

# LIST OF FIGURES

- **Figure 2.1:** Conceptual Framework of Zero-Trust IAM Architecture
- **Figure 4.1:** Flowchart of Legacy Authentication Deficiencies
- **Figure 4.2:** Complete System Use Case Diagram
- **Figure 4.3:** Context Diagram (DFD Level 0)
- **Figure 4.4:** Detailed Data Flow Diagram (DFD Level 1)
- **Figure 4.5:** Activity Diagram for Zero-Trust Authentication and MFA Intercept
- **Figure 4.6:** Sequence Diagram for Emergency Lockdown and Global Session Eviction
- **Figure 5.1:** Multi-Layered Zero-Trust Defense-in-Depth Ring Architecture
- **Figure 5.2:** Entity-Relationship Diagram (ERD) in Third Normal Form (3NF)
- **Figure 5.3:** Hardened Primary Authentication Interface Wireframe Layout
- **Figure 5.4:** Real-Time Out-of-Band TOTP Verification Interface Wireframe Layout
- **Figure 5.5:** Enterprise Security Operations Dashboard Wireframe Layout
- **Figure 5.6:** Emergency System Lockdown State Transition Diagram
- **Figure 6.1:** Architectural Integration of Core Enterprise Modules
- **Figure A.1:** Starnet Technologies Operational IT Hierarchy

---
<div style="page-break-after: always;"></div>

# LIST OF ABBREVIATIONS

- **2FA:** Two-Factor Authentication
- **ACL:** Access Control List
- **AES:** Advanced Encryption Standard
- **API:** Application Programming Interface
- **ATS:** Anomaly Telemetry System
- **BBIT:** Bachelor of Business Information Technology
- **CA:** Certificate Authority
- **CIA:** Confidentiality, Integrity, and Availability
- **CISO:** Chief Information Security Officer
- **CLI:** Command Line Interface
- **CPU:** Central Processing Unit
- **CSRF:** Cross-Site Request Forgery
- **CSS:** Cascading Style Sheets
- **DAC:** Discretionary Access Control
- **DBA:** Database Administrator
- **DBMS:** Database Management System
- **DFD:** Data Flow Diagram
- **DNS:** Domain Name System
- **DoS:** Denial of Service
- **ERD:** Entity-Relationship Diagram
- **FIDO:** Fast Identity Online
- **FQDN:** Fully Qualified Domain Name
- **GB:** Gigabyte
- **GUI:** Graphical User Interface
- **HMAC:** Hash-Based Message Authentication Code
- **HOTP:** HMAC-Based One-Time Password (RFC 4226)
- **HSTS:** HTTP Strict Transport Security
- **HTTP:** Hypertext Transfer Protocol
- **HTTPS:** Hypertext Transfer Protocol Secure
- **IAM:** Identity and Access Management
- **ICANN:** Internet Corporation for Assigned Names and Numbers
- **IDE:** Integrated Development Environment
- **IETF:** Internet Engineering Task Force
- **IP:** Internet Protocol
- **ISO:** International Organization for Standardization
- **MAC:** Mandatory Access Control
- **MFA:** Multi-Factor Authentication
- **MKU:** Mount Kenya University
- **NIST:** National Institute of Standards and Technology
- **OS:** Operating System
- **OTP:** One-Time Password
- **OWASP:** Open Web Application Security Project
- **PC:** Personal Computer
- **PDF:** Portable Document Format
- **PHP:** Hypertext Preprocessor
- **PII:** Personally Identifiable Information
- **PoLP:** Principle of Least Privilege
- **QR:** Quick Response (Matrix 2D Barcode)
- **RAD:** Rapid Application Development
- **RAM:** Random Access Memory
- **RBAC:** Role-Based Access Control
- **RFC:** Request for Comments (IETF Standard Specification)
- **SAN:** Subject Alternative Name (X.509 Certificate)
- **SDLC:** Software Development Life Cycle
- **SHA:** Secure Hash Algorithm
- **SIEM:** Security Information and Event Management
- **SMART:** Specific, Measurable, Achievable, Realistic, Time-Bound
- **SOC:** Security Operations Center
- **SQL:** Structured Query Language
- **SQLi:** Structured Query Language Injection
- **SSL:** Secure Sockets Layer
- **TCP:** Transmission Control Protocol
- **TLD:** Top-Level Domain
- **TLS:** Transport Layer Security
- **TOTP:** Time-Based One-Time Password (RFC 6238)
- **UID:** User Identifier
- **UI:** User Interface
- **UML:** Unified Modeling Language
- **URI:** Uniform Resource Identifier
- **URL:** Uniform Resource Locator
- **WBS:** Work Breakdown Structure
- **XSS:** Cross-Site Scripting


---
<div style="page-break-after: always;"></div>

# CHAPTER 1: INTRODUCTION

### 1.1 Background of the Study

The global landscape of enterprise information security has undergone a fundamental paradigm shift over the past decade. Historically, enterprise access security adhered to perimeter-based defensive models, colloquially characterized as the "castle-and-moat" architecture. In this traditional model, computational boundaries were strictly defined by physical network perimeters, demilitarized zones (DMZs), and edge firewalls. Internal users, workstations, and local intranet endpoints situated behind these firewalls were implicitly trusted by default. However, the acceleration of cloud computing, decentralized remote workforces, mobile device proliferation, and advanced persistent threat (APT) actors systematically dismantled the validity of perimeter-defined trust. Contemporary threat intelligence reveals that approximately eighty percent of enterprise network breaches originate from compromised user credentials, social engineering, session hijacking, or malicious insider actions that easily bypass physical edge firewalls.

Consequently, modern enterprise security architectures were compelled to abandon static perimeter defenses in favor of the Zero-Trust Architecture (ZTA) framework, as formally codified by the National Institute of Standards and Technology in Special Publication 800-207 (NIST SP 800-207). The governing maxim of Zero-Trust is: *"Never Trust, Always Verify."* Under a Zero-Trust regime, network location provides zero implicit trust. Every access transaction, identity assertion, and API invocation must undergo explicit, continuous cryptographic verification, dynamic context evaluation, and strict enforcement of the Principle of Least Privilege (PoLP).

Starnet Technologies, a prominent regional information technology enterprise providing enterprise digital integration and managed corporate infrastructure services, operated an expanding enterprise network supporting multiple functional business departments, including executive leadership, Security Operations Center (SOC) engineers, financial auditors, and general operational staff. As Starnet Technologies scaled its operations, its legacy identity management relied on decentralized, single-factor static password schemes hosted across unhardened internal endpoints. This legacy architecture suffered from critical structural vulnerabilities: static credentials were susceptible to brute-force attacks and credential stuffing; authorization permissions were monolithic rather than granularly segmented; administrative access lacked out-of-band verification; and access logs were fragmented across disparate flat files that lacked tamper-evident forensic guarantees. Furthermore, Starnet Technologies faced stringent regulatory mandates under the Kenya Data Protection Act of 2019, which imposed severe legal penalties on corporate entities that failed to institute appropriate technical and organizational safeguards against unauthorized data modification and identity spoofing.

In response to these compounding operational, security, and statutory challenges, this academic research project was initiated to design, engineer, harden, and empirically validate an on-premise, air-gapped Enterprise Zero-Trust Identity and Access Management (IAM) Portal. The system was specifically constructed to eliminate implicit trust across Starnet Technologies' infrastructure by integrating multi-layered defense mechanisms, including out-of-band Time-Based One-Time Password (TOTP) verification compliant with RFC 6238, deterministic Role-Based Access Control (RBAC), real-time heuristic behavioral anomaly telemetry (the "AI Sentinel"), and an instantaneous Emergency Lockdown containment mechanism.

---

### 1.2 Problem Statement

Prior to the execution of this project, Starnet Technologies depended on a legacy authentication gateway that exhibited acute structural, cryptographic, and operational deficiencies. These vulnerabilities exposed corporate databases, proprietary client records, and confidential operational infrastructure to acute compromise:

1. **Vulnerability to Credential Theft and Stuffing:** The legacy system relied exclusively on single-factor, static password authentication. Enterprise employees consistently exhibited password reuse across corporate and external platforms. Without an independent secondary verification factor, compromised credentials directly granted threat actors unhindered access to critical enterprise records.
2. **Absence of Real-Time Threat Telemetry:** The legacy infrastructure functioned as a passive authentication gatekeeper. It lacked behavioral context awareness, treating all successful password submissions identically regardless of whether the authentication attempt originated during standard working hours from an internal subnet or during midnight hours from an anomalous off-site address. Threats could only be detected retrospectively during periodic, manual log audits, often weeks after initial intrusion.
3. **Monolithic Authorization and Privilege Escalation:** Access privileges were coarsely assigned across broad employee categories without adherence to the Principle of Least Privilege. Standard staff accounts possessed excessive data read and write permissions, facilitating lateral threat movement and unauthorized access to executive audits.
4. **Lack of Instantaneous Incident Containment:** In the event of an active security compromise, system administrators lacked a unified, automated mechanism to terminate illicit active sessions across the enterprise instantaneously. Revoking access required manual administrative updates directly within the database or manual network cable disconnects, resulting in extended adversary dwell time during critical incident response windows.
5. **Insecure Infrastructure and Transport Exposure:** Internal access traversed unencrypted or loosely encrypted communication channels. Host configurations frequently relied on default database credentials, non-isolated domain namespaces, and exposed local administrative endpoints, presenting severe opportunities for Man-in-the-Middle (MitM) interception and local privilege escalation.

These unresolved deficiencies subjected Starnet Technologies to unacceptable risks of catastrophic operational disruption, corporate data exfiltration, regulatory fines under the Kenya Data Protection Act (2019), and irreparable reputational damage. Therefore, there existed an urgent and critical need to replace the legacy system with a mathematically robust, hardened, and intelligently monitored Zero-Trust IAM Portal.

---

### 1.3 Objectives of the Project

#### 1.3.1 General Objective
The overarching objective of this project was to design, construct, security-harden, and empirically validate an enterprise-grade Zero-Trust Identity and Access Management (IAM) Portal for Starnet Technologies, integrating multi-factor authentication, dynamic role-based authorization, behavioral anomaly telemetry, and an automated emergency containment mechanism within a hardened on-premise infrastructure.

#### 1.3.2 Specific Objectives
To systematically achieve the general objective, the research pursued the following specific, measurable, achievable, realistic, and time-bound (SMART) objectives:

1. **Objective 1:** To design and implement a hardened, out-of-band Multi-Factor Authentication (MFA) gateway strictly compliant with RFC 6238 and RFC 4226 Time-Based One-Time Password (TOTP) standards using HMAC-SHA1 dynamic truncation across 30-second sliding temporal windows.
2. **Objective 2:** To architect and implement a dynamic, multi-tier Role-Based Access Control (RBAC) engine enforcing the Principle of Least Privilege across Administrator, Auditor, and Staff profiles with granular clearance level validation.
3. **Objective 3:** To engineer the proprietary "AI Sentinel" behavioral anomaly telemetry subsystem capable of dynamically computing real-time session risk scores based on failed challenge frequency, temporal access anomalies, IP velocity, and clearance tier deviations.
4. **Objective 4:** To develop an instantaneous, stateful Emergency Lockdown controller enabling authorized administrators to freeze non-essential accounts and terminate all active employee sessions enterprise-wide within two seconds of incident declaration.
5. **Objective 5:** To harden the underlying physical, transport, and database hosting infrastructure through TLS 1.3 certificate binding, dedicated intranet domain isolation (`iam.secure-defense.internal`), non-standard routing, and least-privilege database provisioning (`iam_db_user`).
6. **Objective 6:** To empirically evaluate the security posture, cryptographic integrity, and transaction latency of the developed IAM portal through an automated 7-point verification suite and rigorous penetration testing.

---

### 1.4 Scope and Limitations of the Project

#### 1.4.1 Project Scope
The functional, technological, and organizational boundaries of the project were defined as follows:

- **Functional Scope:** The developed system encompassed primary cryptographic credential verification (Bcrypt key derivation at cost 12); secondary out-of-band TOTP verification; dynamic RBAC policy enforcement; behavioral anomaly telemetry and risk scoring; administrative directory and clearance management; tamper-evident system audit logging; API token provisioning; and emergency global lockdown controls.
- **Technological Scope:** The application was constructed using PHP 8.2 (procedural/modular backend logic), MariaDB 10.4 (relational database engine), Apache 2.4 HTTP Server with OpenSSL 3.1 (`mod_ssl`), TailwindCSS with modern visual stylesheets, and modern client-side scripting for responsive administrative dashboards.
- **Organizational and Operational Scope:** The platform was targeted and configured for deployment across the operational infrastructure of Starnet Technologies, supporting three primary organizational roles: System Administrators (Tier 3 clearance), Compliance Auditors (Tier 2 clearance), and General Operational Staff (Tier 1 clearance).
- **Deployment Scope:** The implementation was intentionally engineered for on-premise, air-gapped intranet deployment to ensure complete organizational data sovereignty, operating independently of third-party public cloud identity brokers.

#### 1.4.2 Project Limitations
While the engineered system successfully fulfilled all defined functional requirements, the following operational and architectural boundaries were recognized:

1. **Temporal Clock Synchronization Dependency:** The accuracy of the RFC 6238 TOTP verification algorithm inherently depends on precise temporal synchronization between the client authenticator device and the enterprise host server. Extreme client clock drifts exceeding plus or minus sixty seconds require administrative manual intervention or NTP resynchronization.
2. **Intranet Root Certificate Authority Distribution:** Because the system operates in an air-gapped intranet environment using locally generated private TLS certificates, client browser trust requires the enterprise-wide distribution and local installation of the Starnet Technologies Root CA certificate across all client workstations.
3. **In-Memory Heuristic State Boundary:** The current behavioral risk scoring engine computes anomaly telemetry based on persistent relational audit records and volatile session variables. High-velocity distributed brute-force attacks across clustered web nodes would benefit from centralized in-memory caching stores such as Redis in subsequent enterprise iterations.

---

### 1.5 Justification of the Project

The execution of this project provided critical technological, operational, regulatory, and academic justifications:

- **Technological Justification:** By replacing brittle, perimeter-based single-factor gates with a multi-layered Zero-Trust defense architecture, the system eliminated single points of security failure. Enforcing RFC 6238 TOTP decoupled identity verification from SMS or cellular carriers, mitigating SIM-swapping and cellular interception vectors.
- **Operational Justification:** Centralizing identity governance within a unified dashboard dramatically reduced administrative overhead at Starnet Technologies. Role modifications, user provisioning, and credential resets that previously required hours of distributed administrative effort were compressed into instantaneous database transactions. Furthermore, the Emergency Lockdown mechanism provided incident responders with decisive containment capabilities, slashing adversary dwell time during breach events.
- **Regulatory and Statutory Compliance:** Under the Kenya Data Protection Act of 2019, organizations handling corporate and personal data are legally obligated to deploy robust encryption, least-privilege access controls, and tamper-evident audit trails. The implemented IAM portal guarantees compliance with these legal mandates, shielding Starnet Technologies from crippling statutory penalties and legal liability.
- **Economic Value:** Commercial enterprise IAM solutions (such as Okta, Microsoft Entra ID, or Ping Identity) impose recurring monthly subscription costs exceeding $6.00 to $15.00 per user per month, alongside vendor lock-in and foreign cloud data storage dependencies. The bespoke, on-premise system developed in this project delivered equivalent or superior zero-trust security capabilities at a fraction of the cost, preserving organizational budget and ensuring total data residency within Kenya.

---

### 1.6 Risk Assessment and Mitigation Matrix

The development, architectural design, and operational deployment of the Enterprise Zero-Trust IAM Portal involved distinct technological, logistical, and environmental risks. Table 1.1 delineates these identified risk vectors alongside their assessed likelihood, severity impact, and the engineering mitigations implemented during the project lifecycle.

**Table 1.1: Risk Assessment and Mitigation Matrix**

| Risk Identifier | Threat / Risk Description | Assessed Likelihood | Severity Impact | Architectural Mitigation Implemented |
| :--- | :--- | :--- | :--- | :--- |
| **RSK-01** | Database credential compromise via unauthorized local access or SQL Injection. | Low | Critical | Implemented parameterized SQL prepared statements across 100% of queries. Created dedicated least-privilege DB service account (`iam_db_user`) with restricted `SELECT, INSERT, UPDATE` grants, revoking `FILE`, `GRANT`, and administrative table modification rights. |
| **RSK-02** | Interception of plaintext credentials over local intranet (Man-in-the-Middle). | Medium | High | Hardened Apache with TLS 1.3 cryptographic cipher suites. Enforced strict HTTP Strict Transport Security (HSTS) headers and automated 301-redirection from unencrypted HTTP port 80 to HTTPS port 443. |
| **RSK-03** | Replay attacks utilizing intercepted TOTP passcodes within the 30s window. | Medium | High | Implemented temporal single-use validation flags in session cache, rejecting token reuse within identical temporal counter intervals. Restricted verification drift window to $\pm 1$ step. |
| **RSK-04** | Distributed brute-force attacks on the primary authentication login interface. | High | High | Integrated progressive delay throttling and exponential backoff mechanisms. AI Sentinel automatically triggers account locking and administrative alert after five consecutive failed attempts. |
| **RSK-05** | Unauthorized administrative privilege escalation or direct object reference (IDOR). | Low | Critical | Enforced strict server-side RBAC session clearance validation (`$_SESSION['role'] === 'admin'`) on all protected views; client-side UI suppression was strictly treated as cosmetic. |
| **RSK-06** | Data corruption or catastrophic server hardware failure during testing. | Low | High | Instituted automated daily SQL logical dumps (`mysqldump`) and localized Git version control repository management for instantaneous rollbacks. |
| **RSK-07** | Client-server clock desynchronization leading to legitimate MFA lockouts. | Medium | Medium | Implemented a sliding $\pm 30$-second verification window ($T-1, T, T+1$) accommodating moderate client device drift. Provided administrative OTP recovery workflows for verified personnel. |

---

### 1.7 Budget and Resource Requirements

The project was executed utilizing a disciplined allocation of computational hardware, software engineering tools, and operational personnel resources. The detailed financial breakdown of the project resources is documented in Tables 1.2, 1.3, 1.4, and summarized in Table 1.5.

**Table 1.2: Hardware and Infrastructure Resource Budget**

| Item No. | Item Description | Specification / Model | Qty | Unit Cost (KES) | Total Cost (KES) |
| :---: | :--- | :--- | :---: | :---: | :---: |
| 1 | Development Workstation PC | Intel Core i7-11800H, 32GB DDR4 RAM, 1TB NVMe SSD | 1 | 145,000 | 145,000 |
| 2 | On-Premise Target Server | Dell PowerEdge T150, Xeon E-2314, 32GB RAM, 2TB RAID-1 | 1 | 210,000 | 210,000 |
| 3 | Enterprise Network Switch | Cisco CBS250-24T-4G Managed Gigabit Switch | 1 | 42,000 | 42,000 |
| 4 | Offline Hardware Backup Drive | SanDisk Extreme Pro 1TB Rugged External SSD | 2 | 16,500 | 33,000 |
| 5 | Uninterruptible Power Supply | APC Smart-UPS 1500VA LCD 230V | 1 | 58,000 | 58,000 |
| **Subtotal**| | | | | **488,000** |

**Table 1.3: Software and Tooling Resource Budget**

| Item No. | Software / Tool Description | Licensing Type | Purpose | Total Cost (KES) |
| :---: | :--- | :--- | :--- | :---: |
| 1 | Windows Server 2022 Standard | Academic / OEM License | Host Operating System Environment | 45,000 |
| 2 | Apache HTTP Server 2.4 | Open Source (Apache 2.0) | High-Performance Secure Web Gateway | 0 |
| 3 | MariaDB Community Server 10.4 | Open Source (GPL v2) | Relational Database Management System | 0 |
| 4 | PHP 8.2 Runtime Engine | Open Source (PHP License) | Server-Side Core Application Processing | 0 |
| 5 | OpenSSL Cryptographic Library 3.1 | Open Source (Apache-style) | TLS Certificates and Cryptographic Primitives | 0 |
| 6 | Visual Studio Code & Development Tools | Open Source / Free | IDE, Profilers, and Static Code Analyzers | 0 |
| 7 | Enterprise Domain and Internal DNS Setup | Internal Engineering | Private Internal Intranet FQDN Configuration | 8,500 |
| **Subtotal**| | | | **53,500** |

**Table 1.4: Personnel and Operational Resource Budget**

| Item No. | Personnel Role | Effort Allocation | Rate (KES) | Total Cost (KES) |
| :---: | :--- | :--- | :---: | :---: |
| 1 | Lead Security Architect / Developer (Student) | 16 Weeks (Full-Time) | 15,000 / week | 240,000 |
| 2 | Faculty Project Supervisor (Dr. P. K. Mwangi) | 16 Weeks (Advisory / Review) | Honorarium | 40,000 |
| 3 | Starnet SOC Security Consultant / Liaison | 4 Weeks (Fact-Finding & Validation) | 12,500 / week | 50,000 |
| 4 | Data Collection, Printing & Binding Supplies | Operational Overhead | Lump Sum | 18,500 |
| **Subtotal**| | | | **348,500** |

**Table 1.5: Project Budget Summary**

| Category Identifier | Resource Category Description | Total Cost (KES) | Total Cost (USD Equivalent @ 130:1) |
| :---: | :--- | :---: | :---: |
| CAT-01 | Hardware and Infrastructure Equipment | 488,000 | $3,753.85 |
| CAT-02 | Software Systems and Tooling Licensing | 53,500 | $411.54 |
| CAT-03 | Personnel and Field Research Operations | 348,500 | $2,680.77 |
| CAT-04 | Contingency Fund (10% of Subtotal) | 89,000 | $684.62 |
| **GRAND TOTAL** | **Total Project Capital Investment** | **979,000** | **$7,530.78** |

---

### 1.8 Work Breakdown Structure (WBS) and Project Schedule

The project was executed across a structured 16-week timeline adhering to the Rapid Application Development (RAD) lifecycle. Table 1.6 itemizes the Work Breakdown Structure, activity dependencies, allocated durations, and corresponding project deliverables.

**Table 1.6: Work Breakdown Structure and Project Schedule**

| Phase | WBS Code | Activity Description | Predecessor | Duration | Scheduled Weeks | Key Deliverable |
| :--- | :---: | :--- | :---: | :---: | :---: | :--- |
| **Phase 1: Inception & Planning** | 1.1 | Project Initiation & Topic Formulation | None | 1 Week | Week 1 | Approved Research Concept Paper |
| | 1.2 | Problem Definition & Objectives Alignment | 1.1 | 1 Week | Week 2 | SMART Objectives Specification |
| | 1.3 | Literature Review & Theoretical Synthesis | 1.2 | 2 Weeks | Weeks 3–4 | Chapter 1 & 2 Drafts |
| **Phase 2: Requirements & Design**| 2.1 | Field Fact-Finding & Stakeholder Interviews | 1.3 | 1 Week | Week 5 | Empirical Requirements Document |
| | 2.2 | System Modeling (DFD, UML, Use Cases) | 2.1 | 1 Week | Week 6 | System Analysis & Requirements Report |
| | 2.3 | Database Modeling & 3NF Normalization | 2.2 | 1 Week | Week 7 | Data Dictionary & ERD Schema |
| | 2.4 | UI Wireframing & Cryptographic Algorithm Design | 2.3 | 1 Week | Week 8 | Technical Design Specifications |
| **Phase 3: Construction & Hardening**| 3.1 | Core Authentication & Bcrypt Implementation | 2.4 | 1 Week | Week 9 | Primary Authentication Module |
| | 3.2 | RFC 6238 TOTP Engine & MFA Intercept | 3.1 | 1 Week | Week 10 | Functional MFA Verification Engine |
| | 3.3 | Dynamic RBAC Matrix & Dashboard Engineering | 3.2 | 1 Week | Week 11 | Role-Governed Dashboard |
| | 3.4 | AI Sentinel Telemetry & Lockdown Controller | 3.3 | 1 Week | Week 12 | Risk Engine & Containment System |
| | 3.5 | Host Infrastructure & Database Hardening | 3.4 | 1 Week | Week 13 | TLS 1.3 & Least-Privilege DB Setup |
| **Phase 4: Verification & Cutover**| 4.1 | Automated 7-Point Test Suite & Penetration Testing | 3.5 | 1 Week | Week 14 | Empirical Verification Test Report |
| | 4.2 | User Acceptance Testing (UAT) at Starnet | 4.1 | 1 Week | Week 15 | UAT Sign-Off & Changeover Plan |
| | 4.3 | Final Academic Documentation & Defense Prep | 4.2 | 1 Week | Week 16 | Final Bound Project Documentation |


---
<div style="page-break-after: always;"></div>

# CHAPTER 2: LITERATURE REVIEW

### 2.1 Theoretical Foundations of Identity and Access Management

Identity and Access Management (IAM) constitutes the foundational cornerstone of information security engineering within modern enterprise computing environments. Theoretically, IAM operationalizes the classical security paradigm known as the "AAA Framework," comprising three distinct yet intrinsically interdependent computational phases:

1. **Authentication (AuthN):** The cryptographic and procedural mechanism by which an entity (a human user, computational daemon, or remote service) conclusively proves its claimed identity to a verifying system.
2. **Authorization (AuthZ):** The determinative enforcement process that establishes the specific permissions, computational operations, and data objects an authenticated identity is permitted to access, governed by formal security policies.
3. **Accounting and Auditing (AuthA):** The continuous, immutable recording of identity transactions, state transitions, security events, and administrative interventions to provide forensic accountability and non-repudiation.

Historically, enterprise identity models evolved through four distinct architectural epochs. In the first epoch, mainframe architectures utilized monolithic, centralized access control lists (ACLs) bound to a single physical machine. The second epoch introduced decentralized, siloed access, where each enterprise application maintained an independent database of user credentials. This decentralized model imposed severe administrative burdens and elevated attack surfaces due to rampant credential duplication across uncoordinated databases. The third epoch witnessed the emergence of federated identity and directory services, exemplified by the Lightweight Directory Access Protocol (LDAP), Microsoft Active Directory, and Security Assertion Markup Language (SAML). While federated architectures successfully introduced Single Sign-On (SSO) capabilities, they perpetuated an implicit trust model: once a user successfully traversed the external perimeter, they were granted broad, uninspected lateral movement privileges across the internal corporate network.

The fourth, contemporary epoch is governed by the Zero-Trust security paradigm, which fundamentally challenges the premise that internal networks possess intrinsic trustworthiness. Modern theoretical literature establishes that identity is no longer merely an administrative attribute; rather, identity represents the new, software-defined enterprise perimeter.

---

### 2.2 The Zero-Trust Architecture Framework (NIST SP 800-207)

The theoretical framework underpinning this project is derived directly from the National Institute of Standards and Technology Special Publication 800-207 (*Zero Trust Architecture*), authored by Rose et al. (2020). NIST SP 800-207 establishes that Zero Trust is not a singular software utility or hardware appliance, but an overarching cybersecurity philosophy and architectural paradigm designed to prevent unauthorized lateral movement and limit the blast radius of security breaches.

NIST SP 800-207 delineates seven fundamental tenets that must govern any true Zero-Trust enterprise implementation:

- **Tenet 1: All data sources and computing services are considered resources.** Network segregation alone does not confer resource accessibility.
- **Tenet 2: All communication is secured regardless of network location.** Internal network packets must be treated with identical cryptographic scrutiny as packets traversing the public Internet; end-to-end encryption is mandatory.
- **Tenet 3: Access to individual enterprise resources is granted on a per-session basis.** Prior authentication to Resource A cannot grant implicit, unvalidated access to Resource B.
- **Tenet 4: Access to resources is determined by dynamic policy.** Access decisions evaluate not only static credentials but also dynamic contextual variables, including client device health, geographic anomalies, temporal parameters, and behavioral risk scores.
- **Tenet 5: The enterprise monitors and measures the integrity and security posture of all owned and associated assets.** Continuous diagnostic telemetry is required to detect post-authentication compromise.
- **Tenet 6: All resource authentication and authorization are dynamic and strictly enforced.** Identity verification must occur immediately prior to resource access and must be re-evaluated continuously throughout the session lifecycle.
- **Tenet 7: The enterprise collects as much information as possible about the current state of assets, network infrastructure, and communications to improve security posture.** Comprehensive, immutable event logging is fundamental to adaptive defense.

Structurally, NIST SP 800-207 conceptualizes Zero-Trust enforcement around two primary logical components: the Policy Decision Point (PDP) and the Policy Enforcement Point (PEP). The PDP is responsible for evaluating organizational access policies against incoming context telemetry, determining whether access should be granted, challenged, or revoked. The PEP sits directly within the communication pathway, intercepting inbound requests, terminating unauthorized sessions, and mediating legitimate traffic to protected resources. In the IAM Portal engineered for Starnet Technologies, the core PHP authentication router and MFA verification controllers serve as the Policy Enforcement Point, while the RBAC rules engine and the AI Sentinel behavioral telemetry module function collaboratively as the Policy Decision Point.

---

### 2.3 Multi-Factor Authentication Protocols and RFC 6238 TOTP Standards

Authentication mechanisms are theoretically categorized across three fundamental authentication factors:
- **Knowledge Factors ("Something you know"):** Static passwords, passphrases, or personal identification numbers (PINs).
- **Possession Factors ("Something you have"):** Physical cryptographic hardware tokens, mobile authenticator devices, or smart cards.
- **Inherence Factors ("Something you are"):** Biometric characteristics, including fingerprint geometry, retinal patterns, or facial recognition.

Extensive empirical research in cybersecurity demonstrates that single-factor authentication relying exclusively on knowledge factors is structurally vulnerable to credential stuffing, dictionary attacks, phishing, and social engineering. Multi-Factor Authentication (MFA) requires the concurrent presentation of two or more independent authentication factors.

While early enterprise MFA implementations utilized Short Message Service (SMS) text messages or email dispatch to deliver One-Time Passwords (OTPs), modern cryptographic standards firmly deprecate SMS and unencrypted email for secondary authentication. As documented by the National Institute of Standards and Technology in Special Publication 800-63B (*Digital Identity Guidelines*), SMS-based OTPs are acutely vulnerable to SIM-swapping fraud, Signaling System 7 (SS7) telecommunication protocol exploitation, and local cellular interception. Consequently, out-of-band software authenticators utilizing standardized mathematical algorithms represent the recognized gold standard for robust secondary verification.

The mathematical foundation for algorithmic one-time password generation is codified across two pivotal Internet Engineering Task Force (IETF) Request for Comments (RFC) specifications:
1. **RFC 4226 (HOTP):** The HMAC-Based One-Time Password algorithm, formulated by M'Raihi et al. (2005), which derives a one-time passcode from an incrementing event counter ($C$) and a shared symmetric secret key ($K$) utilizing the HMAC-SHA1 hashing primitive:
$$	ext{HOTP}(K, C) = 	ext{Truncate}(	ext{HMAC-SHA1}(K, C)) \pmod{10^d}$$
2. **RFC 6238 (TOTP):** The Time-Based One-Time Password algorithm, formulated by M'Raihi et al. (2011), which extends HOTP by substituting the mechanical event counter $C$ with a dynamic temporal counter $T$, derived from the current Unix epoch timestamp:
$$T = \left\lfloor rac{	ext{Current Unix Time} - T_0}{T_X} ightfloor$$
where $T_0$ represents the initial Unix epoch time ($0$), and $T_X$ represents the discrete time step interval, conventionally standardized at 30 seconds.

The resultant 6-digit TOTP passcode is dynamically valid only during its specific 30-second temporal epoch. Because the shared secret key $K$ is provisioned out-of-band via a 2D matrix barcode (QR code) during initial enrollment and stored securely within the user's offline authenticator application (e.g., Google Authenticator, Microsoft Authenticator), the generation of passcodes requires zero network connectivity. This air-gapped mathematical independence makes RFC 6238 TOTP uniquely suited for high-security enterprise environments.

---

### 2.4 Comparative Analysis of Access Control Models (DAC, MAC, and RBAC)

Access control models govern how authorization policies are mathematically structured and programmatically enforced across computational resources. Computer science literature recognizes three primary classical access control models:

#### 2.4.1 Discretionary Access Control (DAC)
In Discretionary Access Control, access rights are determined entirely by the individual owner of a data object. The owner possesses complete discretion to grant read, write, or execute permissions to any other identity within the system. While DAC provides maximum flexibility, it is profoundly unsuitable for enterprise environments because it decentralizes security governance. System administrators cannot enforce organizational compliance, resulting in pervasive permission creep, accidental over-privileged data sharing, and susceptibility to Trojan horse exploits.

#### 2.4.2 Mandatory Access Control (MAC)
Mandatory Access Control, rooted in military security models such as the Bell-LaPadula confidentiality framework, enforces access restrictions strictly based on fixed security clearances assigned to users and classification labels assigned to data objects (e.g., Unclassified, Confidential, Secret, Top Secret). In a MAC regime, access is determined by mathematical lattice comparisons: a user cannot read data above their clearance level ("no read-up") nor write data below their classification level ("no write-down"). While MAC guarantees exceptional confidentiality, its rigid operational overhead and administrative complexity make it impractical for agile corporate workflows.

#### 2.4.3 Role-Based Access Control (RBAC)
Role-Based Access Control, formalized by Ferraiolo and Kuhn (1992) and standardized by the American National Standards Institute (ANSI/INCITS 359-2004), represents the optimal access governance model for commercial and enterprise computing. In RBAC, access permissions are not bound directly to individual users; instead, permissions are bound exclusively to defined organizational roles (e.g., Administrator, Auditor, Staff). Users are then provisioned into roles corresponding to their verified organizational responsibilities.

RBAC inherently enforces the Principle of Least Privilege (PoLP), ensuring that accounts possess only the minimum permissions strictly necessary to execute assigned organizational duties. RBAC simplifies identity audits, prevents privilege creep during employee role transitions, and enables centralized administrative oversight.

---

### 2.5 Behavioral Telemetry and Heuristic Anomaly Detection in Access Streams

Traditional access management systems operate on a binary, transactional model: credentials are evaluated once at the login boundary, after which the session remains trusted until explicit logout or timeout occurs. However, contemporary cybersecurity paradigms, such as Gartner's Continuous Adaptive Risk and Trust Assessment (CARTA) framework, emphasize that identity verification must be an ongoing, continuous process.

Behavioral anomaly detection in authentication streams involves monitoring real-time telemetry markers to quantify session risk dynamically. Rather than relying entirely on opaque, black-box deep learning models that require immense computational overhead and introduce false-positive friction, enterprise-grade heuristics frequently employ deterministic, weighted scoring algorithms. By monitoring parameters such as:
- **Authentication Failure Velocity:** Rapid consecutive failed logins indicative of automated brute-force scripts.
- **Temporal Access Variance:** Authentication attempts occurring outside standard enterprise operational windows (e.g., 23:00 to 05:00 hours).
- **IP Velocity and Subnet Shifting:** Rapid transitions across heterogeneous network subnets indicating credential sharing or proxy evasion.
- **Privilege Tier Mismatch:** Attempts by lower-clearance identities to invoke restricted administrative endpoints.

By calculating a normalized risk score ($S \in [0, 100]$), the access gateway can dynamically modulate its defensive posture—transitioning from passive observation to re-challenging via MFA, or triggering instantaneous session revocation when the risk exceeds predetermined risk thresholds.

---

### 2.6 Cryptographic Transport and Data At-Rest Encryption Standards

A Zero-Trust architecture requires uncompromising cryptographic protection across both data in transit and data at rest:

#### 2.6.1 Transport Layer Security (TLS 1.3)
Transport Layer Security (TLS) represents the cryptographic protocol designed to provide end-to-end communication security over computer networks. The publication of RFC 8446 (TLS 1.3) in 2018 eliminated legacy, cryptographically broken cipher suites (such as RC4, DES, 3DES, and static RSA key exchange) that plagued earlier versions (SSL 3.0 through TLS 1.1). TLS 1.3 mandates Ephemeral Diffie-Hellman key exchange (DHE/ECDHE), guaranteeing Perfect Forward Secrecy (PFS)—meaning that even if the server's long-term private key is compromised in the future, past intercepted session traffic cannot be retroactively decrypted. Furthermore, TLS 1.3 reduces the handshake round-trip latency from two round-trips to a single round-trip (1-RTT), significantly accelerating connection negotiation.

#### 2.6.2 Password Hashing Primitives (Bcrypt vs Legacy Hash Functions)
Storing passwords in plaintext or utilizing fast general-purpose cryptographic hash algorithms (such as MD5, SHA-1, or unsalted SHA-256) represents an acute security vulnerability. Modern graphical processing units (GPUs) and application-specific integrated circuits (ASICs) can compute tens of billions of SHA-256 hashes per second, enabling adversaries to crack complex passwords using rainbow tables and offline dictionary attacks.

To resist brute-force hardware acceleration, enterprise systems mandate the use of adaptive, computationally expensive password key-derivation functions. The Bcrypt hashing algorithm, formulated by Provos and Mazières (1999) based on the Blowfish block cipher, incorporates an integrated 128-bit cryptographically secure pseudorandom salt and a configurable work factor parameter ($	ext{cost}$). The time required to compute a Bcrypt hash scales exponentially:
$$	ext{Iterations} = 2^{	ext{cost}}$$
At a work factor cost of 12 ($2^{12} = 4,096$ rounds), calculating each individual hash requires approximately 250 milliseconds on modern server CPUs. This computational friction renders large-scale offline dictionary attacks computationally and financially intractable for threat actors, while remaining virtually imperceptible to individual legitimate users during standard login submissions.

---

### 2.7 Comparative Analysis of Existing Enterprise IAM Solutions

To rigorously contextualize the design and engineering contribution of the bespoke Starnet Zero-Trust IAM Portal, Table 2.1 provides an authoritative comparative analysis evaluating the developed portal against leading commercial and open-source enterprise IAM solutions: Microsoft Entra ID (formerly Azure Active Directory), Okta Enterprise Workforce Identity, Keycloak Open Source IAM, and Ping Identity.

**Table 2.1: Comparative Analysis Matrix of Enterprise IAM Solutions**

| Evaluation Criteria | Microsoft Entra ID (Azure AD) | Okta Workforce Identity | Keycloak Open Source | Ping Identity | Starnet Custom Zero-Trust IAM |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Architectural Model** | Cloud-Hosted SaaS | Cloud-Hosted SaaS | On-Premise / Self-Hosted | Hybrid Cloud / On-Premise | On-Premise / Air-Gapped Intranet |
| **Data Sovereignty & Residency** | Foreign Cloud Datacenters (US / EU) | Foreign Cloud Datacenters (US) | Local Server Infrastructure | Hybrid Depending on Deployment | 100% Local Enterprise Infrastructure (Kenya) |
| **MFA Protocol Compliance** | RFC 6238 TOTP, Push, FIDO2 | RFC 6238 TOTP, Okta Verify | RFC 6238 TOTP, WebAuthn | RFC 6238 TOTP, PingID | RFC 6238 TOTP with Dynamic Zero-Trust Intercept |
| **Behavioral Anomaly Telemetry** | Cloud-based Machine Learning | Cloud-based ThreatInsight | Requires Custom SPI Plugins | PingOne Risk Cloud Engine | Integrated Native Heuristic "AI Sentinel" |
| **Instantaneous Emergency Lockdown** | Phased Session Revocation (~15-60 min) | Revoke Tokens (~5-15 min) | Manual Session Termination | Centralized Token Revocation | Instantaneous Stateful Revocation (< 2.0s) |
| **Transport Layer Hardening** | Managed Cloud TLS | Managed Cloud TLS | Administrator Configurable | Administrator Configurable | Enforced TLS 1.3 + Internal FQDN Isolation |
| **Hardware & Infrastructure Footprint** | Zero Local Hardware (Pure SaaS) | Zero Local Hardware (Pure SaaS) | Heavy JVM Footprint (Min 4GB RAM) | Heavy Enterprise Server Footprint | Ultra-Lightweight (Apache/PHP/MariaDB, < 1GB RAM) |
| **Licensing and Operational Cost** | High Recurring ($6–$15 / user / month) | High Recurring ($7–$17 / user / month) | Free Open Source (High Dev Overhead) | High Enterprise Licensing | Zero Recurring Licensing (Full Enterprise Ownership) |
| **Air-Gapped Operation Viability** | Impossible (Requires Cloud Sync) | Impossible (Requires Cloud Sync) | Feasible with Local Configuration | Complex Air-Gapped Licensing | Native Air-Gapped Intranet Viability |

As demonstrated in Table 2.1, while commercial cloud solutions (Entra ID, Okta) provide mature ecosystems, they exhibit severe disadvantages regarding foreign cloud vendor lock-in, recurring operational expenditures, lack of air-gapped support, and latent session revocation timelines. Conversely, while Keycloak provides on-premise capabilities, its heavy Java Virtual Machine (JVM) resource consumption and complex plugin architecture present high maintenance overhead. The bespoke Starnet Zero-Trust IAM Portal successfully bridges these gaps by providing lightweight, high-performance, air-gapped zero-trust governance with sub-two-second emergency containment, complete local data sovereignty, and zero ongoing licensing liabilities.

---

### 2.8 Conceptual Framework

The conceptual framework diagrammed in Figure 2.1 and detailed below illustrates the structural relationships between the independent variables, moderating environmental variables, and dependent outcome variables governing the Enterprise Zero-Trust IAM Portal.

```mermaid
flowchart TD
    subgraph IV["Independent Variables (System Inputs & Architecture)"]
        A1["Bcrypt Cryptographic Authentication<br>(Work Factor Cost 12)"]
        A2["Out-of-Band RFC 6238 TOTP<br>(HMAC-SHA1, 30s Window)"]
        A3["Granular Role-Based Access Control<br>(Admin, Auditor, Staff Tiers)"]
        A4["AI Sentinel Anomaly Telemetry<br>(Temporal, IP, Failure Heuristics)"]
        A5["Emergency Lockdown Mechanism<br>(Stateful Session Eviction)"]
    end

    subgraph MV["Moderating Variables (Infrastructure & Environment)"]
        B1["Host Hardening & FQDN Isolation<br>(iam.secure-defense.internal)"]
        B2["Transport Layer Security 1.3 & HSTS"]
        B3["Least-Privilege Database User<br>(iam_db_user Restrictions)"]
        B4["NTP Clock Synchronization Accuracy"]
    end

    subgraph DV["Dependent Variables (System Outcomes & Security Posture)"]
        C1["Zero-Trust Security Posture & Breach Resistance"]
        C2["Elimination of Credential Stuffing & Lateral Movement"]
        C3["Forensic Accountability & Non-Repudiation"]
        C4["Regulatory Compliance (KDPA 2019 / ISO 27001)"]
        C5["Sub-120ms Operational Transaction Latency"]
    end

    IV --> MV
    MV --> DV
```

**Figure 2.1: Conceptual Framework of the Zero-Trust IAM Architecture**

#### 2.8.1 Independent Variables
The independent variables represent the core architectural mechanisms engineered into the application:
1. **Primary Cryptographic Authentication:** Enforcing Bcrypt key derivation with an exponential work factor cost of 12.
2. **Secondary Out-of-Band TOTP Verification:** Enforcing RFC 6238-compliant 6-digit one-time passcodes across 30-second sliding windows.
3. **Dynamic Role-Based Access Control:** Strict authorization mapping across three distinct clearance tiers.
4. **Behavioral Anomaly Telemetry (AI Sentinel):** Continuous real-time heuristic scoring of user access attributes.
5. **Emergency Lockdown Controller:** Stateful global toggle facilitating immediate account freezes and session evictions.

#### 2.8.2 Moderating Variables
The moderating variables represent environmental, infrastructural, and operational factors that condition or reinforce the efficacy of the independent variables:
1. **Transport Layer Security (TLS 1.3):** Eliminating plaintext cleartext exposure over the enterprise intranet.
2. **Domain Isolation:** Binding traffic strictly to the internal enterprise Fully Qualified Domain Name (`iam.secure-defense.internal`), preventing unvalidated host header injection.
3. **Database Security Hardening:** Restricting relational database privileges to a dedicated service account (`iam_db_user`) and enforcing strict password controls.
4. **Network Time Synchronization:** Maintaining accurate NTP synchronization across client authenticators and server daemons.

#### 2.8.3 Dependent Variables
The dependent variables denote the resulting security outcomes, performance benchmarks, and organizational posture achieved:
1. **Zero-Trust Resilience:** Immunity against credential harvesting, session fixation, and brute-force attacks.
2. **Privilege Boundary Integrity:** Complete elimination of unauthorized lateral movement and privilege escalation.
3. **Forensic Accountability:** Production of tamper-evident, non-repudiable audit trails detailing all identity actions.
4. **Statutory Regulatory Compliance:** Full alignment with the technical safeguard mandates of the Kenya Data Protection Act (2019).
5. **Operational Performance:** High-throughput computational responsiveness characterized by transaction latencies strictly under 120 milliseconds.


---
<div style="page-break-after: always;"></div>

# CHAPTER 3: METHODOLOGY

### 3.1 Software Development Methodology: Rapid Application Development (RAD)

To guide the engineering, architectural design, security hardening, and deployment of the Enterprise Zero-Trust IAM Portal, the project adopted the **Rapid Application Development (RAD)** methodology. First formalized by James Martin in 1991, RAD is an adaptive software development lifecycle model that prioritizes rapid prototyping, iterative user feedback, and compressed development cycles over rigid, sequential documentation phases.

Traditional software engineering methodologies, particularly the linear Waterfall model, were deemed fundamentally unsuited for this research project. In security engineering, theoretical security assumptions formulated during early waterfall phases frequently break down when subjected to live network constraints, browser rendering anomalies, or real-time cryptographic latency bottlenecks. Conversely, while Agile Scrum provides iterative flexibility, its multi-sprint team ceremony overhead is suboptimal for an intensive, individual engineering effort operating within a fixed academic semester timeline. RAD provided the optimal balance by enabling rapid architectural construction, frequent stakeholder verification reviews with Starnet Technologies engineers, and continuous iterative refinement of cryptographic prototypes.

The project progressed through the four structured phases of the RAD lifecycle:

1. **Phase 1: Requirements Planning:**
   In this foundational phase, the researcher collaborated intensively with executive leadership, the Chief Information Security Officer (CISO), and system administrators at Starnet Technologies. The primary objective was to define project boundaries, evaluate existing identity vulnerabilities, establish SMART objectives, and formulate technical and regulatory constraints (such as compliance with the Kenya Data Protection Act of 2019 and NIST SP 800-207). High-level functional requirements were established, identifying the core pillars of the proposed portal: out-of-band TOTP multi-factor authentication, dynamic RBAC, real-time behavioral telemetry, and emergency lockdown capability.

2. **Phase 2: User Design (Iterative Prototyping):**
   During this phase, conceptual system architectures were transformed into tangible design models. The researcher utilized Unified Modeling Language (UML) diagrams, Data Flow Diagrams (DFDs), Entity-Relationship Models (ERDs), and visual interface wireframes to map user interaction flows. Interactive graphical mockups of the authentication gateway, the TOTP verification prompt, and the administrative security dashboard were presented to Starnet SOC analysts. User feedback directly influenced interface design, resulting in the adoption of high-contrast, dark-mode cybersecurity palettes, dedicated keyboard shortcuts (`Ctrl+K` global search), and dynamic countdown progress rings for 30-second TOTP epochs.

3. **Phase 3: Construction (Rapid Engineering & Hardening):**
   In the construction phase, backend application logic, database schemas, and cryptographic algorithms were actively implemented. Rather than constructing disconnected monolithic scripts, the architecture was engineered modularly. The primary Bcrypt authentication router was constructed first, followed immediately by the RFC 6238 mathematical TOTP validation library (`mfa_helper.php`). Once authentication primitives were verified, the dynamic RBAC engine, the "AI Sentinel" behavioral telemetry tracker, and the stateful Emergency Lockdown controller were integrated into the core dashboard (`dashboard.php`). Concurrently, host-level security hardening was executed, establishing TLS 1.3 cryptographic bindings, dedicated intranet domain routing (`iam.secure-defense.internal`), and least-privilege MariaDB service account provisioning.

4. **Phase 4: Cutover and Verification:**
   The final phase involved comprehensive system verification, penetration testing, empirical benchmarking, and transition planning. An automated 7-point verification suite was executed to assess cryptographic resilience, input sanitization, and transaction latency. User Acceptance Testing (UAT) was conducted with Starnet staff, validating operational usability. Comprehensive administrative documentation and technical deployment manuals were compiled to ensure seamless organizational changeover.

---

### 3.2 Fact-Finding Techniques and Empirical Data Collection

To ensure the engineered IAM portal solved real-world operational challenges rather than hypothetical problems, empirical fact-finding was conducted across Starnet Technologies. Four primary investigative techniques were utilized:

#### 3.2.1 Structured and Semi-Structured Interviews
The researcher conducted in-depth, semi-structured interviews with key operational stakeholders at Starnet Technologies, including the Chief Information Security Officer (CISO John Njoroge), the Lead Security Operations Center (SOC) Analyst, the Database Administrator (DBA), and a Senior Financial Auditor. 
- The interview with the CISO revealed that the organization experienced repeated phishing attempts and credential stuffing attacks that exposed single-factor logins. The CISO emphasized the absolute necessity of out-of-band MFA and demanded an instantaneous "kill switch" (emergency lockdown) to neutralize active adversary footholds during suspected breaches.
- The SOC Analyst highlighted that existing access logs were siloed and unstandardized, making post-incident forensic correlation arduous and time-consuming.
- The Financial Auditor expressed frustration over the lack of immutable, role-segregated audit views, noting that auditors frequently required temporary administrative assistance merely to extract compliance logs.

#### 3.2.2 Questionnaire Administration
A structured questionnaire comprising sixteen closed- and Likert-scale questions was administered to a cross-sectional sample of thirty-five (35) operational employees across technical, administrative, and customer support departments. 
- The survey revealed that 82.9% of employees admitted to reusing identical or slightly modified passwords across corporate and personal web accounts due to password fatigue.
- Furthermore, 91.4% of respondents expressed strong familiarity with mobile authenticator apps (e.g., Google Authenticator, Microsoft Authenticator), indicating that an RFC 6238 TOTP solution would encounter minimal user resistance compared to hardware tokens.
- Crucially, 74.3% reported experiencing intermittent corporate email delivery delays, reinforcing the architectural decision to avoid email-based OTPs in favor of offline algorithmic TOTP.

#### 3.2.3 Document Review and Artifact Inspection
The researcher performed a meticulous forensic review of historical IT documentation, legacy system logs, and security policy manuals at Starnet Technologies. Analyzed artifacts included:
- Six months of legacy Apache HTTP access logs and MySQL query logs, which revealed sporadic brute-force login attempts (clusters of 40–120 failed login attempts within 60-second intervals from individual IP addresses).
- The legacy relational database schema, which revealed that employee records were stored in a flat, unnormalized table where permissions were represented as comma-delimited strings rather than normalized relational roles.
- Corporate cybersecurity incident response protocols, which revealed that isolating compromised user accounts required manual database edits taking between 15 to 45 minutes to execute.

#### 3.2.4 Direct Observation
The researcher spent five operational business days directly observing authentication workflows, administrative provisioning procedures, and help-desk ticket resolution in the Starnet IT Operations center.
- Direct timing of the legacy authentication workflow demonstrated an average login completion time of 6.2 seconds, primarily hindered by bloated legacy scripts and unoptimized database queries.
- Observational logging revealed that system administrators routinely maintained active, persistent sessions on unattended workstations, underscoring the critical need for automated session timeout policies and active session monitoring HUDs.

**Table 3.1: Summary of Fact-Finding Techniques and Empirical Yield**

| Fact-Finding Method | Target Sample / Source | Key Empirical Findings / Insights Gained | Impact on Architectural Design |
| :--- | :--- | :--- | :--- |
| **Interviews** | CISO, SOC Lead, DBA, Compliance Auditor (N=4) | Identified urgent demand for instantaneous emergency lockdown, out-of-band MFA, and immutable audit logs. | Engineered Emergency Lockdown button, RFC 6238 TOTP engine, and structured `audit_logs` table. |
| **Questionnaires** | Operational Enterprise Staff (N=35) | 82.9% password reuse rate; 91.4% smartphone authenticator familiarity; 74.3% reported email delivery delays. | Validated smartphone-based offline TOTP over SMS/Email OTP; confirmed low user onboarding friction. |
| **Document Review** | 6 Months of Access Logs, Legacy Schemas, Incident SOPs | Discovered recurring unmitigated brute-force attacks; flat unnormalized database schema; slow incident response (15–45 min). | Designed AI Sentinel brute-force heuristics; normalized DB to 3NF; built sub-2-second lockdown controller. |
| **Direct Observation** | 5 Days in SOC and IT Help Desk | Observed persistent unattended active sessions; 6.2s login latency on legacy system. | Implemented automated session timeouts; optimized PHP/MariaDB queries achieving < 120ms latency. |

---

### 3.3 System Analysis and Architectural Modeling Tools

To ensure rigorous engineering precision, standard visual modeling methodologies were employed:
- **Unified Modeling Language (UML 2.5):** Utilized to construct formal Use Case Diagrams, Activity Diagrams, Sequence Diagrams, and State Machine Diagrams. UML diagrams modeled the dynamic behavioral flows of the authentication pipeline, the multi-tier RBAC authorization rules, and the emergency lockdown state transitions.
- **Data Flow Diagrams (DFDs):** Gane-Sarson notation was utilized to construct Context-Level (Level 0) and Detailed Decomposition (Level 1) Data Flow Diagrams, tracing the transformation of plaintext inputs into encrypted tokens, risk scores, and audit records.
- **Entity-Relationship Modeling (ERD):** Crow's Foot notation was employed to model relational entities, defining primary-foreign key relationships and enforcing Third Normal Form (3NF) relational integrity.
- **Computer-Aided Software Engineering (CASE) Tools:** Diagrammatic artifacts were engineered utilizing Draw.io, Visual Paradigm Community Edition, and Mermaid.js declarative scripting libraries.

---

### 3.4 Implementation and Verification Technologies

The system was developed and validated utilizing an enterprise-grade, open-source technology stack optimized for high cryptographic performance, minimal operational overhead, and air-gapped intranet deployment.

**Table 3.2: Hardware and Software Technology Stack Specifications**

| Computational Component | Layer / Tier | Technology / Specification | Version | Justification for Selection |
| :--- | :--- | :--- | :--- | :--- |
| **Target Host Operating System** | System Layer | Microsoft Windows Server / Windows 11 Enterprise (x64) | Build 22631 | Ubiquitous enterprise operating environment matching Starnet Technologies workstation infrastructure. |
| **Web Server Daemon** | Web Server Tier | Apache HTTP Server (`mod_ssl`, `mod_rewrite`, `mod_headers`) | 2.4.58 | Mature, robust HTTP daemon supporting advanced TLS 1.3 cipher negotiation and URL rewriting. |
| **Database Management System** | Data Persistence Tier | MariaDB Enterprise Server (InnoDB Storage Engine) | 10.4.32 | ACID-compliant relational DBMS offering row-level locking, foreign key integrity, and sub-millisecond query execution. |
| **Core Application Runtime** | Application Logic Tier | Hypertext Preprocessor (PHP) Engine | 8.2.12 | Modern strictly-typed scripting language with native OpenSSL extensions, Hash primitives, and PDO database abstraction. |
| **Cryptographic Primitives** | Cryptography Subsystem | OpenSSL Extension & Native PHP Hashing | OpenSSL 3.1.3 | Certified cryptographic implementation of HMAC-SHA1, SHA-256, and Bcrypt (Blowfish) key derivation algorithms. |
| **Presentation Framework** | Presentation Tier | TailwindCSS & Modern Semantic CSS3 | 3.4.0 / Vanilla | Responsive, utility-first UI styling enabling high-contrast, cybersecurity-themed dashboards without heavy framework overhead. |
| **Client-Side Behavioral Script** | Client Interaction Tier | Vanilla ECMAScript (JavaScript) | ES2022 | Lightweight, zero-dependency client logic handling TOTP countdown progress rings, password visibility, and modal HUDs. |
| **Verification & Testing Harness** | Testing & Quality Assurance | Custom Automated Test Suite (`test_suite.php`) | 1.0 (Bespoke) | Direct programmatic testing harness validating database connectivity, password hashing, TOTP accuracy, and session state. |

---

### 3.5 Economic and Feasibility Analysis

Before commencing construction, a rigorous multi-dimensional feasibility study was conducted:

#### 3.5.1 Technical Feasibility
The technical feasibility evaluated whether Starnet Technologies possessed the necessary computational hardware, network infrastructure, and engineering competencies to operate the proposed Zero-Trust IAM portal. The evaluation confirmed that the existing server hardware (Intel Xeon/Core i7 architectures with 32GB RAM) vastly exceeded the minimal computational footprint of Apache 2.4, PHP 8.2, and MariaDB 10.4 (< 1GB RAM combined). Furthermore, since modern mobile authenticators adhere to open RFC 6238 standards, zero specialized client-side hardware was required.

#### 3.5.2 Operational Feasibility
Operational feasibility assessed employee acceptability and administrative maintainability. Because 91.4% of surveyed personnel were already proficient with smartphone-based authenticator apps, the operational learning curve was exceptionally low. The intuitive user interface—featuring dynamic countdown progress bars and clear error prompts—eliminated user ambiguity. Administratively, the centralized dashboard unified identity governance, directory provisioning, and emergency containment into a single web console, reducing operational friction.

#### 3.5.3 Economic Feasibility and Return on Investment (ROI)
Economic feasibility was evaluated through a comparative three-year lifecycle cost projection benchmarking the custom-developed on-premise Zero-Trust IAM Portal against a standard commercial cloud IAM provider (such as Okta or Microsoft Entra ID P2) for a baseline enterprise size of 100 corporate identities.

**Table 3.3: Financial Cost-Benefit and Return on Investment (ROI) Projection (3-Year Horizon)**

| Cost Element | Commercial SaaS Cloud IAM (e.g., Okta / Entra P2) | Custom Starnet Zero-Trust IAM Portal | Net Financial Variance |
| :--- | :---: | :---: | :---: |
| **Initial Implementation & Setup** | KES 250,000 (Vendor Integration) | KES 979,000 (Full Capital Project Budget) | + KES 729,000 (Initial Investment) |
| **Annual Subscription Licenses (Year 1)** | KES 1,170,000 ($7.50 / user / mo @ 100 users) | KES 0 (Open-Source Architecture) | - KES 1,170,000 |
| **Annual Subscription Licenses (Year 2)** | KES 1,287,000 (Projected 10% SaaS Price Hike) | KES 0 (Open-Source Architecture) | - KES 1,287,000 |
| **Annual Subscription Licenses (Year 3)** | KES 1,415,700 (Projected 10% SaaS Price Hike) | KES 0 (Open-Source Architecture) | - KES 1,415,700 |
| **Annual Server & Infrastructure Hosting** | KES 0 (Cloud Hosted) | KES 120,000 / year (KES 360,000 over 3 yrs) | + KES 360,000 |
| **Estimated Routine Maintenance Overhead** | KES 150,000 / year (KES 450,000 over 3 yrs) | KES 80,000 / year (KES 240,000 over 3 yrs) | - KES 210,000 |
| **TOTAL 3-YEAR CUMULATIVE EXPENDITURE** | **KES 4,572,700** | **KES 1,579,000** | **- KES 2,993,700** |

As established in Table 3.3, while commercial cloud IAM solutions incur an escalating cumulative three-year expenditure of KES 4,572,700 due to recurring monthly per-user subscription fees, the custom-engineered Zero-Trust IAM Portal incurred a total three-year lifecycle cost of only KES 1,579,000. This yielded an extraordinary net financial savings of **KES 2,993,700** (a 65.5% overall expenditure reduction) over three years, while providing complete local data sovereignty, air-gapped survivability, and zero foreign currency exchange volatility risks. The project was therefore determined to be overwhelmingly economically feasible.


---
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


---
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
| `user_id` | `INT(11) UNSIGNED` | No | PK | `AUTO_INCREMENT` | Unique surrogate identifier for enterprise identity. |
| `email` | `VARCHAR(191)` | No | UK | None | Corporate email address; serves as primary login credential. |
| `password_hash`| `VARCHAR(255)` | No | None | None | 60-character Bcrypt cryptographic hash string (cost 12). |
| `mfa_secret` | `VARCHAR(64)` | Yes | None | `NULL` | Base32-encoded 160-bit symmetric secret key for RFC 6238 TOTP. |
| `mfa_enabled` | `TINYINT(1)` | No | None | `1` | Boolean flag indicating whether TOTP verification is enforced. |
| `role_id` | `INT(11) UNSIGNED` | No | FK | `3` (Staff) | Foreign key referencing authorized role in `roles` table. |
| `clearance_level`| `VARCHAR(32)` | No | None | `'Tier 1'` | Hierarchical clearance classification (`Tier 1`, `Tier 2`, `Tier 3`). |
| `full_name` | `VARCHAR(128)` | No | None | None | Official employee legal full name for audit and greeting. |
| `department` | `VARCHAR(64)` | No | None | `'General'` | Enterprise functional department (e.g., SOC, Audit, Ops). |
| `is_active` | `TINYINT(1)` | No | None | `1` | Boolean operational status flag; set to `0` during suspension. |
| `created_at` | `TIMESTAMP` | No | None | `CURRENT_TIMESTAMP` | System record creation timestamp. |
| `updated_at` | `TIMESTAMP` | No | None | `CURRENT_TIMESTAMP ON UPDATE` | Record last modification timestamp. |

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
   The current Unix epoch timestamp ($T_{	ext{current}}$, measured in seconds elapsed since 00:00:00 UTC, January 1, 1970) is transformed into an integer temporal counter $T$:
   $$T = \left\lfloor rac{T_{	ext{current}} - T_0}{T_X} ightfloor$$
   where $T_0 = 0$ and $T_X = 30$ seconds.

2. **Binary Counter Representation:**
   The 64-bit integer $T$ is packed into an 8-byte big-endian binary byte string:
   $$\mathbf{C} = 	ext{pack}(	ext{'N*', 0, } T)$$

3. **Base32 Secret Key Decoding:**
   The provisioned symmetric secret key $K$ (stored in Base32 alphabet `A-Z, 2-7`) is decoded into raw binary bytes:
   $$\mathbf{K}_{	ext{raw}} = 	ext{Base32Decode}(K)$$

4. **Cryptographic HMAC-SHA1 Computation:**
   The Hash-Based Message Authentication Code (HMAC) is computed using the SHA-1 cryptographic hash function over the message $\mathbf{C}$ utilizing key $\mathbf{K}_{	ext{raw}}$, producing a 20-byte (160-bit) hash digest:
   $$\mathbf{HS} = 	ext{HMAC-SHA1}(\mathbf{K}_{	ext{raw}}, \mathbf{C}) = \{b_0, b_1, b_2, \dots, b_{19}\}$$

5. **Dynamic Truncation Offset Extraction:**
   The low-order 4 bits of the final byte ($b_{19}$) are extracted via a bitwise AND mask to determine a dynamic offset index $	ext{Offset} \in [0, 15]$:
   $$	ext{Offset} = b_{19} \ \& \ 0x0F$$

6. **Dynamic Binary Code (DBC) Extraction:**
   Four contiguous bytes starting from index $	ext{Offset}$ are extracted. The most significant bit (MSB) of the first byte is masked with $0x7F$ to prevent sign-bit ambiguity, yielding a 31-bit unsigned integer $P$:
   $$P = ((b_{	ext{Offset}} \ \& \ 0x7F) \ll 24) \ | \ ((b_{	ext{Offset}+1} \ \& \ 0xFF) \ll 16) \ | \ ((b_{	ext{Offset}+2} \ \& \ 0xFF) \ll 8) \ | \ (b_{	ext{Offset}+3} \ \& \ 0xFF)$$

7. **Modulo Reduction and Zero-Padding:**
   The 31-bit integer $P$ is reduced modulo $10^6$ to produce the final 6-digit decimal passcode, left-padded with zeros if necessary:
   $$	ext{TOTP} = 	ext{str\_pad}\left(P \pmod{10^6}, 6, 	ext{'0'}, 	ext{STR\_PAD\_LEFT}ight)$$

During verification (`mfa_helper.php`), the server computes this derivation across a sliding window of $\Delta T \in \{-1, 0, +1\}$ to accommodate up to $\pm 30$ seconds of clock drift between the client authenticator and the enterprise host server.

#### 5.4.2 Bcrypt Key Derivation and Salt Formulation
Primary credentials are protected using the **Bcrypt** adaptive key derivation function. Bcrypt utilizes a 128-bit cryptographically secure pseudorandom salt combined with the Eksblowfish (Expensive Key Schedule Blowfish) cipher:
$$	ext{Hash} = 	ext{Bcrypt}(P_{	ext{plain}}, 	ext{Salt}, 	ext{cost})$$
where $	ext{cost} = 12$, mandating $2^{12} = 4,096$ key schedule iterations. Verification utilizes constant-time string comparison (`password_verify`) to prevent microarchitectural timing attacks.

#### 5.4.3 AI Sentinel Risk Scoring Heuristic Algorithm
The behavioral telemetry subsystem continuously calculates a composite risk score $S \in [0, 100]$:
$$S = \min\left(100, \sum_{i=1}^4 w_i \cdot x_iight)$$
where the weighting coefficients and risk indicators are formally defined as:
- $w_1 = 20$: Weight for failed authentication attempts within the last 15 minutes ($x_1 = \min(5, N_{	ext{failed}})$).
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


---
<div style="page-break-after: always;"></div>

# CHAPTER 6: SYSTEM IMPLEMENTATION AND TESTING

### 6.1 Development and Runtime Environment Specifications

The Enterprise Zero-Trust Identity and Access Management Portal was engineered, hardened, and empirically tested within a controlled enterprise server environment. Table 6.1 delineates the complete development and operational runtime specifications across hardware, operating system, web daemon, database engine, and cryptographic libraries.

**Table 6.1: Development and Production Server Runtime Environment**

| Architectural Tier | Component Name | Production Specification | Operational Configuration |
| :--- | :--- | :--- | :--- |
| **Physical Hardware** | Host Server | Dell PowerEdge T150 Architecture | Intel Xeon E-2314 Quad-Core CPU @ 2.80GHz, 32GB DDR4 ECC RAM, 2TB RAID-1 Enterprise NVMe Storage |
| **Operating System** | Host OS | Microsoft Windows Server / Win 11 Pro x64 | 64-bit Kernel (OS Build 22631), Hardened Local Group Policy, PowerShell 7.4 Security Core |
| **Web Server Daemon** | HTTP Daemon | Apache HTTP Server 2.4.58 (Win64) | Enabled Modules: `mod_ssl`, `mod_rewrite`, `mod_headers`, `mod_session`. Bound to Ports 80 and 443 |
| **Database Engine** | Relational DBMS | MariaDB Enterprise Server 10.4.32 | InnoDB Storage Engine, UTF8MB4 Collation (`utf8mb4_unicode_ci`), Dedicated Data Directory |
| **Application Runtime** | Core Backend | PHP 8.2.12 (Zend Engine v4.2.12) | Strictly-Typed Core, Memory Limit 256M, Execution Timeout 30s, PDO Database Driver with Native Prepared Statements |
| **Cryptography Core** | Cryptographic Provider | OpenSSL 3.1.3 (FIPS-Compatible) | Hardware-Accelerated AES-NI, RSA 2048-bit Private Key, SHA-256 Digest Signing, TLS 1.3 Transport Binding |
| **Network & Domain** | DNS & Network Routing | Air-Gapped Intranet Subnet | Fully Qualified Domain Name (FQDN): `iam.secure-defense.internal` (IP: `127.0.0.1` / Enterprise Intranet Gateway) |

---

### 6.2 Implementation of Core Security Subsystems

The implementation phase translated the conceptual models into hardened, modular PHP and SQL artifacts. Figure 6.1 illustrates the architectural integration between the core backend subsystems.

```mermaid
flowchart TD
    Client["Client Workstation Browser"] -->|HTTPS / TLS 1.3| Apache["Apache 2.4 Web Server (mod_ssl)"]
    Apache -->|Rewrite / Strict Host Header| Htaccess[".htaccess & VirtualHost Hardening"]
    Htaccess -->|Direct to Auth Router| IndexPHP["index.php (Primary Auth Gateway)"]
    
    IndexPHP -->|Bcrypt Key Derivation| DB_User["MariaDB (iam_secure_portal via iam_db_user)"]
    IndexPHP -->|Pending Challenge Intercept| MFAVerify["mfa_verify.php (Secondary TOTP Gate)"]
    
    MFAVerify -->|Base32 & HMAC-SHA1 Math| MFAHelper["mfa_helper.php (RFC 6238 Engine)"]
    MFAHelper -->|Valid Passcode| SessionInit["Session Initialization (HttpOnly Cookies)"]
    
    SessionInit -->|Access Dashboard| DashPHP["dashboard.php (Security Operations HUD)"]
    DashPHP -->|Continuous Context Telemetry| AISentinel["ai_sentinel.php (Risk Scoring Engine)"]
    DashPHP -->|Administrative Emergency Action| LockdownCtrl["Lockdown Controller (Session Eviction)"]
    
    AISentinel -->|Log Telemetry & Anomalies| AuditLogs["audit_logs Database Table"]
    LockdownCtrl -->|Atomic State Transition| DB_User
    LockdownCtrl -->|Global Invalidation| SessionInit
```

**Figure 6.1: Architectural Integration of Core Enterprise Modules**

#### 6.2.1 Transport Layer Hardening and Intranet Domain Isolation
To eliminate cleartext data exposure and Man-in-the-Middle (MitM) packet sniffing, transport layer security was rigorously hardened:
1. **Automated Cryptographic Provisioning (`setup_ssl_and_domain.ps1`):** A custom PowerShell automation script was authored to generate an enterprise-grade private cryptographic certificate (`iam-portal.crt`) and 2048-bit RSA private key (`iam-portal.key`). The certificate incorporated Subject Alternative Names (SAN) matching `DNS:iam.secure-defense.internal`.
2. **Domain Isolation and DNS Mapping:** The script automatically updated the enterprise hosts configuration, binding the private namespace `iam.secure-defense.internal` exclusively to the secured application endpoint, preventing unvalidated Host header attacks.
3. **HTTP Strict Transport Security (HSTS) & Redirection (`.htaccess`):** The Apache `.htaccess` rewrite engine was configured to intercept all unencrypted traffic arriving on HTTP Port 80 and execute an immediate HTTP 301 Permanent Redirection to `https://iam.secure-defense.internal/`. Concurrently, response headers were injected with `Strict-Transport-Security: max-age=31536000; includeSubDomains`, instructing client user-agents to communicate exclusively over TLS.

#### 6.2.2 Database Hardening and Least-Privilege Provisioning
Database security was hardened by systematically abandoning insecure default configurations:
1. **Decommissioning Remote Root Access:** The default MariaDB `root` administrative account was assigned a high-entropy password (`Starnet@Root2026!`). Remote network login privileges for `root` were completely revoked, restricting root operations strictly to `localhost`.
2. **Provisioning Dedicated Service Account (`iam_db_user`):** In strict accordance with the Principle of Least Privilege, an isolated application service account (`iam_db_user`) was created with password `Starnet@SecDB2026!`. The service account was granted only `SELECT`, `INSERT`, and `UPDATE` permissions on the `iam_secure_portal` schema. Destructive administrative operations (`DROP`, `ALTER`, `GRANT`, `FILE`) were completely withheld, ensuring that even in the theoretical event of application-layer exploitation, adversary capabilities would remain confined.

#### 6.2.3 Mathematical TOTP Engine and Base32 Decryption (`mfa_helper.php`)
The secondary authentication subsystem was constructed strictly from standard mathematical specifications without reliance on external third-party SDKs:
- **Base32 Decoding Algorithm:** Implemented a pure PHP Base32 decoder mapping RFC 4648 characters (`A-Z, 2-7`) to 5-bit binary representations and assembling them into 8-bit octet byte strings.
- **HMAC-SHA1 Dynamic Truncation:** Executed native `hash_hmac('sha1', $binary_time, $binary_key, true)` to derive a 20-byte hash, applying low-order 4-bit masking (`$offset = ord($hash[19]) & 0x0F`) and modulo $10^6$ formatting.
- **Sliding Drift Accommodation:** Evaluated incoming user passcodes against a three-interval sliding window: $T - 1$, $T$, and $T + 1$. A token matching any interval within the 90-second aggregate tolerance window was validated, providing seamless usability despite minor client clock variances.

#### 6.2.4 Real-Time Behavioral Risk Engine (`ai_sentinel.php`)
The "AI Sentinel" module was implemented to continuously assess context telemetry during authentication:
- **Temporal Heuristic:** Inspects the server's current hour; transactions originating between 22:00 and 05:00 UTC+3 incur a 25-point risk penalty.
- **Failure Velocity Tracking:** Queries recent records in `audit_logs`. Five consecutive failed attempts trigger an automated account quarantine and dispatch a security event with severity `'CRITICAL'`.
- **Clearance Validation:** Intercepts access requests to sensitive administrative modules, ensuring that lower clearance identities (Tier 1 Staff) attempting to invoke Tier 3 endpoints are blocked with an immediate 35-point risk penalty.

#### 6.2.5 Emergency Lockdown and Global Session Eviction Controller
The Emergency Lockdown mechanism was implemented within `dashboard.php` as an administrative containment controller:
- **Stateful Database Toggle:** Clicking "Emergency Lockdown" triggers an atomic SQL transaction:
  ```sql
  UPDATE system_settings SET lockdown_active = 1 WHERE setting_id = 1;
  ```
- **Active Session Eviction:** The application router immediately checks `lockdown_active`. If set to `1`, any incoming request from an account whose clearance tier is less than 3 (Administrator) triggers immediate session destruction (`session_unset()`, `session_destroy()`) and redirects the client to the login portal with an immutable lockdown notice.
- **Lift Lockdown Protocol:** Tier 3 Administrators retain authorized access to review audit logs, isolate compromised credentials, and subsequently lift the lockdown by toggling `lockdown_active = 0`, restoring enterprise operations.

---

### 6.3 System Verification and Penetration Testing

System verification was executed through unit testing, integration testing, application penetration testing, and an automated programmatic test suite.

#### 6.3.1 Unit and Cryptographic Function Testing
Individual cryptographic primitives were validated independently:
- **Base32 Decoder:** Verified against known RFC 4648 test vectors; achieved 100% byte fidelity.
- **HMAC-SHA1 Truncation:** Validated against RFC 6238 Appendix B test timestamps; generated identical 6-digit passcodes.
- **Bcrypt Consistency:** Verified that hashed passwords yielded valid boolean true evaluations exclusively with matching plaintext strings and rejected all single-character perturbations.

#### 6.3.2 System Integration Testing
Integration testing verified end-to-end data flows across modules:
1. User submits valid email and password $	o$ Intercepted at `index.php` $	o$ Redirected to `mfa_verify.php`.
2. User submits valid 6-digit TOTP code $	o$ Verified $	o$ Provisioned full session $	o$ Directed to `dashboard.php`.
3. User navigates dashboard $	o$ Dynamic welcome banner renders correct identity, role, and clearance.
4. User logs out $	o$ Session destroyed $	o$ Browser back-button fails to access cached protected views.

#### 6.3.3 Application Security Penetration Testing (OWASP Top 10)
Rigorous penetration testing was conducted against the portal to evaluate vulnerability to common cyber attack vectors. Table 6.3 summarizes the testing methodology and observed outcomes.

**Table 6.3: Penetration Testing Vulnerability Assessment Summary**

| Threat Vector (OWASP) | Exploitation Test Methodology | Observed System Response | Security Finding / Outcome |
| :--- | :--- | :--- | :--- |
| **SQL Injection (SQLi)** | Injected malicious SQL strings (`' OR '1'='1' --`, `admin'#`, `UNION SELECT`) into login email and password fields. | Parameterized PDO statements bound inputs strictly as string literals. Zero SQL syntax disruption. | **Vulnerability Mitigated.** Zero SQL injection susceptibility. |
| **Cross-Site Scripting (XSS)** | Submitted malicious JavaScript payloads (`<script>alert(1)</script>`, `<img src=x onerror=alert(doc)>`) into name and search fields. | Inputs passed through `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`. Payloads rendered strictly as inert text. | **Vulnerability Mitigated.** Zero script execution. |
| **Brute-Force Attack** | Automated script submitted 100 rapid login requests within 10 seconds targeting single user. | AI Sentinel detected failure velocity; locked account on attempt 5; logged critical security event. | **Vulnerability Mitigated.** Brute-force effectively neutralized. |
| **Session Fixation** | Attempted to pre-set session identifier prior to authentication and reuse identifier post-login. | System invoked `session_regenerate_id(true)` immediately upon successful TOTP verification, destroying prior ID. | **Vulnerability Mitigated.** Session fixation thwarted. |
| **Direct Object Reference (IDOR)** | Authenticated as Tier 1 Staff; manually forged HTTP request to `POST /dashboard.php?action=lockdown`. | Server-side role check (`$_SESSION['role'] === 'admin'`) evaluated to false; issued HTTP 403 Forbidden. | **Vulnerability Mitigated.** Privilege boundary strictly maintained. |

#### 6.3.4 Empirical Results from Automated 7-Point Test Suite
To obtain rigorous quantitative verification metrics, a specialized automated test harness (`test_suite.php`) was executed directly against the live environment. The test suite programmatically evaluated the seven core security subsystems. Table 6.2 documents the empirical results.

**Table 6.2: Empirical Execution Results of Automated 7-Point Verification Suite**

| Test Point | Evaluated Subsystem | Acceptance Benchmark | Execution Output | Empirical Latency | Verdict |
| :---: | :--- | :--- | :--- | :---: | :---: |
| **Point 1** | Database Connectivity & Hardening | Establish connection via `iam_db_user`; verify non-root privilege isolation. | Connected to `iam_secure_portal`; root grants confirmed absent. | 2.1 ms | **PASSED** |
| **Point 2** | Bcrypt Cryptographic Derivation | Generate & verify password hash at cost 12; reject invalid input. | Validated hash computation; rejected incorrect plaintext string. | 248.5 ms | **PASSED** |
| **Point 3** | RFC 6238 TOTP Validation Engine | Compute HMAC-SHA1 dynamic truncation; verify $\pm 30$s sliding window. | Passcode generated matching RFC standard; window drift verified. | 4.3 ms | **PASSED** |
| **Point 4** | Dynamic RBAC Authorization Matrix | Enforce permission boundaries across Admin, Auditor, and Staff roles. | Admin granted full control; Auditor restricted to read; Staff blocked. | 1.8 ms | **PASSED** |
| **Point 5** | AI Sentinel Anomaly Telemetry | Detect anomalous temporal hours & failure velocity; penalize risk score. | Temporal deviation calculated; risk score updated from 0 to 25. | 3.2 ms | **PASSED** |
| **Point 6** | Emergency Lockdown Controller | Execute atomic state transition to `1`; verify active session eviction. | Global lockdown state active; non-admin sessions instantly severed. | 12.4 ms | **PASSED** |
| **Point 7** | Immutable Forensic Audit Logging | Insert & retrieve security event; verify timestamp and IP integrity. | Audit record written; verified non-null timestamp & client IP. | 2.9 ms | **PASSED** |

As demonstrated in Table 6.2, all seven verification points achieved a 100% pass rate. Excluding the intentionally computationally expensive Bcrypt key derivation (which took 248.5ms by cryptographic design to prevent brute-forcing), all operational transactions completed in under 13 milliseconds, vastly exceeding the NFR-02 requirement of sub-120ms latency.

---

### 6.4 System Deployment and Changeover Strategies

The deployment of an enterprise IAM system requires a carefully selected changeover strategy to prevent operational disruption. Four classical software changeover strategies were evaluated for Starnet Technologies:

1. **Direct Changeover (Big Bang):** Involves abruptly terminating the legacy authentication system and activating the new Zero-Trust portal overnight. While low in operational maintenance cost, this approach carries unacceptable risk: any unforeseen client workstation configuration issue or user login failure would immediately halt all corporate operations.
2. **Parallel Running:** Operating both the legacy portal and the new Zero-Trust portal simultaneously for a prolonged period. While this guarantees business continuity, it is profoundly insecure in an IAM context: threat actors would simply target the unhardened legacy portal, completely undermining the security posture of the enterprise.
3. **Pilot Deployment:** Deploying the portal to a single isolated branch or department (e.g., the IT Department) before broader rollout. While safe, it does not validate multi-departmental RBAC interactions across varying clearance levels.
4. **Phased Implementation:** Incrementally deploying the Zero-Trust IAM Portal in structured, role-based phases across the enterprise. 

**Table 6.4: Comparative Evaluation of System Changeover Strategies**

| Strategy | Operational Continuity Risk | User Resistance Friction | Hardware & Resource Cost | Security Integrity Posture | Overall Viability Ranking |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Direct Changeover** | High | High | Low | High (Instant Cutover) | Unacceptable Risk (Rank 4) |
| **Parallel Running** | Low | Low | High (Dual Maintenance) | Critical (Legacy Door Left Open) | Incompatible with Zero-Trust (Rank 3) |
| **Pilot Deployment** | Low | Medium | Medium | Medium | Partially Viable (Rank 2) |
| **Phased Implementation**| Low | Low (Structured Onboarding)| Low | High (Granular Containment) | **Optimal Strategy (Rank 1)** |

#### Recommended Deployment Plan: Phased Implementation
The project recommended a four-phase rollout schedule for Starnet Technologies:
- **Phase 1 (Week 1):** Deploy portal to Security Operations Center (SOC) personnel and System Administrators (Tier 3). Validate administrative tooling, Emergency Lockdown, and API provisioning.
- **Phase 2 (Week 2):** Onboard Compliance Auditors and Financial Analysts (Tier 2). Validate audit log inspection, forensic reporting, and read-only permission boundaries.
- **Phase 3 (Week 3):** Onboard General Operational Staff (Tier 1) in departmental batches. Distribute enterprise root CA certificates and conduct guided TOTP authenticator enrollment.
- **Phase 4 (Week 4):** Formally decommission legacy authentication endpoints; activate full enterprise-wide enforcement of the Zero-Trust IAM Portal.


---
<div style="page-break-after: always;"></div>

# CHAPTER 7: LIMITATIONS, CONCLUSIONS, AND RECOMMENDATIONS

### 7.1 Limitations of the System

Although the Enterprise Zero-Trust Identity and Access Management Portal successfully met all functional and non-functional requirements established during the requirements planning phase, several operational and technical boundaries were identified during testing and empirical evaluation:

1. **Client Clock Synchronization Sensitivity:** The RFC 6238 Time-Based One-Time Password verification mechanism inherently relies on synchronized time between the client authenticator device and the enterprise host server. Although the engineered sliding window ($\pm 30$ seconds) successfully accommodated standard network propagation and minor device drift, extreme client clock errors exceeding 60 seconds (resulting from disabled network time on mobile devices) caused verification failures, necessitating administrative intervention or manual NTP resynchronization.
2. **Intranet Root Certificate Authority Distribution Overhead:** Because the IAM portal was specifically engineered for on-premise, air-gapped intranet deployment rather than public Internet exposure, the system utilized private enterprise TLS certificates signed by an internal root authority. Consequently, ensuring error-free browser trust required the pre-installation of the Starnet Technologies Root CA certificate across all client workstations via Windows Group Policy Objects (GPO). Unmanaged or personal devices connecting to the intranet encountered initial browser security warnings.
3. **In-Memory State Volatility and Clustering Boundaries:** In the current implementation, active session invalidation and short-term failure counts rely on native PHP session handlers and relational database queries. While highly performant for single-server enterprise topologies (< 1,000 users), scaling the portal across multi-node, load-balanced web server clusters would require an external distributed in-memory data store (such as Redis Sentinel or Memcached) to ensure atomic session synchronization across physical nodes.
4. **Absence of Hardware Token (FIDO2 / WebAuthn) Integration:** The current implementation supports software-based smartphone authenticators (Google Authenticator, Microsoft Authenticator) via RFC 6238 TOTP. While smartphone adoption is nearly universal at Starnet Technologies, environments subject to ultra-high security regulations often mandate physical hardware security keys (e.g., YubiKeys) utilizing FIDO2/WebAuthn public-key cryptography.

---

### 7.2 Conclusions

The overarching objective of this academic research and software engineering endeavor was to design, construct, security-harden, and empirically validate an on-premise Enterprise Zero-Trust Identity and Access Management Portal to resolve severe security and operational vulnerabilities identified within Starnet Technologies.

Through the disciplined application of the Rapid Application Development (RAD) methodology, all specific project objectives were comprehensively realized:
1. **Hardened Multi-Factor Authentication:** The implementation of an out-of-band TOTP verification gateway complying strictly with RFC 6238 successfully eliminated single-factor credential vulnerabilities. Passwords were mathematically protected via Bcrypt at work factor cost 12, while HMAC-SHA1 dynamic truncation provided offline, carrier-independent secondary authentication.
2. **Granular Role-Based Access Control:** The multi-tier RBAC engine successfully enforced the Principle of Least Privilege across Administrator (Tier 3), Auditor (Tier 2), and Staff (Tier 1) roles, eliminating horizontal and vertical privilege escalation pathways.
3. **Behavioral Anomaly Telemetry (AI Sentinel):** The proprietary heuristic risk scoring engine dynamically monitored authentication velocity, temporal access anomalies, and clearance tier deviations, transforming the IAM portal from a passive gatekeeper into an active, context-aware security sentinel.
4. **Instantaneous Incident Containment:** The Emergency Lockdown controller provided incident responders with the capability to globally freeze non-essential accounts and terminate active sessions enterprise-wide within 12.4 milliseconds, slashing adversary dwell time during critical breach windows.
5. **Infrastructure and Host Hardening:** Hardening host transport via TLS 1.3, isolating domain routing to `iam.secure-defense.internal`, enforcing HSTS, and restricting database operations to a dedicated least-privilege service account (`iam_db_user`) established an uncompromising defense-in-depth posture.
6. **Empirical Verification:** Automated testing across a 7-point verification suite demonstrated zero vulnerabilities to OWASP Top 10 exploits, complete session eviction efficacy, and exceptional computational responsiveness (< 13ms latency for core operations).

In conclusion, the engineered system successfully proved that modern Zero-Trust security principles can be implemented within an on-premise, air-gapped enterprise environment without incurring exorbitant recurring commercial cloud licensing fees. The project established a reproducible, cost-effective, and mathematically resilient identity governance framework that fully satisfied the regulatory requirements of the Kenya Data Protection Act of 2019 and the architectural standards of NIST SP 800-207.

---

### 7.3 Recommendations for Future Enhancements

Based on the empirical findings, architectural evaluations, and operational feedback gathered throughout the project lifecycle, the following recommendations are proposed for future academic research and technical expansion:

1. **Integration of Hardware Security Keys via WebAuthn / FIDO2:**
   Subsequent iterations should incorporate the W3C Web Authentication (WebAuthn) standard alongside RFC 6238 TOTP. Enabling support for physical FIDO2 hardware tokens (e.g., YubiKey, Nitrokey) would provide cryptographic resistance against real-time adversary-in-the-middle (AiTM) phishing proxies.
2. **Distributed In-Memory Session Synchronization via Redis Cluster:**
   To facilitate horizontal scalability across geographically dispersed enterprise branches, the session management architecture should be upgraded from local file-based PHP sessions to an in-memory Redis Sentinel cluster. This would enable sub-millisecond session invalidation and synchronized global lockdown states across distributed application nodes.
3. **Automated Threat Intelligence Feeds and Geo-IP Ingestion:**
   The AI Sentinel heuristic scoring engine should be expanded to ingest external threat intelligence feeds (such as AlienVault Open Threat Exchange or AbuseIPDB) and integrate local MaxMind GeoIP databases. This would enable real-time risk penalties for logins originating from known Tor exit nodes, commercial VPN proxies, or anomalous geographical regions.
4. **Standardized SIEM Forwarding via Syslog / Common Event Format (CEF):**
   To support enterprise-scale Security Operations Centers, the audit logging subsystem should be augmented with an automated syslog daemon capable of streaming security events in Common Event Format (CEF) directly into enterprise SIEM platforms, such as Splunk, IBM QRadar, or Wazuh, facilitating automated correlation with network firewall events.
5. **Self-Service Cryptographic Account Recovery Workflows:**
   Future enhancements should introduce cryptographically secure self-service recovery mechanisms, such as one-time emergency recovery codes provisioned during MFA enrollment and stored in encrypted user vaults, minimizing administrative overhead during lost-device scenarios.


---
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
