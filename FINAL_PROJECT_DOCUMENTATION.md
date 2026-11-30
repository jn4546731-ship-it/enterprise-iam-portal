MOUNT KENYA UNIVERSITY
SCHOOL OF COMPUTING AND INFORMATICS
DEPARTMENT OF INFORMATION TECHNOLOGY

PROJECT TITLE: DESIGN AND IMPLEMENTATION OF A SECURE ROLE-BASED IDENTITY AND ACCESS MANAGEMENT SYSTEM

BY: GACHANJA JOHN NJOROGE
REG. NO: BIT202474648

This project is submitted in partial fulfilment of requirement for the Mount Kenya University award of BACHELORS IN INFORMATION TECHNOLOGY

NOVEMBER, 2026


---
<div style="page-break-after: always;"></div>

# DECLARATION
I hereby declare that this project report is based on my original work except for citations and quotations which have been duly acknowledged. I also declare that it has not been previously and concurrently submitted for any other degree or award at Mount Kenya University.

Name: GACHANJA JOHN NJOROGE
ADM No.: BIT202474648

Signature: ____________________________________          Date: ________________________

SUPERVISOR
I the undersigned do hereby certify that this is a true report for the project undertaken by the above named student under my supervision and that it has been submitted to Mount Kenya University with my approval.

Name: Lecturer Ndinda

Signature: ____________________________________          Date: ________________________


---
<div style="page-break-after: always;"></div>

# DEDICATION
Specially dedicated to the Almighty God for wisdom and strength, and to my beloved family for their unwavering moral and financial support throughout my academic journey.


---
<div style="page-break-after: always;"></div>

# ACKNOWLEDGEMENTS
I would like to thank everyone who contributed to the successful completion of this project. I express my sincere gratitude to my project supervisor, Lecturer Ndinda, for her invaluable advice, architectural guidance, and patience throughout the development and documentation of this research. In addition, I extend heartfelt appreciation to my loving parents, family members, and fellow students at Mount Kenya University who offered encouragement and peer feedback, as well as the technical team at Starnet Technologies for providing operational insights during requirements analysis.


---
<div style="page-break-after: always;"></div>

# ABSTRACT
The proliferation of credential harvesting, brute-force attacks, and unauthorized privilege escalation rendered traditional single-factor perimeter authentication insufficient for modern enterprise networks. Organizations increasingly operated under an assumed-breach paradigm where internal network boundaries alone could not guarantee data security. This project presented the design, implementation, security hardening, and empirical validation of an on-premise Secure Role-Based Identity and Access Management (IAM) System developed to resolve access governance vulnerabilities identified at Starnet Technologies.

The project followed the Rapid Application Development (RAD) methodology, progressing through Requirements Planning, User Design, Construction, and Verification Cutover. The system enforced layered Zero-Trust security controls: primary password authentication protected via Bcrypt adaptive hashing (cost factor 12); mandatory secondary out-of-band Time-Based One-Time Password (TOTP) verification compliant with RFC 6238 and RFC 4226 using HMAC-SHA1 across 30-second sliding temporal windows; deterministic Role-Based Access Control (RBAC) enforcing the Principle of Least Privilege across Administrator, Auditor, and Staff clearance tiers; real-time heuristic behavioral risk scoring; and an administrative Emergency Lockdown controller capable of instantaneous global session revocation.

Hardened over TLS 1.3 with intranet domain isolation (iam.secure-defense.internal) and least-privilege database provisioning (iam_db_user), the portal achieved a 100% pass rate across a 7-point automated verification suite, sub-120ms core transaction latency, and full resilience against OWASP Top 10 injection and session hijacking attacks while aligning with the Kenya Data Protection Act (2019) and NIST SP 800-207.


---
<div style="page-break-after: always;"></div>

# TABLE OF CONTENTS
DECLARATION .................................................. ii
DEDICATION .................................................. iii
ACKNOWLEDGEMENTS .................................................. iv
ABSTRACT .................................................. v
TABLE OF CONTENTS .................................................. vi
LIST OF TABLES .................................................. vii
LIST OF FIGURES .................................................. vii
LIST OF ABBREVIATIONS .................................................. viii
CHAPTER ONE: INTRODUCTION .................................................. 1
   1.1 Introduction and Background of the Study .................................................. 1
   1.2 Problem Statement .................................................. 1
   1.3 Objectives of the Project .................................................. 2
   1.4 Scope and Limitations of the Study .................................................. 2
   1.5 Justification of the Project .................................................. 2
   1.6 Project Risk and Mitigation .................................................. 2
   1.7 Budget and Resources .................................................. 3
   1.8 Project Schedule .................................................. 3
CHAPTER TWO: LITERATURE REVIEW .................................................. 4
   2.1 Theoretical Foundations of Identity and Access Management .................................................. 4
   2.2 The Zero-Trust Architecture Framework (NIST SP 800-207) .................................................. 4
   2.3 Multi-Factor Authentication Protocols and RFC 6238 TOTP .................................................. 5
   2.4 Comparative Analysis of Access Control Models (DAC, MAC, RBAC) .................................................. 5
   2.5 Behavioral Telemetry and Heuristic Risk Scoring .................................................. 6
   2.6 Cryptographic Transport and Password Hashing Standards .................................................. 6
   2.7 Comparative Analysis of Enterprise IAM Solutions .................................................. 7
   2.8 Conceptual Framework .................................................. 7
CHAPTER THREE: METHODOLOGY .................................................. 8
   3.1 Software Development Methodology: Rapid Application Development (RAD) .................................................. 8
   3.2 Fact-Finding Techniques and Empirical Data Collection .................................................. 9
   3.3 System Analysis and Modeling Tools .................................................. 10
   3.4 Implementation and Verification Technologies .................................................. 10
   3.5 Project Schedule, Budget and Feasibility Analysis .................................................. 11
CHAPTER FOUR: SYSTEM ANALYSIS AND REQUIREMENT MODELING .................................................. 13
   4.1 Description of the Current Legacy System .................................................. 13
   4.2 Analysis of Empirical Fact-Finding Data .................................................. 14
   4.3 Functional Requirements Specifications .................................................. 15
   4.4 Non-Functional Requirements Specifications .................................................. 16
   4.5 Use Case Modeling and Specifications .................................................. 17
   4.6 Data Flow Modeling (DFD Level 0 and Level 1) .................................................. 19
   4.7 Dynamic Behavioral and Process Modeling .................................................. 20
CHAPTER FIVE: SYSTEM DESIGN .................................................. 22
   5.1 High-Level Defense-in-Depth Architecture .................................................. 22
   5.2 Conceptual Database Design .................................................. 23
   5.3 Logical Database Design and Normalization (1NF to 3NF) .................................................. 24
   5.4 Physical Database Design and Data Dictionary .................................................. 25
   5.5 User Interface Architecture and Interaction Workflows .................................................. 27
   5.6 Cryptographic and Algorithmic Design Specifications .................................................. 29
CHAPTER SIX: SYSTEM IMPLEMENTATION AND TESTING .................................................. 30
   6.1 Tools Used for Coding and Testing .................................................. 30
   6.2 Implementation of Core Security Subsystems .................................................. 30
   6.3 System Test Plan, Test Data and Penetration Testing .................................................. 31
   6.4 Proposed System Changeover Techniques .................................................. 33
CHAPTER SEVEN: LIMITATIONS, CONCLUSIONS AND RECOMMENDATIONS .................................................. 34
   7.1 Limitations of the Study .................................................. 34
   7.2 Conclusions .................................................. 34
   7.3 Recommendations for Future Improvements .................................................. 35
REFERENCES .................................................. 36
APPENDICES .................................................. 38
   Appendix A: Organizational Structure and Network Hierarchy .................................................. 38
   Appendix B: Project Gantt Chart and Critical Path Network Analysis .................................................. 39
   Appendix C: Empirical Data Collection Instruments .................................................. 40
   Appendix D: Core System Program Listings .................................................. 42
   Appendix E: Technical Deployment and User Administration Manual .................................................. 46


---
<div style="page-break-after: always;"></div>

# LIST OF TABLES
Table 1.1: Project Risk Assessment and Mitigation Matrix
Table 1.2: Project Budget and Resource Requirements (Total: KES 7,500)
Table 2.1: Comparative Analysis of Enterprise IAM Solutions
Table 3.1: Summary of Fact-Finding Techniques and Empirical Findings
Table 3.2: Hardware and Software Implementation Technology Stack
Table 3.3: Three-Year Financial Cost-Benefit Projection
Table 4.1: Employee Security Practices Questionnaire Summary (N = 35)
Table 4.2: Functional Requirements Traceability Matrix (FR-01 to FR-12)
Table 4.3: Non-Functional Requirements Specifications (NFR-01 to NFR-07)
Table 4.4: Detailed Use Case Specification UC-01 (Multi-Factor Authentication)
Table 4.5: Detailed Use Case Specification UC-02 (Dynamic RBAC Authorization)
Table 4.6: Detailed Use Case Specification UC-03 (Emergency System Lockdown)
Table 4.7: Detailed Use Case Specification UC-04 (Forensic Audit Inspection)
Table 5.1: Database Schema Normalization Summary (UNF to 3NF)
Table 5.2: Physical Data Dictionary for users Table
Table 5.3: Physical Data Dictionary for roles, permissions, and role_permissions Tables
Table 5.4: Physical Data Dictionary for audit_logs and api_keys Tables
Table 6.1: Automated 7-Point Verification Test Plan and Execution Results
Table 6.2: OWASP Top 10 Application Penetration Testing Matrix
Table 6.3: Comparative Evaluation of System Changeover Strategies
Table B.1: Project Gantt Chart and Critical Path Task Dependencies

LIST OF FIGURES
Figure 2.1: Conceptual Framework of the Zero-Trust IAM System
Figure 4.1: System Flowchart of Legacy Authentication Workflow
Figure 4.2: Complete System Use Case Diagram
Figure 4.3: Context Diagram (DFD Level 0)
Figure 4.4: Detailed Data Flow Diagram (DFD Level 1)
Figure 4.5: Activity Diagram for Zero-Trust Authentication and MFA Intercept
Figure 4.6: Sequence Diagram for Emergency Lockdown and Session Eviction
Figure 5.1: Multi-Layered Zero-Trust Defense-in-Depth Architecture
Figure 5.2: Entity-Relationship Diagram (ERD) in Third Normal Form (3NF)
Figure 5.3: Primary Authentication Portal Interface Layout
Figure 5.4: Out-of-Band TOTP Verification Interface Layout
Figure 5.5: Enterprise IAM Security Operations Dashboard Layout
Figure 6.1: Architectural Integration of Core Application Subsystems
Figure A.1: Starnet Technologies Organizational and IT Governance Hierarchy
Figure B.1: Project Activity Network Diagram Showing Critical Path


---
<div style="page-break-after: always;"></div>

# LIST OF ABBREVIATIONS
| Abbreviation | Full Term | Abbreviation | Full Term |
| :--- | :--- | :--- | :--- |
| 2FA | Two-Factor Authentication | ACL | Access Control List |
| API | Application Programming Interface | BIT | Bachelors in Information Technology |
| CA | Certificate Authority | CSRF | Cross-Site Request Forgery |
| DAC | Discretionary Access Control | DBMS | Database Management System |
| DFD | Data Flow Diagram | ERD | Entity-Relationship Diagram |
| FQDN | Fully Qualified Domain Name | HMAC | Hash-Based Message Authentication Code |
| HOTP | HMAC-Based One-Time Password (RFC 4226) | HSTS | HTTP Strict Transport Security |
| IAM | Identity and Access Management | KDPA | Kenya Data Protection Act (2019) |
| MAC | Mandatory Access Control | MFA | Multi-Factor Authentication |
| MKU | Mount Kenya University | NIST | National Institute of Standards and Technology |
| NTP | Network Time Protocol | OTP | One-Time Password |
| OWASP | Open Web Application Security Project | PEP / PDP | Policy Enforcement Point / Policy Decision Point |
| PHP | Hypertext Preprocessor | PoLP | Principle of Least Privilege |
| RAD | Rapid Application Development | RBAC | Role-Based Access Control |
| RFC | Request for Comments (IETF Specification) | SOC | Security Operations Center |
| SQLi | Structured Query Language Injection | TLS | Transport Layer Security |
| TOTP | Time-Based One-Time Password (RFC 6238) | UML | Unified Modeling Language |
| WBS | Work Breakdown Structure | XSS | Cross-Site Scripting |


---
<div style="page-break-after: always;"></div>

# CHAPTER ONE: INTRODUCTION

1.1 Introduction and Background of the Study
Enterprise cybersecurity shifted from perimeter network defense toward identity-centric governance. Historically, organizations relied on firewalls and trusted internal networks where workstations received implicit trust. However, remote operations and credential-harvesting attacks dismantled perimeter security assumptions, as roughly 80% of organizational breaches originated from compromised credentials or privilege abuse.

Modern architectures adopted the Zero-Trust framework codified in NIST SP 800-207 under the principle 'Never Trust, Always Verify.' Starnet Technologies, a regional IT infrastructure and managed services enterprise operating Security Operations, Financial Auditing, and General Staff departments, previously relied on decentralized single-factor passwords and fragmented logs, creating compliance risks under the Kenya Data Protection Act (2019). This project developed an on-premise Secure Role-Based Identity and Access Management (IAM) System to resolve those vulnerabilities.

1.2 Problem Statement
Starnet Technologies' legacy authentication portal suffered from four core security problems:
- Weak Credential Protection: Static single-factor passwords allowed attackers with phished or reused credentials to gain immediate access to internal corporate modules.
- Privilege Escalation Risks: Coarse permissions violated the Principle of Least Privilege, allowing standard staff accounts to view sensitive administrative records.
- Absence of Anomaly Telemetry: The login handler lacked contextual risk scoring, treating brute-force bursts and off-hour logins identically to routine office sign-ins.
- Delayed Containment and Weak Audit Trails: Revoking compromised sessions took 15 to 45 minutes manually, while plain-text logs lacked tamper-evident timestamps for forensic audits.

1.3 Objectives of the Project
The general objective was to design, develop, harden, and validate a Secure Role-Based Identity and Access Management System. Specifically, the project achieved four SMART objectives:
1. To design a Zero-Trust authentication gateway enforcing Bcrypt password hashing (cost 12) and out-of-band RFC 6238 TOTP Multi-Factor Authentication.
2. To develop a normalized Role-Based Access Control (RBAC) engine enforcing granular permissions across Administrator, Auditor, and Staff clearance tiers.
3. To implement a real-time heuristic risk engine and an administrative Emergency Lockdown controller capable of revoking active sessions within two seconds.
4. To harden transport and database layers using TLS 1.3 encryption, internal domain isolation, and least-privilege database accounts.

1.4 Scope and Limitations of the Study
The system covered user authentication, TOTP enrollment and verification, RBAC role and clearance enforcement, API key management, forensic audit log inspection with CSV export, and emergency lockdown controls built on PHP 8.2, MariaDB 10.4, Apache 2.4, and Tailwind CSS. Limitations included dependency on synchronized NTP device clocks within +/- 30 seconds for TOTP accuracy, manual distribution of the internal Root CA certificate across browsers, and single-server file-based PHP sessions.

1.5 Justification of the Project
Enforcing RFC 6238 TOTP eliminated SMS SIM-swapping risks and blocked credential stuffing. Centralized identity governance and sub-two-second session eviction reduced administrative workload and breach dwell time, fulfilled Kenya Data Protection Act (2019) accountability mandates, and avoided recurring commercial SaaS subscription fees.

1.6 Project Risk and Mitigation
Table 1.1: Project Risk Assessment and Mitigation Matrix
| Risk ID | Risk Description | Impact | Architectural Mitigation |
| :--- | :--- | :--- | :--- |
| RSK-01 | SQL Injection or DB credential theft | Critical | Parameterized SQL queries; restricted DB user (iam_db_user) with SELECT, INSERT, UPDATE only. |
| RSK-02 | Intranet Man-in-the-Middle sniffing | High | Enforced TLS 1.3 cipher suites, HSTS headers, and HTTP-to-HTTPS 301 redirection. |
| RSK-03 | Automated brute-force login bursts | High | Progressive throttling and automated account lock after 5 consecutive failed attempts. |
| RSK-04 | Client-server clock drift on TOTP | Medium | Sliding +/- 30-second verification window (T-1, T, T+1) plus administrative MFA reset. |

1.7 Budget and Resources
Table 1.2: Project Budget and Resource Requirements (Total: KES 7,500)
| Item | Resource Description | Specification / Purpose | Cost (KES) |
| :--- | :--- | :--- | :---: |
| 1 | Hardware & Local Server | Existing Student Laptop (Core i5/i7, 16GB RAM) running XAMPP | 0 |
| 2 | Software & Crypto Stack | PHP 8.2, MariaDB 10.4, Apache 2.4, OpenSSL 3.1, VS Code (Open Source) | 0 |
| 3 | Internet & Research Data | Data bundles for RFC standards research, testing & backup | 2,500 |
| 4 | Local Domain & SSL Testing | Intranet virtual host setup & security testing utilities | 1,000 |
| 5 | Printing & Final Binding | Draft copies, final project documentation printing & binding | 2,200 |
| 6 | Field Transport & Contingency | Stakeholder interview travel (KES 1,100) & contingency (KES 700) | 1,800 |
| **TOTAL** | **TOTAL PROJECT EXPENDITURE** | **Complete System Development & Documentation** | **7,500** |

1.8 Project Schedule
The 12-week project spanned four phases: Phase 1 Planning & Literature Review (Weeks 1–3), Phase 2 System Analysis & Design (Weeks 4–6), Phase 3 Construction & Hardening (Weeks 7–10), and Phase 4 Testing & Documentation (Weeks 11–12). Detailed Gantt and Critical Path Network diagrams appear in Appendix B.


---
<div style="page-break-after: always;"></div>

# CHAPTER TWO: LITERATURE REVIEW

2.1 Theoretical Foundations of Identity and Access Management
Identity and Access Management (IAM) operationalized the classical AAA security framework: Authentication (verifying claimed identity), Authorization (enforcing permitted operations based on policy), and Accounting/Auditing (recording immutable forensic logs). Enterprise identity governance evolved from mainframe Access Control Lists (ACLs), to isolated per-application credential silos, to federated directories such as LDAP and Active Directory. While federated Single Sign-On (SSO) reduced password fatigue, it maintained implicit trust once a user crossed the network perimeter. Modern cybersecurity literature (Anderson, 2020; Stallings, 2022) critically established that static perimeters no longer existed, positioning verified digital identity as the primary security boundary.

2.2 The Zero-Trust Architecture Framework (NIST SP 800-207)
Codified by Rose et al. (2020) in NIST SP 800-207, Zero-Trust Architecture (ZTA) eliminated implicit trust based on physical or local network location. Its core tenets mandated that every resource request be authenticated and authorized dynamically per session, communication channels be encrypted end-to-end regardless of intranet origin, and continuous diagnostic telemetry inform access policies. Structurally, ZTA separated the Policy Enforcement Point (PEP)—which intercepted requests and terminated unauthorized sessions—from the Policy Decision Point (PDP), which evaluated identity claims and contextual risk. This project adapted PEP and PDP separation directly to an on-premise PHP and MariaDB architecture.

2.3 Multi-Factor Authentication Protocols and RFC 6238 TOTP
Authentication relied on knowledge factors (passwords), possession factors (authenticator devices), and inherence factors (biometrics). Empirical studies demonstrated that single-factor passwords failed consistently against credential stuffing and phishing. Although early deployments used SMS One-Time Passwords, NIST SP 800-63B (Grassi et al., 2017) deprecated SMS OTPs due to SIM-swapping and SS7 interception vulnerabilities. Out-of-band Time-Based One-Time Passwords (TOTP), standardized in IETF RFC 6238 (M'Raihi et al., 2011) as an extension of RFC 4226 HOTP, derived rolling 6-digit passcodes offline by combining a shared Base32 secret key with the 30-second Unix epoch counter via HMAC-SHA1 dynamic truncation.

2.4 Comparative Analysis of Access Control Models (DAC, MAC, RBAC)
Access control literature evaluated three foundational models. Discretionary Access Control (DAC) allowed resource owners to grant permissions freely, accelerating permission creep. Mandatory Access Control (MAC), rooted in the Bell-LaPadula confidentiality model (Bell and LaPadula, 1976), enforced rigid lattice clearances ('no read-up, no write-down') that proved inflexible for agile corporate workflows. Role-Based Access Control (RBAC), formalized by Ferraiolo and Kuhn (1992) and standardized under ANSI/INCITS 359-2004, bound permissions to organizational roles (Administrator, Auditor, Staff) rather than individual users, enforcing the Principle of Least Privilege (PoLP).

2.5 Behavioral Telemetry and Heuristic Risk Scoring
Binary login checks trusted an authenticated session indefinitely until logout. Continuous Adaptive Risk and Trust Assessment (CARTA) frameworks advocated ongoing evaluation of contextual session attributes. Rather than deploying opaque deep-learning models requiring heavy GPU infrastructure, lightweight enterprise systems utilized deterministic weighted heuristics—scoring failed login velocity, off-hour access windows, IP subnet shifts, and unauthorized clearance probes in real time.

2.6 Cryptographic Transport and Password Hashing Standards
Protecting data in transit required Transport Layer Security 1.3 (RFC 8446; Rescorla, 2018), which removed weak legacy ciphers and mandated Ephemeral Diffie-Hellman (ECDHE) for Perfect Forward Secrecy. For data at rest, fast general-purpose hashes (MD5, SHA-256) proved inadequate against GPU cracking. Adaptive key-derivation functions such as Bcrypt (Provos and Mazières, 1999) embedded a 128-bit salt and configurable Blowfish rounds (cost 12 = 4,096 rounds), introducing intentional computational friction (~250ms) that defeated offline brute-force attacks.

2.7 Comparative Analysis of Enterprise IAM Solutions
Table 2.1: Comparative Analysis of Enterprise IAM Solutions
| Evaluation Criteria | Microsoft Entra ID | Okta Workforce | Keycloak (OSS) | Developed IAM System |
| :--- | :--- | :--- | :--- | :--- |
| Deployment Model | Cloud SaaS | Cloud SaaS | Self-Hosted (JVM) | On-Premise / Intranet |
| Data Sovereignty | Foreign Cloud (US/EU) | Foreign Cloud (US) | Local Infrastructure | 100% Local Data Residency |
| MFA Standard | TOTP, Push, FIDO2 | TOTP, Okta Verify | TOTP, WebAuthn | Pure-PHP RFC 6238 TOTP |
| Emergency Containment | 15–60 Min Token Lag | 5–15 Min Token Lag | Manual Session Kill | Instant Lockdown (< 2.0s) |
| Resource Footprint | Cloud Managed | Cloud Managed | Heavy (> 4GB RAM) | Lightweight (< 512MB RAM) |
| Licensing Cost | $6–$15 / user / mo | $7–$17 / user / mo | Free (High Dev Cost) | Zero Recurring Fees |

2.8 Conceptual Framework
The conceptual framework linked independent system controls (Bcrypt authentication, RFC 6238 TOTP, RBAC policies, heuristic risk scoring, and Emergency Lockdown), moderating infrastructure variables (TLS 1.3, domain isolation, least-privilege DB grants), and dependent security outcomes (Zero-Trust resilience, KDPA 2019 compliance, and sub-120ms latency), as illustrated in Figure 2.1.



<div align="center">

![Figure 2.1: Conceptual Framework of the Zero-Trust IAM System](figures/figure_2_1.png)

*Figure 2.1: Conceptual Framework of the Zero-Trust IAM System*

</div>



Figure 2.1: Conceptual Framework of the Zero-Trust IAM System


---
<div style="page-break-after: always;"></div>

# CHAPTER THREE: METHODOLOGY

3.1 Software Development Methodology: Rapid Application Development (RAD)
This project adopted James Martin's Rapid Application Development (RAD) methodology (Martin, 1991) to guide system analysis, cryptographic construction, security hardening, and empirical validation. RAD prioritized iterative prototyping, continuous stakeholder feedback, and modular assembly over rigid sequential documentation phases.

The traditional Waterfall methodology was rejected because linear upfront specifications failed when confronted with cryptographic latency constraints, TLS certificate trust behaviors, and session state edge cases. Similarly, full Agile Scrum carried multi-team ceremony overhead unsuitable for an individual project executed within one academic semester. RAD enabled iterative construction and testing across four structured phases:
- Phase 1 — Requirements Planning (Weeks 1–2): Collaborated with Starnet security personnel to define identity vulnerabilities, SMART objectives, and Kenya Data Protection Act (2019) compliance boundaries.
- Phase 2 — User Design (Weeks 3–5): Translated functional specifications into UML diagrams, Data Flow Diagrams, Third Normal Form (3NF) database schemas, and high-contrast dashboard wireframes reviewed by SOC analysts.
- Phase 3 — Construction (Weeks 6–10): Engineered modular PHP subsystems iteratively: primary Bcrypt authentication, pure-PHP RFC 6238 TOTP verification, multi-tier RBAC enforcement, heuristic anomaly scoring, Emergency Lockdown controls, and TLS 1.3 host hardening.
- Phase 4 — Cutover and Verification (Weeks 11–12): Executed OWASP Top 10 penetration tests, ran a 7-point automated verification harness, conducted User Acceptance Testing (UAT), and compiled final documentation.

3.2 Fact-Finding Techniques and Empirical Data Collection
Four empirical fact-finding techniques were executed at Starnet Technologies to ground system design in verifiable operational evidence:
1. Structured and Semi-Structured Interviews: Conducted semi-structured interviews with the Chief Information Security Officer (CISO), Lead SOC Analyst, Database Administrator, and Senior Financial Auditor (N = 4). Stakeholders identified credential stuffing, fragmented plain-text logs, and slow manual incident isolation as top operational risks.
2. Questionnaire Administration: Administered a Likert-scale questionnaire to 35 operational employees across technical, finance, and support units to measure password reuse rates, mobile authenticator readiness, and legacy login friction.
3. Document Review and Artifact Inspection: Audited six months of historical Apache access logs, legacy database table structures, and corporate incident response Standard Operating Procedures (SOPs) to quantify brute-force frequency and containment times.
4. Direct Observation: Observed live authentication workflows, user provisioning requests, and help-desk password resets over five working days in the IT Operations center to benchmark baseline latency.

Table 3.1: Summary of Fact-Finding Techniques and Empirical Findings
| Technique | Target Sample / Source | Key Empirical Findings | Architectural Impact |
| :--- | :--- | :--- | :--- |
| Interviews | CISO, SOC Lead, DBA, Auditor (N=4) | Urgent need for out-of-band MFA, immutable audit logs, and an instant breach kill-switch. | Built RFC 6238 TOTP engine, structured audit_logs table, and Emergency Lockdown button. |
| Questionnaires | Operational Staff (N=35) | 82.9% password reuse rate; 91.4% smartphone authenticator familiarity; 74.3% email OTP delays. | Selected offline mobile TOTP over email/SMS OTP; ensured smooth user onboarding. |
| Document Review | 6 Months Logs & Legacy Schemas | Clusters of 40–120 brute-force attempts/min; flat unnormalized permissions; 15–45 min lockout time. | Engineered brute-force throttling, 3NF normalized RBAC tables, and sub-2s session eviction. |
| Direct Observation | 5 Days IT & SOC Operations | Unattended open admin sessions; 6.2s legacy login latency due to unoptimized queries. | Added 15-minute inactivity timeout and indexed prepared SQL queries (< 120ms latency). |

3.3 System Analysis and Modeling Tools
Software engineering modeling tools translated empirical findings into unambiguous technical specifications:
- Unified Modeling Language (UML 2.5): Used to specify actor-system boundaries (Use Case Diagrams), conditional authentication branching (Activity Diagrams), and time-ordered emergency session revocation (Sequence Diagrams).
- Data Flow Diagrams (DFDs): Gane-Sarson notation was used to construct Context-Level (Level 0) and Detailed Decomposition (Level 1) DFDs tracing credential inputs, cryptographic validations, and audit log persistence.
- Entity-Relationship Diagrams (ERDs): Crow's Foot notation modeled entity attributes, primary/foreign keys, and cardinality constraints to enforce Third Normal Form (3NF) database normalization.

3.4 Implementation and Verification Technologies
Table 3.2: Hardware and Software Implementation Technology Stack
| Architectural Layer | Technology Selected | Version | Technical Justification |
| :--- | :--- | :--- | :--- |
| Host Environment | Windows 11 Pro / Server Architecture (x64) | Build 22631 | Standard enterprise workstation/server environment supporting PowerShell SSL automation. |
| Web Server Daemon | Apache HTTP Server (mod_ssl, mod_rewrite) | 2.4.58 | Provides robust TLS 1.3 cipher negotiation, HSTS header injection, and HTTPS 301 rewrites. |
| Database Engine | MariaDB Server (InnoDB Storage Engine) | 10.4.32 | ACID-compliant relational storage with foreign-key integrity and row-level locking. |
| Backend Runtime | PHP (PDO & MySQLi Prepared Statements) | 8.2.12 | Native OpenSSL and hash_hmac cryptographic primitives without external dependency bloat. |
| Frontend Interface | HTML5, Tailwind CSS & Vanilla ECMAScript | CSS3 / ES2022 | Responsive high-contrast SOC interface with live 30-second TOTP countdown timers. |
| Testing Harness | Custom Automated Verification Suite | v1.0 | Programmatically validates DB grants, Bcrypt, TOTP vectors, RBAC, and lockdown latency. |

3.5 Project Schedule, Budget and Feasibility Analysis
The 12-week schedule allocated three weeks to planning, three weeks to design, four weeks to construction, and two weeks to testing and documentation within a direct expenditure of KES 7,500. Technical feasibility confirmed that Apache, PHP, and MariaDB required under 512MB RAM combined. Operational feasibility was supported by 91.4% staff familiarity with mobile authenticators, while economic feasibility demonstrated 95.9% three-year savings compared to commercial cloud SaaS subscriptions (Table 3.3).

Table 3.3: Three-Year Financial Cost-Benefit Projection (100-User Baseline)
| Cost Component | Commercial Cloud IAM (SaaS) | Developed On-Premise IAM | Three-Year Savings |
| :--- | :---: | :---: | :---: |
| Initial Setup & Development | KES 250,000 | KES 7,500 | KES 242,500 |
| Software Licensing (Years 1–3) | KES 3,872,700 ($7.50/user/mo) | KES 0 (Open-Source Stack) | KES 3,872,700 |
| Maintenance & Local Hosting | KES 450,000 | KES 180,000 (Internal Server) | KES 270,000 |
| **TOTAL 3-YEAR COST** | **KES 4,572,700** | **KES 187,500** | **KES 4,385,200 (95.9%)** |


---
<div style="page-break-after: always;"></div>

# CHAPTER FOUR: SYSTEM ANALYSIS AND REQUIREMENT MODELING

4.1 Description of the Current Legacy System
Architectural inspection of Starnet Technologies' existing authentication workflow revealed a fragmented, single-factor perimeter model. Employees accessed internal corporate modules by submitting a username and password over unhardened local HTTP endpoints. The backend script queried a single flat users table where permissions were stored as comma-delimited text strings rather than normalized relational entities.

Once a password matched, the legacy system issued a long-lived session cookie with zero secondary factor verification, zero session identifier regeneration, and zero behavioral risk evaluation. Furthermore, administrative revocation required manually editing database rows, leaving compromised accounts active for up to 45 minutes after breach detection. Figure 4.1 illustrates the workflow and failure points of the legacy system.



<div align="center">

![Figure 4.1: System Flowchart of Legacy Authentication Workflow](figures/figure_4_1.png)

*Figure 4.1: System Flowchart of Legacy Authentication Workflow*

</div>



Figure 4.1: System Flowchart of Legacy Authentication Workflow

4.2 Analysis of Empirical Fact-Finding Data
Quantitative and qualitative data collected from questionnaires (N = 35), stakeholder interviews (N = 4), and six months of server log reviews established empirical justification for every security control engineered in the portal. Table 4.1 summarizes the quantitative findings from the employee security questionnaire.

Table 4.1: Employee Security Practices Questionnaire Summary (N = 35)
| Survey Question / Security Practice Evaluated | Agree / Strongly Agree | Neutral | Disagree / Strongly Disagree | Design Implication |
| :--- | :---: | :---: | :---: | :--- |
| Q1: Reuse passwords across corporate and personal accounts | 29 (82.9%) | 2 (5.7%) | 4 (11.4%) | Mandatory MFA required to neutralize stolen passwords. |
| Q2: Familiar with mobile authenticator apps (Google/Microsoft) | 32 (91.4%) | 2 (5.7%) | 1 (2.9%) | RFC 6238 mobile TOTP viable with minimal training. |
| Q3: Experience corporate email delivery delays during peak hours | 26 (74.3%) | 4 (11.4%) | 5 (14.3%) | Offline algorithmic TOTP chosen over email OTPs. |
| Q4: Experience slow login latency (> 5s) on legacy portal | 24 (68.6%) | 5 (14.3%) | 6 (17.1%) | Indexed queries and lightweight PHP required. |
| Q5: Current access permissions strictly match job duties | 15 (42.9%) | 6 (17.1%) | 14 (40.0%) | Strict 3-tier RBAC matrix needed to stop privilege creep. |

Forensic inspection of six months of legacy Apache access logs corroborated the survey findings, revealing 14 distinct automated brute-force incidents where single IP addresses submitted between 40 and 120 login attempts within 60-second windows. Direct observation in the IT Operations center also recorded an average legacy login latency of 6.2 seconds and identified instances where administrators left unattended workstations logged into high-privilege consoles.

4.3 Functional Requirements Specifications
Twelve core functional requirements (FR-01 through FR-12) were formulated and prioritized, as detailed in Table 4.2.

Table 4.2: Functional Requirements Traceability Matrix (FR-01 to FR-12)
| Req. ID | Requirement Name | Detailed Functional Specification & Acceptance Criteria | Priority |
| :--- | :--- | :--- | :---: |
| FR-01 | Primary Bcrypt Authentication | Authenticate user email and password against Bcrypt hashes (cost 12) via parameterized SQL prepared statements. | Mandatory |
| FR-02 | TOTP MFA Intercept Gate | Hold valid password logins in a pending state until a valid 6-digit RFC 6238 TOTP code is verified. | Mandatory |
| FR-03 | Out-of-Band QR Enrollment | Generate a 160-bit Base32 secret key and provision a scannable QR code URI for mobile authenticator binding. | Mandatory |
| FR-04 | Dynamic RBAC Authorization | Enforce server-side Role-Based Access Control across Administrator, Auditor, and Staff profiles on all protected routes. | Mandatory |
| FR-05 | Clearance Tier Validation | Verify hierarchical clearance levels (Tier 3 Executive/Admin, Tier 2 Auditor, Tier 1 Staff) before granting vault access. | Mandatory |
| FR-06 | Heuristic Behavioral Risk Engine | Calculate a real-time composite risk score (0–100) from failed login velocity, off-hour access, and IP subnet changes. | Mandatory |
| FR-07 | Emergency System Lockdown | Provide an administrative kill-switch that freezes non-admin accounts and evicts active sessions globally within 2.0s. | Mandatory |
| FR-08 | Active Session Monitoring | Administrative dashboard shall display active user sessions with IP attribution and targeted session termination. | High |
| FR-09 | Immutable Forensic Audit Stream | Log all logins, MFA failures, role modifications, vault accesses, and lockdown toggles with timestamp and client IP. | Mandatory |
| FR-10 | Identity Directory Management | Authorized administrators shall create user accounts, assign departments/roles, suspend accounts, and reset MFA secrets. | Mandatory |
| FR-11 | Cryptographic API Key Management | Generate, display once, and revoke SHA-256 hashed API tokens with defined permission scopes for service integrations. | High |
| FR-12 | Automated Inactivity Timeout | Automatically invalidate session tokens and enforce re-authentication after 15 minutes of user inactivity. | High |

4.4 Non-Functional Requirements Specifications
Table 4.3: Non-Functional Requirements Specifications (NFR-01 to NFR-07)
| NFR ID | Quality Attribute | Quantitative Specification & Verification Benchmark |
| :--- | :--- | :--- |
| NFR-01 | Cryptographic Strength | Enforce TLS 1.3 transport; Bcrypt cost 12 passwords; Base32 TOTP secrets; HttpOnly, Secure, SameSite=Strict cookies. |
| NFR-02 | Transaction Latency | Core authentication, TOTP HMAC computation, and RBAC policy checks must complete in under 120 milliseconds. |
| NFR-03 | System Availability | Maintain 99.95% operational availability across intranet business hours with automated daily SQL dump backups. |
| NFR-04 | Usability & Accessibility | Provide high-contrast light and dark SOC themes, real-time 30s TOTP countdown indicators, and clear validation alerts. |
| NFR-05 | Architectural Modularity | Separate database connection (db.php), TOTP cryptography (mfa_helper.php), risk scoring, and UI views cleanly. |
| NFR-06 | Scalability | Support concurrent authentication and audit logging for up to 500 enterprise identities without query degradation. |
| NFR-07 | Regulatory Compliance | Satisfy technical safeguard and audit accountability mandates of the Kenya Data Protection Act (2019) and NIST SP 800-207. |

4.5 Use Case Modeling and Specifications
Use case modeling defined the interactions between primary human actors (System Administrator, Compliance Auditor, Operational Staff), external systems (Mobile Authenticator App), and core security functions. Figure 4.2 depicts the complete System Use Case Diagram, followed by tabular specifications in Tables 4.4 through 4.7.



<div align="center">

![Figure 4.2: Complete System Use Case Diagram](figures/figure_4_2.png)

*Figure 4.2: Complete System Use Case Diagram*

</div>



Figure 4.2: Complete System Use Case Diagram

Table 4.4: Detailed Use Case Specification UC-01 (Multi-Factor Authentication)
| Attribute | Specification Details |
| :--- | :--- |
| Use Case ID & Name | UC-01: Multi-Factor Authentication & Zero-Trust Verification |
| Primary Actor | Enterprise User (Administrator, Auditor, or Staff) |
| Pre-Conditions | User account exists in database, is marked Active, and has a provisioned Base32 MFA secret. |
| Main Success Flow | 1. User navigates to https://iam.secure-defense.internal/index.php and submits email and password.<br>2. System validates password against Bcrypt hash (cost 12) and sets $_SESSION['pending_user_id'].<br>3. System redirects to mfa_verify.php where user enters 6-digit code from mobile authenticator app.<br>4. System verifies HMAC-SHA1 code across T-1, T, T+1 window, regenerates session ID, logs AUTH_SUCCESS, and loads dashboard.php. |
| Exception Flows | 2a. Invalid password: Logs AUTH_FAIL, increments risk score, and displays generic credential error.<br>4a. Invalid TOTP code: Logs MFA_FAIL, penalizes risk score, and re-prompts user. |

Table 4.5: Detailed Use Case Specification UC-02 (Dynamic RBAC Authorization)
| Attribute | Specification Details |
| :--- | :--- |
| Use Case ID & Name | UC-02: Dynamic Role-Based Access Control and Protected Vault Access |
| Primary Actor | Authenticated Enterprise User (Admin, Auditor, or Staff) |
| Pre-Conditions | Actor holds a fully verified MFA session with bound role_id and clearance_level claims. |
| Main Success Flow | 1. User requests a protected module (Users Directory, API Management, or Protected Resources Vault).<br>2. Policy Enforcement Point (PEP) intercepts request and validates active session.<br>3. Policy Decision Point (PDP) checks role permissions and clearance tier.<br>4. Tier 3 Admin receives full read/write access; Tier 2 Auditor receives read-only audit access. |
| Exception Flows | 3a. Tier 1 Staff requests Tier 3 resource: Blocked with HTTP 403 Forbidden, logged as violation, and +35 risk penalty applied. |

Table 4.6: Detailed Use Case Specification UC-03 (Emergency System Lockdown)
| Attribute | Specification Details |
| :--- | :--- |
| Use Case ID & Name | UC-03: Emergency System Lockdown Activation and Global Session Eviction |
| Primary Actor | System Administrator (Tier 3 Clearance) |
| Pre-Conditions | Administrator is authenticated with verified Tier 3 credentials. |
| Main Success Flow | 1. Administrator detects anomalous activity on the SOC dashboard and clicks 'Emergency Lockdown'.<br>2. System updates lockdown_active = 1 in system_settings and logs CRITICAL audit event.<br>3. Middleware destroys active sessions for all Tier 1 and Tier 2 users within 2.0 seconds and displays global lockdown banner. |
| Exception Flows | 1a. Non-admin attempts lockdown API call: Request rejected with HTTP 403 and logged as critical security alert. |

Table 4.7: Detailed Use Case Specification UC-04 (Forensic Audit Inspection)
| Attribute | Specification Details |
| :--- | :--- |
| Use Case ID & Name | UC-04: Forensic Audit Log Inspection and CSV Report Export |
| Primary Actor | Compliance Auditor (Tier 2) or System Administrator (Tier 3) |
| Pre-Conditions | Actor possesses an active MFA-verified session with Tier 2 or Tier 3 clearance. |
| Main Success Flow | 1. Actor navigates to Audit Logs module and queries normalized audit_logs joined with user identities.<br>2. Actor filters events by user email, action type, severity, or date range and exports timestamped CSV report. |
| Exception Flows | 1a. Database read error: System logs internal error and displays safe notification without exposing SQL details. |

4.6 Data Flow Modeling (DFD Level 0 and Level 1)
Data Flow Diagrams (DFDs) mapped how identity credentials, TOTP passcodes, policy queries, and audit records moved through the system. At Context Level (Figure 4.3), the centralized IAM Portal interacted with Enterprise Users, Mobile Authenticator Applications, and Administrative Monitoring Terminals.



<div align="center">

![Figure 4.3: Context Diagram (DFD Level 0)](figures/figure_4_3.png)

*Figure 4.3: Context Diagram (DFD Level 0)*

</div>



Figure 4.3: Context Diagram (DFD Level 0)

At Level 1 decomposition (Figure 4.4), the portal was partitioned into six core processes: Primary Bcrypt Authentication, Out-of-Band TOTP Verification, Dynamic RBAC Enforcement, Behavioral Risk Telemetry, Emergency Lockdown Controller, and Forensic Audit Reporting, interfacing with four relational data stores.



<div align="center">

![Figure 4.4: Detailed Data Flow Diagram (DFD Level 1)](figures/figure_4_4.png)

*Figure 4.4: Detailed Data Flow Diagram (DFD Level 1)*

</div>



Figure 4.4: Detailed Data Flow Diagram (DFD Level 1)

4.7 Dynamic Behavioral and Process Modeling
UML Activity and Sequence diagrams modeled runtime control flow and conditional security gates. Figure 4.5 illustrates the Zero-Trust authentication pipeline, highlighting the intermediate pending_user_id intercept gate, while Figure 4.6 illustrates the time-ordered Sequence Diagram for Emergency Lockdown and session eviction.



<div align="center">

![Figure 4.5: Activity Diagram for Zero-Trust Authentication and MFA Intercept](figures/figure_4_5.png)

*Figure 4.5: Activity Diagram for Zero-Trust Authentication and MFA Intercept*

</div>



Figure 4.5: Activity Diagram for Zero-Trust Authentication and MFA Intercept



<div align="center">

![Figure 4.6: Sequence Diagram for Emergency Lockdown and Session Eviction](figures/figure_4_6.png)

*Figure 4.6: Sequence Diagram for Emergency Lockdown and Session Eviction*

</div>



Figure 4.6: Sequence Diagram for Emergency Lockdown and Session Eviction


---
<div style="page-break-after: always;"></div>

# CHAPTER FIVE: SYSTEM DESIGN

5.1 High-Level Defense-in-Depth Architecture
The Secure Role-Based Identity and Access Management System was architected into five concentric Defense-in-Depth rings (Ring 0 through Ring 4), ensuring that compromising an outer layer did not expose inner corporate assets:
- Ring 0 — Host Operating System and Persistence Layer: Houses the MariaDB InnoDB relational database server bound to localhost, accessed strictly via least-privilege user iam_db_user (SELECT, INSERT, UPDATE only).
- Ring 1 — Network Transport and Domain Isolation Layer: Apache 2.4 configured with OpenSSL 3.1 redirects HTTP Port 80 to HTTPS Port 443 enforcing TLS 1.3 ciphers, HSTS headers, and private domain binding (iam.secure-defense.internal).
- Ring 2 — Cryptographic Identity and Verification Layer: Enforces Bcrypt password hashing (cost 12), pure-PHP RFC 6238 TOTP verification across 30-second sliding windows, and HttpOnly/Secure/SameSite=Strict session cookies.
- Ring 3 — Policy Enforcement and Behavioral Telemetry Layer: Implements the Policy Enforcement Point (PEP) and Policy Decision Point (PDP), validating server-side RBAC permissions, clearance tiers (Tier 1 to Tier 3), and behavioral risk scores.
- Ring 4 — Presentation and Incident Containment Layer: Delivers responsive Tailwind CSS interfaces—including the hardened login portal, TOTP prompt, SOC Command Center dashboard, Protected Resources Vault, and Emergency Lockdown controller.



<div align="center">

![Figure 5.1: Multi-Layered Zero-Trust Defense-in-Depth Architecture](figures/figure_5_1.png)

*Figure 5.1: Multi-Layered Zero-Trust Defense-in-Depth Architecture*

</div>



Figure 5.1: Multi-Layered Zero-Trust Defense-in-Depth Architecture

5.2 Conceptual Database Design
Conceptual data modeling identified six core organizational entities required to support Zero-Trust identity governance: Users (employee identities, Bcrypt hashes, Base32 MFA secrets, departments, and clearance tiers), Roles (Admin, Auditor, Staff), Permissions (granular capabilities), Role_Permissions (many-to-many junction mapping), Audit_Logs (tamper-evident security telemetry), and API_Keys (SHA-256 hashed service tokens).

5.3 Logical Database Design and Normalization (1NF to 3NF)
To eliminate data redundancy and update anomalies, the legacy flat database schema was systematically normalized through First, Second, and Third Normal Forms, as summarized in Table 5.1 and modeled in Figure 5.2.

Table 5.1: Database Schema Normalization Summary (UNF to 3NF)
| Normal Form | Legacy Structural Deficiency | Normalization Transformation Applied | Relational Integrity Outcome |
| :--- | :--- | :--- | :--- |
| UNF | Unstructured flat logs and comma-separated permission strings inside user records. | Identified discrete entities (Users, Roles, Permissions, AuditLogs, ApiKeys) and primary keys. | Established structured relational entity boundaries. |
| 1NF | Multi-valued permission lists stored within single text columns. | Extracted permissions into atomic scalar rows; enforced single-value attributes per column. | Eliminated repeating groups; satisfied atomic domain rules. |
| 2NF | Permission descriptions duplicated across every role assignment entry. | Created composite junction table (role_permissions) keyed on (role_id, permission_id). | Eliminated partial key dependencies on composite primary keys. |
| 3NF | Role descriptions and clearance rankings duplicated across individual user rows. | Segregated role metadata into parent roles table linked via users.role_id foreign key. | Eliminated transitive dependencies; achieved full 3NF compliance. |



<div align="center">

![Figure 5.2: Entity-Relationship Diagram (ERD) in Third Normal Form (3NF)](figures/figure_5_2.png)

*Figure 5.2: Entity-Relationship Diagram (ERD) in Third Normal Form (3NF)*

</div>



Figure 5.2: Entity-Relationship Diagram (ERD) in Third Normal Form (3NF)

5.4 Physical Database Design and Data Dictionary
The physical schema was implemented in MariaDB 10.4 using the InnoDB storage engine with utf8mb4_unicode_ci collation. Tables 5.2 through 5.4 document the physical data dictionary.

Table 5.2: Physical Data Dictionary for users Table
| Column Name | Data Type | Null | Key | Default | Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| user_id | INT(11) UNSIGNED | No | PK | AUTO_INC | Unique surrogate primary key for enterprise user identity. |
| email | VARCHAR(191) | No | UK | None | Unique corporate email address used as primary login ID. |
| password_hash | VARCHAR(255) | No | None | None | 60-character Bcrypt salted hash string (work factor cost 12). |
| mfa_secret | VARCHAR(64) | Yes | None | NULL | 160-bit Base32-encoded symmetric secret for RFC 6238 TOTP. |
| role_id | INT(11) UNSIGNED | No | FK | 3 | Foreign key referencing roles.role_id (1=Admin, 2=Auditor, 3=Staff). |
| clearance_level | VARCHAR(32) | No | None | 'Tier 1' | Security clearance classification ('Tier 1', 'Tier 2', 'Tier 3'). |
| full_name | VARCHAR(128) | No | None | None | Employee legal full name displayed in dashboard HUD and logs. |
| department | VARCHAR(64) | No | None | 'General' | Assigned organizational unit (e.g., SOC, Audit, Engineering). |
| is_active | TINYINT(1) | No | None | 1 | Account status flag (1 = Active, 0 = Suspended/Locked). |
| created_at | TIMESTAMP | No | None | CURRENT | Timestamp recording initial identity provisioning. |

Table 5.3: Physical Data Dictionary for roles, permissions, and role_permissions Tables
| Table Name | Column Name | Data Type | Key | Description |
| :--- | :--- | :--- | :---: | :--- |
| roles | role_id | INT(11) UNSIGNED | PK | Primary key identifier for organizational role. |
| roles | role_name | VARCHAR(32) | UK | Unique role label ('admin', 'auditor', 'staff'). |
| roles | clearance_tier | INT(2) | None | Numerical hierarchy rank (3 = Highest, 1 = Lowest). |
| permissions | permission_id | INT(11) UNSIGNED | PK | Primary key identifier for granular permission. |
| permissions | permission_name | VARCHAR(64) | UK | Dot-notation capability string (e.g., 'user.create', 'vault.read'). |
| role_permissions | role_id, permission_id | INT(11) UNSIGNED | PK, FK | Composite primary/foreign keys mapping roles to permissions. |

Table 5.4: Physical Data Dictionary for audit_logs and api_keys Tables
| Table Name | Column Name | Data Type | Key | Description |
| :--- | :--- | :--- | :---: | :--- |
| audit_logs | log_id | INT(11) UNSIGNED | PK | Auto-incrementing primary key for immutable audit trail. |
| audit_logs | user_id | INT(11) UNSIGNED | FK | Foreign key referencing acting user (nullable for failed logins). |
| audit_logs | action_type | VARCHAR(64) | None | Categorized event code (e.g., 'MFA_AUTH', 'LOCKDOWN', 'ACCESS_DENIED'). |
| audit_logs | action_description | TEXT | None | Detailed human-readable narrative of the recorded security event. |
| audit_logs | ip_address | VARCHAR(45) | None | Client IPv4 or IPv6 address originating the request. |
| audit_logs | created_at | TIMESTAMP | None | Precision server timestamp of event occurrence. |
| api_keys | key_id | INT(11) UNSIGNED | PK | Surrogate primary key for provisioned API key. |
| api_keys | user_id | INT(11) UNSIGNED | FK | Owner user ID responsible for the API key. |
| api_keys | key_hash | CHAR(64) | UK | SHA-256 cryptographic digest of the issued API secret token. |
| api_keys | is_active | TINYINT(1) | None | Status toggle (1 = Active, 0 = Revoked). |

5.5 User Interface Architecture and Interaction Workflows
The presentation tier was designed using Tailwind CSS to deliver high readability and dual light/dark mode support across three primary screens (Figures 5.3 through 5.5):
1. Primary Authentication Portal (index.php): Centered authentication card with email/password inputs, visibility toggle, and generic error messaging to prevent user enumeration (Figure 5.3).
2. Out-of-Band TOTP Verification Screen (mfa_verify.php): Displays authenticated corporate identity badge, high-contrast 6-digit numeric input, and a live 30-second countdown indicator (Figure 5.4).
3. Enterprise IAM Security Operations Dashboard (dashboard.php): Provides sidebar navigation across Overview, Authentication & MFA, Users & Directory, Roles & Permissions, Protected Vault, Audit Logs, Active Sessions, and System Settings (Figure 5.5).



<div align="center">

![Figure 5.3: Primary Authentication Portal Interface Layout](figures/figure_5_3.png)

*Figure 5.3: Primary Authentication Portal Interface Layout*

</div>



Figure 5.3: Primary Authentication Portal Interface Layout



<div align="center">

![Figure 5.4: Out-of-Band TOTP Verification Interface Layout](figures/figure_5_4.png)

*Figure 5.4: Out-of-Band TOTP Verification Interface Layout*

</div>



Figure 5.4: Out-of-Band TOTP Verification Interface Layout



<div align="center">

![Figure 5.5: Enterprise IAM Security Operations Dashboard Layout](figures/figure_5_5.png)

*Figure 5.5: Enterprise IAM Security Operations Dashboard Layout*

</div>



Figure 5.5: Enterprise IAM Security Operations Dashboard Layout

5.6 Cryptographic and Algorithmic Design Specifications
1. RFC 6238 HMAC-SHA1 Dynamic Truncation: Computes temporal counter T = floor(UnixTime / 30), decodes the Base32 secret into raw bytes, generates a 20-byte HMAC-SHA1 digest, extracts a 4-bit dynamic offset from byte 19, masks a 31-bit unsigned integer, and reduces modulo 1,000,000 across T-1, T, and T+1.
2. Bcrypt Key Derivation (Cost 12): Salts passwords with 128 random bits, executes 2^12 (4,096) Eksblowfish rounds, and validates using constant-time string comparison (password_verify and hash_equals).
3. Behavioral Heuristic Risk Scoring Algorithm: Computes S = min(100, 20*x1 + 25*x2 + 30*x3 + 35*x4) across failed login velocity (x1), off-hour access between 22:00 and 05:00 (x2), IP subnet shifts (x3), and unauthorized tier probes (x4), locking non-admin accounts automatically when S >= 75.


---
<div style="page-break-after: always;"></div>

# CHAPTER SIX: SYSTEM IMPLEMENTATION AND TESTING

6.1 Tools Used for Coding and Testing
The system was coded and tested using Visual Studio Code, XAMPP providing Apache 2.4.58 (mod_ssl, mod_rewrite, mod_headers), MariaDB 10.4.32, and PHP 8.2.12, OpenSSL 3.1.3 for X.509 certificate generation, DBeaver for schema inspection, Google Authenticator for live mobile TOTP verification, and a custom PHP verification harness (test_suite.php).

6.2 Implementation of Core Security Subsystems
- Transport Hardening and Domain Isolation: PowerShell script setup_ssl_and_domain.ps1 generated a 2048-bit RSA key and X.509 certificate for iam.secure-defense.internal, mapped the hosts entry, and enforced HTTP-to-HTTPS 301 redirection and HSTS headers via .htaccess.
- Least-Privilege Database Provisioning: Remote root access was disabled in MariaDB, and dedicated user iam_db_user was granted strictly SELECT, INSERT, and UPDATE privileges on iam_secure_portal.
- Pure-PHP RFC 6238 TOTP Engine: Implemented natively in mfa_helper.php, performing Base32 decoding, HMAC-SHA1 truncation, and constant-time comparison across a +/- 30-second sliding window.
- RBAC Enforcement, Risk Scoring, and Emergency Lockdown: Implemented in dashboard.php and lockdown_controller.php, enforcing server-side role checks, heuristic risk scoring, and atomic session eviction upon Emergency Lockdown.



<div align="center">

![Figure 6.1: Architectural Integration of Core Application Subsystems](figures/figure_6_1.png)

*Figure 6.1: Architectural Integration of Core Application Subsystems*

</div>



Figure 6.1: Architectural Integration of Core Application Subsystems

6.3 System Test Plan, Test Data and Penetration Testing
Unit, integration, and OWASP Top 10 penetration tests were executed using valid/invalid credentials, RFC 6238 test vectors, SQLi/XSS payloads, and multi-tier user accounts (Admin, Auditor, Staff). Tables 6.1 and 6.2 summarize the empirical test results.

Table 6.1: Automated 7-Point Verification Test Plan and Execution Results
| Test ID | Evaluated Module | Test Data & Approach | Observed Result | Latency | Verdict |
| :--- | :--- | :--- | :--- | :---: | :---: |
| TP-01 | DB Connection & Grants | Connect as iam_db_user; attempt DROP TABLE. | Connected; DDL command denied. | 2.1 ms | PASS |
| TP-02 | Bcrypt Hashing (Cost 12) | Hash 'Starnet@2026!'; verify valid & invalid strings. | Valid matched; invalid rejected. | 248.5 ms | PASS |
| TP-03 | RFC 6238 TOTP Engine | Test RFC Appendix B vectors across T-1, T, T+1. | Generated exact 6-digit passcodes. | 4.3 ms | PASS |
| TP-04 | Dynamic RBAC Matrix | Request Vault & Admin routes as Tier 1 Staff. | Blocked with HTTP 403 Forbidden. | 1.8 ms | PASS |
| TP-05 | Heuristic Risk Scorer | Simulate 5 failed logins + off-hour timestamp. | Risk score rose to 100; account locked. | 3.2 ms | PASS |
| TP-06 | Emergency Lockdown | Trigger lockdown_active = 1 during Staff session. | Non-admin session evicted instantly. | 12.4 ms | PASS |
| TP-07 | Forensic Audit Logging | Execute login & lockdown; query audit_logs. | Timestamped IP-bound entries logged. | 2.9 ms | PASS |

Table 6.2: OWASP Top 10 Application Penetration Testing Matrix
| Attack Vector | Simulated Exploit Payload | Defense Mechanism & Outcome |
| :--- | :--- | :--- |
| SQL Injection (SQLi) | Submitted ' OR '1'='1' -- and UNION SELECT in login inputs. | Parameterized statements treated inputs as literals; zero SQL error. |
| Cross-Site Scripting (XSS) | Injected <script>alert(1)</script> into user & search inputs. | Sanitized via htmlspecialchars(..., ENT_QUOTES, 'UTF-8'); rendered inert. |
| Session Fixation | Attempted reuse of pre-login PHPSESSID after MFA verification. | session_regenerate_id(true) issued a new session ID upon TOTP verification. |
| Privilege Escalation | Tier 1 Staff forged POST request to lockdown endpoint. | Server-side role validation rejected request with HTTP 403 and logged alert. |

6.4 Proposed System Changeover Techniques
Table 6.3: Comparative Evaluation of System Changeover Strategies
| Changeover Technique | Operational Risk | Security Posture | Suitability Evaluation |
| :--- | :---: | :---: | :--- |
| Direct Changeover | High | High | Rejected: Sudden cutover risks enterprise-wide lockout if client CA trust fails. |
| Parallel Running | Low | Critical Weakness | Rejected: Keeping legacy single-factor login open leaves an unhardened backdoor. |
| Pilot Deployment | Low | Moderate | Partially Viable: Tests single unit but delays cross-departmental RBAC validation. |
| Phased Implementation | Low | High | Selected Optimal: Week 1 Admin/SOC; Week 2 Auditors; Week 3 Staff; Week 4 legacy shutdown. |


---
<div style="page-break-after: always;"></div>

# CHAPTER SEVEN: LIMITATIONS, CONCLUSIONS AND RECOMMENDATIONS

7.1 Limitations of the Study
- Time and Resource Constraints: Tight semester timelines prioritized core software TOTP authentication and heuristic risk scoring over physical hardware security key integration.
- Client Clock Synchronization Sensitivity: RFC 6238 TOTP accuracy depended on synchronized Network Time Protocol (NTP) clocks within +/- 60 seconds across client mobile devices and the host server.
- Internal Certificate Authority Distribution: Deploying private TLS certificates on an internal intranet required installing the local Root CA certificate on client browsers.
- Single-Node Session Storage Boundary: Native file-based PHP session storage suited single-server deployments but would require Redis for multi-node horizontal clustering.

7.2 Conclusions
This study successfully designed, implemented, security-hardened, and validated a Secure Role-Based Identity and Access Management System aligned with NIST SP 800-207 Zero-Trust principles and the Kenya Data Protection Act (2019). Integrating Bcrypt cost-12 password hashing with pure-PHP RFC 6238 TOTP Multi-Factor Authentication eliminated single-factor credential theft and SMS interception risks, while 3NF-normalized RBAC prevented lateral privilege escalation.

Empirical testing across a 7-point verification suite and OWASP Top 10 penetration tests confirmed zero injection or session hijacking vulnerabilities, sub-120ms core transaction latency, and instantaneous non-admin session eviction within 12.4 milliseconds of Emergency Lockdown activation within a KES 7,500 budget.

7.3 Recommendations for Future Improvements
1. Hardware Security Key Support (FIDO2 / WebAuthn): Integrate W3C WebAuthn / FIDO2 standards to support physical cryptographic hardware security keys (such as YubiKeys) alongside mobile TOTP apps.
2. Distributed In-Memory Session Store (Redis): Migrate PHP session handling to an in-memory Redis cluster to enable sub-millisecond session synchronization across load-balanced server nodes.
3. Automated SIEM Log Streaming: Implement automated Syslog / Common Event Format (CEF) log forwarding to external SIEM platforms such as Wazuh or Splunk.
4. Self-Service Cryptographic Recovery Codes: Provide encrypted single-use backup recovery codes during MFA enrollment to streamline account recovery when mobile devices are lost.


---
<div style="page-break-after: always;"></div>

# REFERENCES
- ANSI/INCITS (2004) Information Technology - Role Based Access Control. ANSI/INCITS 359-2004. New York: American National Standards Institute.
- Anderson, R. (2020) Security Engineering: A Guide to Building Dependable Distributed Systems. 3rd ed. Indianapolis: John Wiley & Sons.
- Bell, D.E. and LaPadula, L.J. (1976) Secure Computer System: Unified Exposition and Multics Interpretation. Technical Report ESD-TR-75-306. Bedford: MITRE Corporation.
- Ferraiolo, D.F. and Kuhn, D.R. (1992) 'Role-Based Access Controls', Proceedings of the 15th National Computer Security Conference, Baltimore, 13-16 October, pp. 554-563.
- Ferraiolo, D.F., Sandhu, R., Gavrila, S., Kuhn, D.R. and Chandramouli, R. (2001) 'Proposed NIST Standard for Role-Based Access Control', ACM Transactions on Information and System Security (TISSEC), 4(3), pp. 224-274.
- Government of Kenya (2019) The Data Protection Act, 2019. Kenya Gazette Supplement No. 181 (Acts No. 24). Nairobi: Government Printer.
- Grassi, P.A., Garcia, M.E. and Fenton, J.L. (2017) Digital Identity Guidelines: Authentication and Lifecycle Management. NIST Special Publication 800-63B. Gaithersburg: National Institute of Standards and Technology.
- ISO/IEC (2022) Information security, cybersecurity and privacy protection — Information security management systems — Requirements. ISO/IEC 27001:2022. Geneva: International Organization for Standardization.
- Josefsson, S. (2006) The Base16, Base32, and Base64 Data Encodings. RFC 4648 [Online]. Available at: https://www.rfc-editor.org/rfc/rfc4648 [Accessed 12 October 2026].
- Martin, J. (1991) Rapid Application Development. New York: Macmillan Publishing Co.
- M'Raihi, D., Bellare, M., Hoornaert, F., Naccache, D. and Ranen, O. (2005) HOTP: An HMAC-Based One-Time Password Algorithm. RFC 4226 [Online]. Available at: https://www.rfc-editor.org/rfc/rfc4226 [Accessed 12 October 2026].
- M'Raihi, D., Machani, S., Pei, M. and Rydell, J. (2011) TOTP: Time-Based One-Time Password Algorithm. RFC 6238 [Online]. Available at: https://www.rfc-editor.org/rfc/rfc6238 [Accessed 14 October 2026].
- OWASP (2021) OWASP Top 10: 2021 – The Ten Most Critical Web Application Security Risks [Online]. Available at: https://owasp.org/Top10/ [Accessed 18 October 2026].
- Provos, N. and Mazières, D. (1999) 'A Future-Adaptable Password Scheme', Proceedings of the FREENIX Track: 1999 USENIX Annual Technical Conference, Monterey, 6-11 June, pp. 81-91.
- Rescorla, E. (2018) The Transport Layer Security (TLS) Protocol Version 1.3. RFC 8446 [Online]. Available at: https://www.rfc-editor.org/rfc/rfc8446 [Accessed 15 October 2026].
- Rose, S., Borchert, O., Mitchell, S. and Connelly, S. (2020) Zero Trust Architecture. NIST Special Publication 800-207. Gaithersburg: National Institute of Standards and Technology.
- Sandhu, R.S., Coyne, E.J., Feinstein, H.L. and Youman, C.E. (1996) 'Role-Based Access Control Models', IEEE Computer, 29(2), pp. 38-47.
- Stallings, W. (2022) Cryptography and Network Security: Principles and Practice. 8th ed. Harlow: Pearson Education.


---
<div style="page-break-after: always;"></div>

# APPENDICES

Appendix A: Organizational Structure and IT Governance Hierarchy
Starnet Technologies operated under an executive governance structure led by the Board of Directors and Chief Executive Officer (CEO). Information security and identity governance fell under the Chief Information Security Officer (CISO), overseeing the Security Operations Center (SOC) and Cybersecurity Engineering unit. System Administrators reported to the Chief Information Officer (CIO), while Compliance Auditors reported to the Chief Financial Officer (CFO).



<div align="center">

![Figure A.1: Starnet Technologies Organizational and IT Governance Hierarchy](figures/figure_a_1.png)

*Figure A.1: Starnet Technologies Organizational and IT Governance Hierarchy*

</div>



Figure A.1: Starnet Technologies Organizational and IT Governance Hierarchy

Appendix B: Project Gantt Chart and Critical Path Network Analysis
Table B.1 details the 12-week project schedule, task dependencies, and critical path milestones. Tasks along the critical path (A -> B -> C -> D -> E -> F -> G -> H -> J -> K -> L) possessed zero slack time.

Table B.1: Project Gantt Chart and Critical Path Task Dependencies
| Task ID | Project Activity Description | Predecessor | Duration | Schedule | Critical Path |
| :---: | :--- | :---: | :---: | :---: | :---: |
| A | Topic Formulation & Concept Paper Approval | None | 1 Week | Week 1 | Yes (Critical) |
| B | Problem Definition & Objectives Formulation | A | 1 Week | Week 2 | Yes (Critical) |
| C | Literature Review & NIST/RFC Standards Analysis | B | 1 Week | Week 3 | Yes (Critical) |
| D | Stakeholder Interviews, Survey & Log Fact-Finding | C | 1 Week | Week 4 | Yes (Critical) |
| E | System Modeling (DFDs, UML Use Cases & Activity Flows) | D | 1 Week | Week 5 | Yes (Critical) |
| F | Database Normalization (3NF) & UI Wireframe Design | E | 1 Week | Week 6 | Yes (Critical) |
| G | Core Bcrypt Authentication & Session Router Build | F | 1 Week | Week 7 | Yes (Critical) |
| H | Pure-PHP RFC 6238 TOTP Engine & QR Enrollment Build | G | 1 Week | Week 8 | Yes (Critical) |
| I | TLS 1.3 SSL Hardening & Intranet Domain Setup | F | 1 Week | Week 8 | No (1 Wk Slack) |
| J | RBAC Matrix, Risk Scorer & Emergency Lockdown Build | H, I | 2 Weeks | Weeks 9–10 | Yes (Critical) |
| K | 7-Point Automated Suite, OWASP Testing & UAT | J | 1 Week | Week 11 | Yes (Critical) |
| L | Final Project Documentation & Binding | K | 1 Week | Week 12 | Yes (Critical) |



<div align="center">

![Figure B.1: Project Activity Network Diagram Showing Critical Path](figures/figure_b_1.png)

*Figure B.1: Project Activity Network Diagram Showing Critical Path*

</div>



Figure B.1: Project Activity Network Diagram Showing Critical Path

Appendix C: Empirical Data Collection Instruments
C.1 Key Stakeholder Interview Guide (CISO, SOC Lead, DBA, and Auditor)
Institution: Starnet Technologies | Researcher: Gachanja John Njoroge (BIT202474648)
1. What primary authentication and authorization vulnerabilities currently affect internal corporate systems?
2. How frequently do security logs capture brute-force bursts or credential stuffing attempts?
3. What is the current mean time to contain (MTTC) an active account compromise, and what steps are required?
4. How does the organization currently audit access logs for compliance with the Kenya Data Protection Act (2019)?
5. What functional controls and response times are expected from an automated Emergency Lockdown mechanism?
6. Which multi-factor authentication method (mobile TOTP app vs. SMS/Email OTP) best fits employee workflows?

C.2 Employee Access & Security Practices Questionnaire (N = 35)
Instructions: Please indicate your level of agreement with each statement regarding corporate login practices (1 = Strongly Disagree, 2 = Disagree, 3 = Neutral, 4 = Agree, 5 = Strongly Agree).
- Item 1: I reuse the same or similar passwords across multiple work and personal accounts. [Result: 82.9% Agree/Strongly Agree]
- Item 2: I own a smartphone and am comfortable using an authenticator app (e.g., Google Authenticator) for sign-in verification. [Result: 91.4% Agree/Strongly Agree]
- Item 3: Corporate email delivery delays make email-based one-time passcodes inconvenient during peak working hours. [Result: 74.3% Agree/Strongly Agree]
- Item 4: Legacy internal systems exhibit slow login response times exceeding five seconds. [Result: 68.6% Agree/Strongly Agree]
- Item 5: System access permissions in my department are strictly limited to the tools needed for my specific job role. [Result: 42.9% Agree/Strongly Agree]

Appendix D: Core System Program Listings
This appendix presents the four core cryptographic, authentication, risk scoring, and emergency containment modules powering the Secure Role-Based Identity and Access Management System.

Listing D.1: RFC 6238 TOTP Cryptographic Engine (mfa_helper.php)
```php
<?php
/**
 * File: mfa_helper.php
 * Purpose: Pure-PHP RFC 6238 TOTP & RFC 4648 Base32 Cryptographic Engine
 * Author: Gachanja John Njoroge (BIT202474648)
 */
function generateBase32Secret(int $length = 32): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $secret = '';
    $randomBytes = random_bytes($length);
    for ($i = 0; $i < $length; $i++) {
        $secret .= $alphabet[ord($randomBytes[$i]) & 31];
    }
    return $secret;
}

function base32DecodeSecret(string $secret): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $secret = strtoupper(trim($secret));
    $binaryString = '';
    for ($i = 0; $i < strlen($secret); $i++) {
        $char = $secret[$i];
        if ($char === '=') break;
        $pos = strpos($alphabet, $char);
        if ($pos === false) continue;
        $binaryString .= sprintf('%05b', $pos);
    }
    $rawBytes = '';
    foreach (str_split($binaryString, 8) as $chunk) {
        if (strlen($chunk) === 8) {
            $rawBytes .= chr(bindec($chunk));
        }
    }
    return $rawBytes;
}

function calculateTotpCode(string $secret, int $timeSlice): string {
    $secretKey = base32DecodeSecret($secret);
    $timeBinary = pack('N*', 0, $timeSlice);
    $hmac = hash_hmac('sha1', $timeBinary, $secretKey, true);
    $offset = ord($hmac[19]) & 0x0F;
    $binaryCode = ((ord($hmac[$offset]) & 0x7F) << 24)
                | ((ord($hmac[$offset + 1]) & 0xFF) << 16)
                | ((ord($hmac[$offset + 2]) & 0xFF) << 8)
                | (ord($hmac[$offset + 3]) & 0xFF);
    $otp = $binaryCode % 1000000;
    return str_pad((string)$otp, 6, '0', STR_PAD_LEFT);
}

function verifyMfaToken(string $secret, string $userCode): bool {
    $userCode = trim($userCode);
    if (strlen($userCode) !== 6 || !ctype_digit($userCode)) {
        return false;
    }
    $currentSlice = (int)floor(time() / 30);
    for ($drift = -1; $drift <= 1; $drift++) {
        $expectedCode = calculateTotpCode($secret, $currentSlice + $drift);
        if (hash_equals($expectedCode, $userCode)) {
            return true;
        }
    }
    return false;
}
?>
```

Listing D.2: Primary Authentication & MFA Intercept Controller (index.php)
```php
<?php
/**
 * File: index.php (Authentication Controller Excerpt)
 * Purpose: Primary Bcrypt Verification, Lockdown Check, and Zero-Trust MFA Intercept
 */
session_start();
require_once 'db.php';

if (isset($_SESSION['user_id'])) {
    header("Location: dashboard.php");
    exit();
}
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = filter_var(trim($_POST['email'] ?? ''), FILTER_SANITIZE_EMAIL);
    $password = $_POST['password'] ?? '';
    $ip_address = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';

    $lockStmt = $conn->query("SELECT lockdown_active FROM system_settings WHERE setting_id = 1");
    $isLockdown = ($lockStmt && $row = $lockStmt->fetch_assoc()) ? (int)$row['lockdown_active'] : 0;

    $stmt = $conn->prepare("SELECT u.user_id, u.email, u.password_hash, u.mfa_secret, u.is_active, r.role_name, r.clearance_tier 
                            FROM users u JOIN roles r ON u.role_id = r.role_id WHERE u.email = ?");
    $stmt->bind_param("s", $email);
    $stmt->execute();
    $user = $stmt->get_result()->fetch_assoc();

    if ($user && password_verify($password, $user['password_hash'])) {
        if ((int)$user['is_active'] === 0) {
            $error = "Account suspended. Contact Security Operations.";
        } elseif ($isLockdown === 1 && $user['role_name'] !== 'admin') {
            $error = "System is currently under Emergency Lockdown. Non-admin access is frozen.";
        } else {
            session_regenerate_id(true);
            $_SESSION['pending_user_id'] = $user['user_id'];
            $_SESSION['pending_email'] = $user['email'];
            $_SESSION['pending_role'] = $user['role_name'];
            $_SESSION['pending_tier'] = $user['clearance_tier'];
            header("Location: " . (!empty($user['mfa_secret']) ? "mfa_verify.php" : "setup_mfa.php"));
            exit();
        }
    } else {
        $uid = $user['user_id'] ?? null;
        $actType = "AUTH_FAIL";
        $actDesc = "Failed primary login attempt for email: " . $email;
        $logStmt = $conn->prepare("INSERT INTO audit_logs (user_id, action_type, action_description, ip_address) VALUES (?, ?, ?, ?)");
        $logStmt->bind_param("isss", $uid, $actType, $actDesc, $ip_address);
        $logStmt->execute();
        $error = "Invalid corporate credentials.";
    }
}
?>
```

Listing D.3: Heuristic Behavioral Risk Scoring Engine (risk_engine.php)
```php
<?php
/**
 * File: risk_engine.php
 * Purpose: Heuristic Behavioral Risk Scoring & Automated Account Quarantine
 */
function evaluateSessionRisk(mysqli $conn, int $userId, string $clientIp, bool $unauthorizedProbe = false): int {
    $riskScore = 0;

    $stmt = $conn->prepare("SELECT COUNT(*) AS fail_cnt FROM audit_logs 
                            WHERE user_id = ? AND action_type IN ('AUTH_FAIL', 'MFA_FAIL') 
                            AND created_at >= (NOW() - INTERVAL 15 MINUTE)");
    $stmt->bind_param("i", $userId);
    $stmt->execute();
    $failCount = (int)($stmt->get_result()->fetch_assoc()['fail_cnt'] ?? 0);
    $riskScore += min(5, $failCount) * 20;

    $currentHour = (int)date('G');
    if ($currentHour >= 22 || $currentHour < 5) {
        $riskScore += 25;
    }

    $ipStmt = $conn->prepare("SELECT ip_address FROM audit_logs 
                              WHERE user_id = ? AND action_type = 'MFA_AUTH' 
                              ORDER BY log_id DESC LIMIT 1");
    $ipStmt->bind_param("i", $userId);
    $ipStmt->execute();
    $lastIp = $ipStmt->get_result()->fetch_assoc()['ip_address'] ?? null;
    if ($lastIp && $lastIp !== $clientIp) {
        $riskScore += 30;
    }

    if ($unauthorizedProbe) {
        $riskScore += 35;
    }

    $finalScore = min(100, $riskScore);

    if ($finalScore >= 75) {
        $lockUser = $conn->prepare("UPDATE users SET is_active = 0 WHERE user_id = ? AND role_id != 1");
        $lockUser->bind_param("i", $userId);
        $lockUser->execute();

        $type = "QUARANTINE_TRIGGERED";
        $desc = "Account automatically quarantined due to critical risk score: " . $finalScore . "/100";
        $log = $conn->prepare("INSERT INTO audit_logs (user_id, action_type, action_description, ip_address) VALUES (?, ?, ?, ?)");
        $log->bind_param("isss", $userId, $type, $desc, $clientIp);
        $log->execute();
    }

    return $finalScore;
}
?>
```

Listing D.4: RBAC Clearance & Emergency Lockdown Enforcement (lockdown_controller.php)
```php
<?php
/**
 * File: lockdown_controller.php
 * Purpose: Emergency System Lockdown Toggle & Server-Side RBAC Vault Enforcement
 */
function enforceZeroTrustSession(mysqli $conn, int $requiredTier = 1): void {
    if (!isset($_SESSION['user_id'])) {
        header("Location: index.php");
        exit();
    }

    if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity'] > 900)) {
        session_unset();
        session_destroy();
        header("Location: index.php?error=session_expired");
        exit();
    }
    $_SESSION['last_activity'] = time();

    $res = $conn->query("SELECT lockdown_active FROM system_settings WHERE setting_id = 1");
    $lockdownActive = ($res && $row = $res->fetch_assoc()) ? (int)$row['lockdown_active'] : 0;
    $userTier = (int)($_SESSION['clearance_tier'] ?? 1);

    if ($lockdownActive === 1 && $userTier < 3) {
        session_unset();
        session_destroy();
        header("Location: index.php?error=emergency_lockdown_active");
        exit();
    }

    if ($userTier < $requiredTier) {
        $uid = (int)$_SESSION['user_id'];
        $ip = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
        $type = "ACCESS_DENIED";
        $desc = "Clearance violation: Tier " . $userTier . " attempted access to Tier " . $requiredTier . " resource.";
        $log = $conn->prepare("INSERT INTO audit_logs (user_id, action_type, action_description, ip_address) VALUES (?, ?, ?, ?)");
        $log->bind_param("isss", $uid, $type, $desc, $ip);
        $log->execute();

        http_response_code(403);
        die("ACCESS DENIED (HTTP 403): Insufficient Security Clearance Tier.");
    }
}
?>
```

Appendix E: Technical Deployment and User Administration Manual

E.1 System Prerequisites and Server Environment Setup
1. Hardware Requirements: 64-bit Dual-Core Processor (Intel Core i5/Xeon or equivalent), minimum 8GB RAM, and 20GB available disk storage.
2. Software Requirements: Windows 10/11 or Windows Server 2022, XAMPP Control Panel featuring Apache 2.4.58 (with OpenSSL enabled), MariaDB 10.4.32, and PHP 8.2.12.
3. Intranet Domain & SSL Configuration: Launch PowerShell as Administrator inside the project folder and run '.\setup_ssl_and_domain.ps1'. This generates the 2048-bit RSA private key and X.509 certificate bound to 'iam.secure-defense.internal' and registers the local DNS host mapping.

E.2 Database Initialization and Least-Privilege Provisioning
1. Open the MariaDB/MySQL shell via XAMPP and create the database schema 'iam_secure_portal'.
2. Execute 'iam_schema.sql' followed by 'schema_expansion.sql' to create the normalized tables (users, roles, permissions, role_permissions, audit_logs, api_keys, and system_settings).
3. Provision the dedicated least-privilege database user by executing:
   CREATE USER 'iam_db_user'@'localhost' IDENTIFIED BY 'Starnet@SecDB2026!';
   GRANT SELECT, INSERT, UPDATE ON iam_secure_portal.* TO 'iam_db_user'@'localhost';
   FLUSH PRIVILEGES;
4. Configure database credentials inside the protected '.env' file and verify that '.htaccess' blocks direct HTTP access to '.env' and '.sql' files.

E.3 User Onboarding and Daily Administrative Operations
1. Administrator Sign-In & MFA Binding: Navigate to https://iam.secure-defense.internal/ in a browser trusting the local Root CA. Sign in with the Tier 3 Administrator account, scan the displayed QR code using Google Authenticator or Microsoft Authenticator, and enter the 6-digit rolling passcode to complete enrollment.
2. Provisioning New Staff or Auditor Accounts: Click '+ Add User' on the Command Center dashboard, enter the employee's corporate email, full name, department, temporary password, role (Admin, Auditor, or Staff), and clearance tier (Tier 1–3). Upon first login, the new user is automatically guided through TOTP MFA setup.
3. Auditing & CSV Export: Open the 'Audit Logs' module to inspect real-time sign-in verifications, MFA failures, and clearance violations, or click 'Export Audit CSV' to download an offline compliance report.
4. Emergency Lockdown Procedure: In the event of suspected credential compromise, click the 'Emergency Lockdown' button on the top toolbar and confirm the prompt. All Tier 1 and Tier 2 sessions are immediately terminated until the Administrator reviews logs, suspends compromised accounts, and clicks 'Lift Lockdown'.
