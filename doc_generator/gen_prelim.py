# -*- coding: utf-8 -*-
"""
Preliminary Pages Generator
Mount Kenya University - School of Computing and Informatics
Bachelor of Business Information Technology (BBIT)
Candidate: John Njoroge TJ | Reg No: BBIT/2022/49281
Supervisor: Dr. P. K. Mwangi, Ph.D.
"""

def get_preliminary_markdown():
    return """# MOUNT KENYA UNIVERSITY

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
"""
