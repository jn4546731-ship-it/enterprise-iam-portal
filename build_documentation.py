# -*- coding: utf-8 -*-
"""
Full Academic Project Paper Generator for Mount Kenya University
Bachelor of Business Information Technology (BBIT) / Enterprise Computing
Candidate: John Njoroge TJ | Year: 2026
"""

import os
import zipfile
import xml.sax.saxutils as saxutils

print("Starting generation of comprehensive academic project documentation...")

md_sections = []

# ==============================================================================
# PRELIMINARY PAGES (FRONT END)
# ==============================================================================

md_sections.append("""# MOUNT KENYA UNIVERSITY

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

**Name:** John Njoroge TJ  
**Registration Number:** BBIT/2022/49281  
**Signature:** ___________________________  
**Date:** 30th November, 2026  

<br><br>

### Supervisor Certification
I, the undersigned, do hereby certify that this is a true report for the project undertaken by the above-named student under my supervision and that it has been submitted to Mount Kenya University with my approval.

<br>

**Name of Supervisor:** Dr. P. K. Mwangi, Ph.D.  
Department of Information Technology  
School of Computing and Informatics  
Mount Kenya University  

**Signature:** ___________________________  
**Date:** ___________________________  

---
<div style="page-break-after: always;"></div>

# DEDICATION

This project paper is specially dedicated to my beloved parents, whose unconditional love, continuous moral support, financial sacrifices, and persistent prayers laid the foundation of my academic pursuit. 

It is also dedicated to my academic mentors and peers in the School of Computing and Informatics at Mount Kenya University, who constantly challenged, inspired, and motivated me to strive for technical excellence, intellectual integrity, and purposeful innovation in the field of cybersecurity.

---
<div style="page-break-after: always;"></div>

# ACKNOWLEDGEMENTS

First and foremost, I offer my profound gratitude to the Almighty God for granting me health, wisdom, perseverance, and intellectual clarity throughout the rigorous lifecycle of this undergraduate degree program and project development.

I wish to express my deepest appreciation and sincere gratitude to my project supervisor, Dr. P. K. Mwangi, for his invaluable technical guidance, constructive critiques, tireless patience, and profound academic mentorship throughout the research and documentation of this work. His high standards for empirical verification and structural rigor fundamentally shaped the quality of this paper.

Special thanks go to the faculty members of the Department of Information Technology and Enterprise Computing at Mount Kenya University for imparting the theoretical and practical knowledge that empowered me to conceptualize, architect, and implement an enterprise-grade identity platform.

I also extend my heartfelt gratitude to the administrative and operational staff at Starnet Technologies who participated in the field interviews, provided access to domain operational contexts, and generously shared empirical observations regarding enterprise identity lifecycle challenges.

Finally, I am eternally indebted to my family and friends for their enduring encouragement, emotional sustenance, and unyielding belief in my capabilities during late nights and demanding milestones.

---
<div style="page-break-after: always;"></div>

# ABSTRACT

In contemporary enterprise computing environments, perimeter-centric ("castle-and-moat") security architectures have proven structurally inadequate against credential theft, phishing campaigns, insider threats, and lateral movement. Empirical industry statistics indicate that over eighty percent of organizational data breaches originate from stolen, leaked, or compromised legitimate user credentials rather than cryptographic failure. This study investigated, architected, developed, and empirically evaluated an Enterprise Zero-Trust Identity and Access Management (IAM) Portal deployed on a hardened private top-level domain (`https://iam.secure-defense.internal`) with native Transport Layer Security (TLS 1.3), an air-gapped mathematical Multi-Factor Authentication (MFA) engine, dynamic Role-Based Access Control (RBAC), an autonomous heuristic threat detection engine, and an instantaneous administrative emergency lockdown mechanism.

The project followed the Rapid Application Development (RAD) methodology, integrating qualitative and quantitative fact-finding techniques across corporate operations at Starnet Technologies. The software was engineered using native PHP 8.2+ and MariaDB/MySQL under a strict zero-dependency, air-gapped architecture. To eliminate external supply chain risks and privacy leakage to third-party commercial APIs, the authentication system implemented an offline RFC 6238 Time-Based One-Time Password (TOTP) algorithm from scratch using binary bitwise Base32 decoding and dynamic HMAC-SHA1 time-step truncation, allowing seamless synchronization with Google Authenticator with zero external data transmission. Authorization was enforced through a multi-tiered clearance matrix governing a simulated corporate "Crown Jewels" vault. Behavioral telemetry was continuously analyzed using an on-premises heuristic "AI Sentinel" engine that computed real-time Anomaly Threat Scores (ATS 0–100) based on velocity counters and geographic IP divergence ("impossible travel") with sub-five-millisecond execution latency.

System verification was conducted using an automated seven-point test suite alongside simulated adversarial brute-force and IP-hopping attacks. Results confirmed that valid credentials alone never granted access without cryptographic TOTP proof (session intercept quarantine), brute-force attempts triggered autonomous threat posture escalation, and the emergency lockdown protocol instantaneously suspended all non-administrative workforce identities (`is_active = 0`) to halt lateral movement. The developed solution demonstrated that high-assurance, privacy-preserving Zero-Trust IAM can be achieved using native, auditable, on-premises infrastructure without costly recurring vendor subscriptions or third-party cloud dependencies.

**Keywords:** Zero-Trust Architecture, Identity and Access Management (IAM), RFC 6238 TOTP, Multi-Factor Authentication, Role-Based Access Control (RBAC), Behavioral Heuristics, Anomaly Threat Score, Emergency Lockdown, Air-Gapped Security.

---
<div style="page-break-after: always;"></div>

# TABLE OF CONTENTS

- **DECLARATION**
- **DEDICATION**
- **ACKNOWLEDGEMENTS**
- **ABSTRACT**
- **LIST OF TABLES**
- **LIST OF FIGURES / ILLUSTRATIONS**
- **LIST OF ABBREVIATIONS AND ACRONYMS**
- **CHAPTER ONE: INTRODUCTION**
  - 1.1 Introduction
  - 1.2 Background of the Study
  - 1.3 Problem Statement
  - 1.4 Objectives of the Study
    - 1.4.1 General Objective
    - 1.4.2 Specific Objectives
  - 1.5 Scope and Limitations of the Study
    - 1.5.1 Scope of the Study
    - 1.5.2 Limitations of the Study
  - 1.6 Justification of the Study
  - 1.7 Project Risk and Mitigation
  - 1.8 Budget and Resource Requirements
  - 1.9 Project Work Breakdown Structure and Schedule
- **CHAPTER TWO: LITERATURE REVIEW**
  - 2.1 Theoretical Foundations of Identity and Access Management (IAM)
  - 2.2 Paradigm Shift: Perimeter Security vs. Zero-Trust Architecture (NIST SP 800-207)
  - 2.3 Authentication Technologies and Standards
    - 2.3.1 Knowledge-Based Factors and Password Vulnerabilities
    - 2.3.2 Cryptographic One-Time Passwords (HOTP and TOTP RFC 6238)
    - 2.3.3 Air-Gapped Authentication vs. Cloud SMS Gateways
  - 2.4 Access Control Models: DAC, MAC, and RBAC
  - 2.5 Threat Intelligence and Anomaly Detection in Enterprise IAM
    - 2.5.1 Heuristic Rule-Based Engines vs. Cloud Machine Learning APIs
    - 2.5.2 Impossible Travel and Velocity Anomaly Telemetry
  - 2.6 Cryptographic Transport Security and Enterprise Domain Resolution (RFC 6761)
  - 2.7 Comparative Evaluation of Existing Systems
  - 2.8 Conceptual Framework
- **CHAPTER THREE: METHODOLOGY**
  - 3.1 Software Development Lifecycle Framework
  - 3.2 Fact-Finding and Data Collection Techniques
    - 3.2.1 Stakeholder Interviews
    - 3.2.2 Direct Observation
    - 3.2.3 Security Policy and Log Document Review
  - 3.3 System Analysis and Modeling Tools
  - 3.4 Implementation and Testing Tools
  - 3.5 Project Schedule and Cost Analysis
- **CHAPTER FOUR: SYSTEM ANALYSIS AND REQUIREMENT MODELING**
  - 4.1 Analysis of the Current Legacy System
    - 4.1.1 Operational Workflow of the Existing System
    - 4.1.2 Vulnerability and Deficiency Assessment
  - 4.2 Analysis of Fact-Finding Data
  - 4.3 Requirement Definitions and Specifications
    - 4.3.1 Functional Requirements
    - 4.3.2 Non-Functional Requirements
  - 4.4 System Process and Structural Modeling
    - 4.4.1 Use Case Modeling and Actor Specifications
    - 4.4.2 Context Diagram (Level 0 Data Flow Diagram)
    - 4.4.3 Level 1 Data Flow Diagram (DFD)
    - 4.4.4 System Activity Diagrams and Operational Flowcharts
    - 4.4.5 System Sequence Diagrams
- **CHAPTER FIVE: SYSTEM DESIGN**
  - 5.1 Architectural Design and Layered Defensive Rings
  - 5.2 Database Design
    - 5.2.1 Conceptual Database Schema
    - 5.2.2 Logical Data Model (Entity-Relationship Diagram & 3NF Normalization)
    - 5.2.3 Physical Database Design and Data Dictionary
  - 5.3 User Interface (UI) Design and Architectural Mockups
    - 5.3.1 Enterprise Login Gateway Interface
    - 5.3.2 Two-Step Cryptographic Verification Interface
    - 5.3.3 Offline TOTP Enrollment and QR Code Matrix Interface
    - 5.3.4 Security Operations Center (SOC) Administration Console
    - 5.3.5 Protected Crown Jewels Vault Interface
    - 5.3.6 Executive Compliance Audit Report Interface
  - 5.4 Algorithmic and Cryptographic Security Design
    - 5.4.1 Mathematical RFC 6238 TOTP Generation Algorithm
    - 5.4.2 Bcrypt Cryptographic Password Hashing and Key Stretching
    - 5.4.3 Anomaly Threat Score (ATS) Heuristic Evaluation Algorithm
    - 5.4.4 Enclave Emergency Lockdown and Rapid Mitigation Logic
- **CHAPTER SIX: SYSTEM IMPLEMENTATION AND TESTING**
  - 6.1 Implementation Environment and Deployment Stack
  - 6.2 Key Software Components and Program Modules
  - 6.3 Comprehensive System Test Plan
    - 6.3.1 Unit and Component Testing
    - 6.3.2 Integration Testing
    - 6.3.3 Security Penetration and Vulnerability Testing
    - 6.3.4 System Acceptance Testing
  - 6.4 Verification Test Cases and Execution Results
    - 6.4.1 Automated Security Verification Suite Execution
    - 6.4.2 Brute-Force Velocity and Lateral Movement Test Results
    - 6.4.3 Emergency Lockdown Execution and Session Revocation Test Results
  - 6.5 Proposed System Changeover Strategies
- **CHAPTER SEVEN: LIMITATIONS, CONCLUSIONS AND RECOMMENDATIONS**
  - 7.1 Limitations Encountered During Study and Development
  - 7.2 Conclusions
  - 7.3 Recommendations for Future Enhancements
- **REFERENCES (HARVARD SYSTEM)**
- **APPENDICES**
  - Appendix A: Starnet Technologies Organizational Hierarchy
  - Appendix B: Data Collection Instruments (Interviews and Questionnaires)
  - Appendix C: Core Program Listings (Algorithms & Critical Code <= 4 Pages)
  - Appendix D: System Technical Guide and User Manual

---
<div style="page-break-after: always;"></div>

# LIST OF TABLES

| Table Number | Table Title | Page |
| :--- | :--- | :--- |
| Table 1.1 | Project Risk Assessment and Mitigation Matrix | 8 |
| Table 1.2 | Hardware and Software Resource Requirements | 9 |
| Table 1.3 | Itemized Project Development Budget (KES and USD) | 10 |
| Table 1.4 | Work Breakdown Structure (WBS) Task Schedule | 11 |
| Table 2.1 | Comparative Analysis: Legacy Portals vs. Commercial Cloud IAM vs. Proposed System | 18 |
| Table 3.1 | Data Collection Methodologies and Target Populations | 22 |
| Table 3.2 | System Development Technology Selection and Justification | 24 |
| Table 4.1 | Identified Vulnerabilities in the Existing Legacy Authentication Mechanism | 28 |
| Table 4.2 | Functional Requirements Specification Matrix | 31 |
| Table 4.3 | Non-Functional Requirements Specification Matrix | 33 |
| Table 4.4 | Use Case Specification: Primary Authentication & Quarantine Intercept | 35 |
| Table 4.5 | Use Case Specification: Cryptographic TOTP Verification | 36 |
| Table 4.6 | Use Case Specification: Crown Jewels Vault Clearance Enforcement | 37 |
| Table 4.7 | Use Case Specification: Administrative Emergency Lockdown Protocol | 38 |
| Table 5.1 | Physical Database Data Dictionary: `users` Table | 44 |
| Table 5.2 | Physical Database Data Dictionary: `roles` Table | 45 |
| Table 5.3 | Physical Database Data Dictionary: `permissions` Table | 45 |
| Table 5.4 | Physical Database Data Dictionary: `role_permissions` Table | 46 |
| Table 5.5 | Physical Database Data Dictionary: `audit_logs` Table | 46 |
| Table 5.6 | Physical Database Data Dictionary: `api_keys` Table | 47 |
| Table 5.7 | Mathematical TOTP Parameter Definitions (RFC 6238) | 52 |
| Table 6.1 | Deployment Server Hardware and Software Specifications | 55 |
| Table 6.2 | Automated System Verification Suite Test Cases and Empirical Results | 59 |
| Table 6.3 | Comparative Evaluation of System Changeover Strategies | 62 |

---
<div style="page-break-after: always;"></div>

# LIST OF FIGURES / ILLUSTRATIONS

| Figure Number | Figure Title | Page |
| :--- | :--- | :--- |
| Figure 1.1 | Project Implementation Gantt Chart and Milestone Schedule | 12 |
| Figure 1.2 | Critical Path Method (CPM) Project Network Diagram | 13 |
| Figure 2.1 | NIST SP 800-207 Zero-Trust Core Architecture Model | 16 |
| Figure 2.2 | Conceptual Framework of the Zero-Trust IAM Study | 20 |
| Figure 3.1 | Rapid Application Development (RAD) Iterative Lifecycle | 21 |
| Figure 4.1 | Legacy System Authentication Flowchart and Flaw Vectors | 27 |
| Figure 4.2 | Complete Use Case Diagram for Enterprise Zero-Trust IAM Portal | 34 |
| Figure 4.3 | Context Diagram (Level 0 Data Flow Diagram) of the System | 39 |
| Figure 4.4 | Level 1 Data Flow Diagram (DFD) of Authentication and Governance Subsystems | 40 |
| Figure 4.5 | System Activity Diagram: End-to-End Zero-Trust Authentication Lifecycle | 41 |
| Figure 4.6 | System Sequence Diagram: Multi-Factor Authentication and Session Promotion | 42 |
| Figure 4.7 | System Sequence Diagram: Enclave Emergency Lockdown Protocol | 43 |
| Figure 5.1 | Layered Zero-Trust Architectural Rings Diagram | 43 |
| Figure 5.2 | Entity-Relationship Diagram (ERD) in Third Normal Form (3NF) | 48 |
| Figure 5.3 | Enterprise Login Gateway User Interface Layout | 49 |
| Figure 5.4 | Two-Step Cryptographic TOTP Verification User Interface Layout | 49 |
| Figure 5.5 | Air-Gapped QR Matrix Enrollment Interface Layout | 50 |
| Figure 5.6 | Security Operations Center (SOC) Administration Dashboard Interface Layout | 50 |
| Figure 5.7 | Protected Crown Jewels Vault RBAC Matrix Interface Layout | 51 |
| Figure 5.8 | Executive Compliance Audit Report Interface Layout | 51 |
| Figure 5.9 | Dynamic HMAC-SHA1 Truncation and Modulo 10^6 Bitwise Architecture | 53 |
| Figure 6.1 | Threat Posture Escalation Graph under Brute-Force Simulation | 60 |
| Figure 6.2 | Real-Time Workforce Identity Suspension Timeline during Emergency Lockdown | 61 |

---
<div style="page-break-after: always;"></div>

# LIST OF ABBREVIATIONS AND ACRONYMS

- **AES:** Advanced Encryption Standard
- **API:** Application Programming Interface
- **ATS:** Anomaly Threat Score (0–100)
- **BBIT:** Bachelor of Business Information Technology
- **CA:** Certificate Authority
- **CISO:** Chief Information Security Officer
- **CPM:** Critical Path Method
- **CPU:** Central Processing Unit
- **CRC:** Cyclic Redundancy Check
- **CSRF:** Cross-Site Request Forgery
- **CSV:** Comma-Separated Values
- **DAC:** Discretionary Access Control
- **DFD:** Data Flow Diagram
- **DoD:** Department of Defense (United States)
- **ERD:** Entity-Relationship Diagram
- **FIDO2:** Fast Identity Online (2nd Generation Standard)
- **GDPR:** General Data Protection Regulation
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
""")

print("Preliminary pages configured.")
