# -*- coding: utf-8 -*-
"""
High-Resolution Academic Diagram Generator for Mount Kenya University
Candidate: Gachanja John Njoroge (BIT202474648)
Generates all 15 publication-grade figures using PIL with TrueType fonts.
"""

import os
import math
from PIL import Image, ImageDraw, ImageFont

OUTPUT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "figures"))
os.makedirs(OUTPUT_DIR, exist_ok=True)

# TrueType Font paths
FONTS = {
    'title': ImageFont.truetype('C:/Windows/Fonts/segoeuib.ttf', 24),
    'subtitle': ImageFont.truetype('C:/Windows/Fonts/segoeuib.ttf', 18),
    'heading': ImageFont.truetype('C:/Windows/Fonts/segoeuib.ttf', 15),
    'body': ImageFont.truetype('C:/Windows/Fonts/segoeui.ttf', 13),
    'body_bold': ImageFont.truetype('C:/Windows/Fonts/segoeuib.ttf', 13),
    'small': ImageFont.truetype('C:/Windows/Fonts/segoeui.ttf', 11),
    'mono': ImageFont.truetype('C:/Windows/Fonts/consola.ttf', 12),
    'mono_bold': ImageFont.truetype('C:/Windows/Fonts/consolab.ttf', 13),
}

def draw_arrow(draw, p1, p2, color=(71, 85, 105), width=2, arrow_size=10):
    x1, y1 = p1
    x2, y2 = p2
    draw.line([p1, p2], fill=color, width=width)
    angle = math.atan2(y2 - y1, x2 - x1)
    x3 = x2 - arrow_size * math.cos(angle - math.pi / 6)
    y3 = y2 - arrow_size * math.sin(angle - math.pi / 6)
    x4 = x2 - arrow_size * math.cos(angle + math.pi / 6)
    y4 = y2 - arrow_size * math.sin(angle + math.pi / 6)
    draw.polygon([(x2, y2), (x3, y3), (x4, y4)], fill=color)

def draw_card(draw, box, fill=(255, 255, 255), outline=(203, 213, 225), radius=8, width=2):
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)

# ==============================================================================
# FIGURE 2.1: CONCEPTUAL FRAMEWORK
# ==============================================================================
def gen_fig_2_1():
    W, H = 1400, 750
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    
    # Title Banner
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure 2.1: Conceptual Framework of the Zero-Trust IAM System", fill=(255, 255, 255), font=FONTS['title'])
    
    # Column 1: Independent Variables
    d.rounded_rectangle((50, 110, 440, 680), radius=12, fill=(239, 246, 255), outline=(59, 130, 246), width=2)
    d.rounded_rectangle((50, 110, 440, 160), radius=10, fill=(37, 99, 235))
    d.text((70, 122), "INDEPENDENT VARIABLES", fill=(255, 255, 255), font=FONTS['subtitle'])
    d.text((70, 142), "Engineered System Architectural Controls", fill=(219, 234, 254), font=FONTS['small'])
    
    iv_items = [
        ("Bcrypt Cryptographic Authentication", "Work factor cost 12, Blowfish algorithm, 128-bit CSPRNG salt."),
        ("Out-of-Band RFC 6238 TOTP", "HMAC-SHA1 dynamic truncation across 30s sliding counter windows."),
        ("Dynamic Role-Based Access Control", "Least-privilege matrix across Admin (Tier 3), Auditor (Tier 2), Staff (Tier 1)."),
        ("AI Sentinel Behavioral Telemetry", "Dynamic risk scoring based on failure bursts, off-hours, and IP shifting."),
        ("Emergency Lockdown Controller", "Stateful administrative switch revoking active sessions globally in < 2.0s.")
    ]
    y = 180
    for title, desc in iv_items:
        draw_card(d, (70, y, 420, y+80), fill=(255, 255, 255), outline=(191, 219, 254))
        d.text((85, y+10), title, fill=(30, 58, 138), font=FONTS['heading'])
        d.text((85, y+35), desc, fill=(100, 116, 139), font=FONTS['small'])
        y += 98

    # Column 2: Moderating Variables
    d.rounded_rectangle((480, 150, 870, 640), radius=12, fill=(254, 243, 199), outline=(245, 158, 11), width=2)
    d.rounded_rectangle((480, 150, 870, 200), radius=10, fill=(217, 119, 6))
    d.text((500, 162), "MODERATING VARIABLES", fill=(255, 255, 255), font=FONTS['subtitle'])
    d.text((500, 182), "Infrastructure & Environmental Parameters", fill=(254, 243, 199), font=FONTS['small'])
    
    mv_items = [
        ("TLS 1.3 Encryption & HSTS", "Transport hardening with forward secrecy and HTTPS 301 rewrites."),
        ("Internal FQDN Isolation", "Private binding to iam.secure-defense.internal preventing header attacks."),
        ("Least-Privilege Database User", "Dedicated iam_db_user restricted to SELECT, INSERT, UPDATE on MariaDB."),
        ("NTP Clock Synchronization", "Accuracy of device time within +/- 30s tolerance window for TOTP.")
    ]
    y = 220
    for title, desc in mv_items:
        draw_card(d, (500, y, 850, y+85), fill=(255, 255, 255), outline=(253, 230, 138))
        d.text((515, y+12), title, fill=(146, 64, 14), font=FONTS['heading'])
        d.text((515, y+38), desc, fill=(120, 113, 108), font=FONTS['small'])
        y += 102

    # Column 3: Dependent Variables
    d.rounded_rectangle((910, 110, 1350, 680), radius=12, fill=(240, 253, 244), outline=(34, 197, 94), width=2)
    d.rounded_rectangle((910, 110, 1350, 160), radius=10, fill=(22, 163, 74))
    d.text((930, 122), "DEPENDENT VARIABLES", fill=(255, 255, 255), font=FONTS['subtitle'])
    d.text((930, 142), "Empirical Security & Operational Outcomes", fill=(220, 252, 231), font=FONTS['small'])
    
    dv_items = [
        ("Zero-Trust Security Posture", "Elimination of credential stuffing, session fixation, and brute-force threats."),
        ("Strict Privilege Boundary Integrity", "Zero unauthorized lateral movement; complete vertical privilege containment."),
        ("Forensic Accountability", "Tamper-evident audit logging for all identity lifecycle transitions."),
        ("Kenya Data Protection Act Compliance", "Full statutory alignment with KDPA (2019) and NIST SP 800-207 standards."),
        ("Sub-120ms Transaction Latency", "High computational responsiveness with core operations executing in < 13ms.")
    ]
    y = 180
    for title, desc in dv_items:
        draw_card(d, (930, y, 1330, y+80), fill=(255, 255, 255), outline=(187, 247, 208))
        d.text((945, y+10), title, fill=(20, 83, 45), font=FONTS['heading'])
        d.text((945, y+35), desc, fill=(100, 116, 139), font=FONTS['small'])
        y += 98

    # Connecting Arrows
    draw_arrow(d, (440, 395), (480, 395), color=(59, 130, 246), width=3, arrow_size=12)
    draw_arrow(d, (870, 395), (910, 395), color=(34, 197, 94), width=3, arrow_size=12)

    path = os.path.join(OUTPUT_DIR, "figure_2_1.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# FIGURE 4.1: LEGACY AUTHENTICATION FLOWCHART
# ==============================================================================
def gen_fig_4_1():
    W, H = 1100, 800
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure 4.1: System Flowchart of Legacy Authentication Workflow", fill=(255, 255, 255), font=FONTS['title'])

    # Start
    d.rounded_rectangle((450, 110, 650, 160), radius=25, fill=(100, 116, 139))
    d.text((505, 125), "Start Login", fill=(255, 255, 255), font=FONTS['subtitle'])
    
    draw_arrow(d, (550, 160), (550, 195))
    
    # Input
    draw_card(d, (410, 195, 690, 255), fill=(255, 255, 255), outline=(203, 213, 225))
    d.text((435, 215), "Enter Email & Plaintext Password", fill=(30, 41, 59), font=FONTS['heading'])

    draw_arrow(d, (550, 255), (550, 290))

    # Transmit over unencrypted channel
    draw_card(d, (390, 290, 710, 355), fill=(254, 226, 226), outline=(239, 68, 68), width=2)
    d.text((425, 305), "Transmission over Unencrypted HTTP (Port 80)", fill=(185, 28, 28), font=FONTS['heading'])
    d.text((435, 328), "[VULNERABILITY: Cleartext MitM Sniffing]", fill=(220, 38, 38), font=FONTS['small'])

    draw_arrow(d, (550, 355), (550, 395))

    # Decision: Password Match?
    # Diamond coordinates
    cx, cy = 550, 455
    diamond = [(cx, cy-60), (cx+120, cy), (cx, cy+60), (cx-120, cy)]
    d.polygon(diamond, fill=(241, 245, 249), outline=(100, 116, 139))
    d.text((485, cy-12), "Password Match?", fill=(30, 41, 59), font=FONTS['heading'])

    # NO branch -> Generic Error
    draw_arrow(d, (cx+120, cy), (820, cy), color=(239, 68, 68))
    d.text((700, cy-22), "No (Failed)", fill=(239, 68, 68), font=FONTS['body_bold'])
    
    draw_card(d, (820, cy-40, 1040, cy+40), fill=(254, 242, 242), outline=(248, 113, 113))
    d.text((840, cy-25), "Generic Error Displayed", fill=(153, 27, 27), font=FONTS['heading'])
    d.text((840, cy), "[No Brute-Force Alert]", fill=(185, 28, 28), font=FONTS['small'])
    
    # YES branch -> Down
    draw_arrow(d, (550, cy+60), (550, 560), color=(34, 197, 94))
    d.text((560, 525), "Yes (Success)", fill=(22, 163, 74), font=FONTS['body_bold'])

    # Monolithic Broad Session
    draw_card(d, (370, 560, 730, 630), fill=(254, 243, 199), outline=(245, 158, 11), width=2)
    d.text((395, 575), "Issue Monolithic Persistent Session Cookie", fill=(146, 64, 14), font=FONTS['heading'])
    d.text((410, 600), "[VULNERABILITY: No MFA / Broad Staff Access]", fill=(180, 83, 9), font=FONTS['small'])

    draw_arrow(d, (550, 630), (550, 670))

    # Lateral movement / breach
    draw_card(d, (360, 670, 740, 755), fill=(254, 226, 226), outline=(220, 38, 38), width=2)
    d.text((390, 685), "Adversary Lateral Movement & Data Exfiltration", fill=(153, 27, 27), font=FONTS['heading'])
    d.text((385, 710), "Manual Revocation Required (15–45 Min Lag Time)", fill=(185, 28, 28), font=FONTS['body_bold'])
    d.text((435, 730), "[CRITICAL INCIDENT BLAST RADIUS]", fill=(220, 38, 38), font=FONTS['small'])

    path = os.path.join(OUTPUT_DIR, "figure_4_1.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# FIGURE 4.2: SYSTEM USE CASE DIAGRAM
# ==============================================================================
def gen_fig_4_2():
    W, H = 1400, 850
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure 4.2: Complete System Use Case Diagram", fill=(255, 255, 255), font=FONTS['title'])

    # System boundary
    d.rounded_rectangle((280, 100, 1120, 810), radius=14, fill=(255, 255, 255), outline=(37, 99, 235), width=2)
    d.text((310, 115), "Enterprise Zero-Trust IAM Boundary (iam.secure-defense.internal)", fill=(37, 99, 235), font=FONTS['subtitle'])

    # Use Cases (Ovals)
    use_cases = [
        ("UC-01: Authenticate via Primary Password", 160),
        ("UC-02: Complete RFC 6238 TOTP MFA Challenge", 235),
        ("UC-03: Access Dashboard & Customized Welcome HUD", 310),
        ("UC-04: Manage Identity Directory & Clearances", 385),
        ("UC-05: Provision & Revoke Cryptographic API Keys", 460),
        ("UC-06: Inspect Forensic Audit Logs & Export CSV", 535),
        ("UC-07: Trigger Emergency System Lockdown", 610),
        ("UC-08: Continuous Behavioral Risk Scoring (AI Sentinel)", 685),
        ("UC-09: Intercept Brute-Force & Evict Sessions", 755),
    ]
    for text, y in use_cases:
        d.rounded_rectangle((420, y, 980, y+50), radius=25, fill=(240, 249, 255), outline=(56, 189, 248), width=2)
        d.text((450, y+16), text, fill=(12, 74, 110), font=FONTS['heading'])

    # Actors Left
    # Staff
    d.ellipse((80, 160, 140, 220), fill=(224, 242, 254), outline=(2, 132, 199), width=2)
    d.text((70, 230), "Operational Staff\n  (Tier 1)", fill=(30, 41, 59), font=FONTS['body_bold'])
    
    # Auditor
    d.ellipse((80, 420, 140, 480), fill=(254, 243, 199), outline=(217, 119, 6), width=2)
    d.text((65, 490), "Compliance Auditor\n  (Tier 2)", fill=(30, 41, 59), font=FONTS['body_bold'])

    # Admin
    d.ellipse((80, 640, 140, 700), fill=(243, 232, 255), outline=(147, 51, 234), width=2)
    d.text((70, 710), "System Admin\n  (Tier 3)", fill=(30, 41, 59), font=FONTS['body_bold'])

    # Actor Right: Adversary
    d.ellipse((1240, 420, 1300, 480), fill=(254, 226, 226), outline=(220, 38, 38), width=2)
    d.text((1220, 490), "Threat Actor /\n Adversary", fill=(185, 28, 28), font=FONTS['body_bold'])

    # Actor associations
    # Staff to UC-01, UC-02, UC-03
    draw_arrow(d, (150, 190), (420, 185), width=1)
    draw_arrow(d, (150, 190), (420, 335), width=1)

    # Auditor to UC-01, UC-02, UC-03, UC-06
    draw_arrow(d, (150, 450), (420, 185), width=1)
    draw_arrow(d, (150, 450), (420, 335), width=1)
    draw_arrow(d, (150, 450), (420, 560), width=1)

    # Admin to all
    draw_arrow(d, (150, 670), (420, 185), width=1)
    draw_arrow(d, (150, 670), (420, 410), width=1)
    draw_arrow(d, (150, 670), (420, 485), width=1)
    draw_arrow(d, (150, 670), (420, 560), width=1)
    draw_arrow(d, (150, 670), (420, 635), width=1)

    # Adversary
    draw_arrow(d, (1230, 450), (980, 185), color=(220, 38, 38), width=2)
    draw_arrow(d, (980, 780), (1230, 470), color=(220, 38, 38), width=2)

    # <<include>> UC-01 -> UC-02
    draw_arrow(d, (700, 210), (700, 235), color=(37, 99, 235), width=2)
    d.text((710, 215), "<<include>>", fill=(37, 99, 235), font=FONTS['small'])

    path = os.path.join(OUTPUT_DIR, "figure_4_2.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# FIGURE 4.3: DFD LEVEL 0 (CONTEXT DIAGRAM)
# ==============================================================================
def gen_fig_4_3():
    W, H = 1200, 700
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure 4.3: Context Diagram (DFD Level 0)", fill=(255, 255, 255), font=FONTS['title'])

    # Central System Process (Circle)
    cx, cy = 600, 380
    r = 130
    d.ellipse((cx-r, cy-r, cx+r, cy+r), fill=(239, 246, 255), outline=(37, 99, 235), width=3)
    d.text((cx-20, cy-50), "0.0", fill=(37, 99, 235), font=FONTS['title'])
    d.text((cx-90, cy-15), "Enterprise Zero-Trust", fill=(30, 41, 59), font=FONTS['heading'])
    d.text((cx-75, cy+8), "IAM Portal System", fill=(30, 41, 59), font=FONTS['heading'])
    d.text((cx-95, cy+32), "(iam.secure-defense.internal)", fill=(100, 116, 139), font=FONTS['small'])

    # External Entity 1: Enterprise User (Left Top)
    draw_card(d, (70, 160, 320, 240), fill=(255, 255, 255), outline=(71, 85, 105), width=2)
    d.text((110, 185), "Enterprise User", fill=(15, 23, 42), font=FONTS['subtitle'])
    d.text((100, 210), "(Staff / Auditor / Admin)", fill=(100, 116, 139), font=FONTS['small'])

    # External Entity 2: Mobile Authenticator App (Left Bottom)
    draw_card(d, (70, 480, 320, 560), fill=(255, 255, 255), outline=(71, 85, 105), width=2)
    d.text((95, 500), "Mobile Authenticator App", fill=(15, 23, 42), font=FONTS['subtitle'])
    d.text((125, 525), "(RFC 6238 TOTP)", fill=(100, 116, 139), font=FONTS['small'])

    # External Entity 3: Relational DB (Right Top)
    draw_card(d, (880, 160, 1130, 240), fill=(255, 255, 255), outline=(71, 85, 105), width=2)
    d.text((930, 185), "MariaDB Enterprise Store", fill=(15, 23, 42), font=FONTS['subtitle'])
    d.text((945, 210), "(iam_secure_portal)", fill=(100, 116, 139), font=FONTS['small'])

    # External Entity 4: SOC Admin Terminal (Right Bottom)
    draw_card(d, (880, 480, 1130, 560), fill=(255, 255, 255), outline=(71, 85, 105), width=2)
    d.text((915, 500), "SOC Admin Terminal", fill=(15, 23, 42), font=FONTS['subtitle'])
    d.text((930, 525), "(Emergency & Directory)", fill=(100, 116, 139), font=FONTS['small'])

    # Flows Left
    draw_arrow(d, (320, 190), (480, 310), width=2)
    d.text((310, 235), "1. Corporate Credentials (Email, Pass)", fill=(37, 99, 235), font=FONTS['small'])
    
    draw_arrow(d, (480, 340), (320, 220), width=2)
    d.text((290, 275), "2. Pending MFA Intercept Challenge", fill=(217, 119, 6), font=FONTS['small'])

    draw_arrow(d, (320, 500), (490, 440), width=2)
    d.text((300, 475), "3. 6-Digit TOTP Passcode", fill=(37, 99, 235), font=FONTS['small'])

    draw_arrow(d, (500, 470), (320, 530), width=2)
    d.text((290, 535), "4. Authenticated Session & Dynamic HUD", fill=(22, 163, 74), font=FONTS['small'])

    # Flows Right
    draw_arrow(d, (720, 310), (880, 190), width=2)
    d.text((730, 235), "5. Parameterized SQL Queries & Hashes", fill=(71, 85, 105), font=FONTS['small'])

    draw_arrow(d, (880, 220), (730, 340), width=2)
    d.text((750, 275), "6. User Records, Secrets & Roles", fill=(71, 85, 105), font=FONTS['small'])

    draw_arrow(d, (880, 510), (730, 430), width=2)
    d.text((740, 460), "7. Lockdown Toggle / User Mutations", fill=(220, 38, 38), font=FONTS['small'])

    draw_arrow(d, (720, 460), (880, 540), width=2)
    d.text((750, 520), "8. Real-time Telemetry & Audit Stream", fill=(22, 163, 74), font=FONTS['small'])

    path = os.path.join(OUTPUT_DIR, "figure_4_3.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# FIGURE 5.1: ZERO-TRUST DEFENSE-IN-DEPTH ARCHITECTURE
# ==============================================================================
def gen_fig_5_1():
    W, H = 1300, 800
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure 5.1: Multi-Layered Zero-Trust Defense-in-Depth Architecture", fill=(255, 255, 255), font=FONTS['title'])

    # 5 Concentric Rings / Stacks
    rings = [
        ("RING 4: PRESENTATION & INCIDENT CONTAINMENT", 
         "Executive Security Operations Dashboard (dashboard.php) • Emergency Lockdown Controller (sub-2s eviction) • Forensic Audit Explorer",
         (254, 242, 242), (239, 68, 68), 110),
        ("RING 3: POLICY ENFORCEMENT & BEHAVIORAL TELEMETRY", 
         "Policy Enforcement Point (PEP) • Dynamic RBAC Matrix (Admin, Auditor, Staff) • AI Sentinel Real-time Risk Scorer (ai_sentinel.php)",
         (254, 243, 199), (245, 158, 11), 240),
        ("RING 2: CRYPTOGRAPHIC IDENTITY & AUTHENTICATION", 
         "Bcrypt Key Derivation (Work factor cost 12) • Pure-PHP RFC 6238 TOTP Engine (mfa_helper.php) • HttpOnly / Secure Session Cookies",
         (240, 253, 244), (34, 197, 94), 370),
        ("RING 1: NETWORK TRANSPORT & DOMAIN ISOLATION", 
         "TLS 1.3 Transport Binding • Internal FQDN Isolation (iam.secure-defense.internal) • HSTS & 301 Permanent Cleartext Redirection",
         (239, 246, 255), (59, 130, 246), 500),
        ("RING 0: HOST OPERATING SYSTEM & PERSISTENCE LAYER", 
         "MariaDB 10.4 Relational DBMS (InnoDB 3NF) • Dedicated Least-Privilege Account (iam_db_user) • Remote Root MySQL Access Decommissioned",
         (243, 232, 255), (147, 51, 234), 630),
    ]

    for title, desc, fill_col, out_col, y in rings:
        d.rounded_rectangle((70, y, W-70, y+100), radius=12, fill=fill_col, outline=out_col, width=2)
        d.text((100, y+15), title, fill=out_col, font=FONTS['title'])
        d.text((100, y+50), desc, fill=(51, 65, 85), font=FONTS['heading'])

    path = os.path.join(OUTPUT_DIR, "figure_5_1.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# FIGURE 5.2: ENTITY RELATIONSHIP DIAGRAM (3NF)
# ==============================================================================
def gen_fig_5_2():
    W, H = 1400, 850
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure 5.2: Entity-Relationship Diagram (ERD) in Third Normal Form (3NF)", fill=(255, 255, 255), font=FONTS['title'])

    # Table 1: USERS
    draw_card(d, (500, 110, 880, 460), fill=(255, 255, 255), outline=(37, 99, 235), width=2)
    d.rounded_rectangle((500, 110, 880, 150), radius=8, fill=(37, 99, 235))
    d.text((650, 120), "USERS", fill=(255, 255, 255), font=FONTS['title'])
    user_fields = [
        ("PK", "user_id : INT(11) AUTO_INC"),
        ("UK", "email : VARCHAR(100)"),
        ("  ", "first_name : VARCHAR(50)"),
        ("  ", "last_name : VARCHAR(50)"),
        ("  ", "department : VARCHAR(100)"),
        ("  ", "job_title : VARCHAR(100)"),
        ("  ", "role : VARCHAR(50)"),
        ("  ", "security_clearance : VARCHAR(20)"),
        ("  ", "password_hash : VARCHAR(255)"),
        ("  ", "mfa_secret : VARCHAR(255)"),
        ("FK", "role_id : INT(11)"),
        ("  ", "is_active : TINYINT(1)"),
        ("  ", "created_at : TIMESTAMP")
    ]
    y = 160
    for key, fld in user_fields:
        color = (220, 38, 38) if key == "PK" else ((37, 99, 235) if key == "FK" else (71, 85, 105))
        d.text((520, y), key, fill=color, font=FONTS['mono_bold'])
        d.text((560, y), fld, fill=(30, 41, 59), font=FONTS['mono'])
        y += 22

    # Table 2: ROLES
    draw_card(d, (80, 110, 380, 280), fill=(255, 255, 255), outline=(147, 51, 234), width=2)
    d.rounded_rectangle((80, 110, 380, 150), radius=8, fill=(147, 51, 234))
    d.text((190, 120), "ROLES", fill=(255, 255, 255), font=FONTS['title'])
    role_fields = [
        ("PK", "role_id : INT(11) AUTO_INC"),
        ("UK", "role_name : VARCHAR(32)"),
        ("  ", "description : VARCHAR(255)"),
        ("  ", "clearance_tier : INT(2)")
    ]
    y = 165
    for key, fld in role_fields:
        color = (220, 38, 38) if key == "PK" else (71, 85, 105)
        d.text((100, y), key, fill=color, font=FONTS['mono_bold'])
        d.text((135, y), fld, fill=(30, 41, 59), font=FONTS['mono'])
        y += 26

    # Table 3: ROLE_PERMISSIONS (Junction)
    draw_card(d, (80, 340, 380, 480), fill=(255, 255, 255), outline=(147, 51, 234), width=2)
    d.rounded_rectangle((80, 340, 380, 380), radius=8, fill=(147, 51, 234))
    d.text((130, 350), "ROLE_PERMISSIONS", fill=(255, 255, 255), font=FONTS['title'])
    rp_fields = [
        ("PK,FK", "role_id : INT(11)"),
        ("PK,FK", "permission_id : INT(11)")
    ]
    y = 400
    for key, fld in rp_fields:
        d.text((100, y), key, fill=(220, 38, 38), font=FONTS['mono_bold'])
        d.text((170, y), fld, fill=(30, 41, 59), font=FONTS['mono'])
        y += 28

    # Table 4: PERMISSIONS
    draw_card(d, (80, 540, 380, 710), fill=(255, 255, 255), outline=(147, 51, 234), width=2)
    d.rounded_rectangle((80, 540, 380, 580), radius=8, fill=(147, 51, 234))
    d.text((150, 550), "PERMISSIONS", fill=(255, 255, 255), font=FONTS['title'])
    perm_fields = [
        ("PK", "permission_id : INT(11) AUTO_INC"),
        ("UK", "permission_name : VARCHAR(64)"),
        ("  ", "description : VARCHAR(255)")
    ]
    y = 600
    for key, fld in perm_fields:
        color = (220, 38, 38) if key == "PK" else (71, 85, 105)
        d.text((100, y), key, fill=color, font=FONTS['mono_bold'])
        d.text((135, y), fld, fill=(30, 41, 59), font=FONTS['mono'])
        y += 28

    # Table 5: AUDIT_LOGS
    draw_card(d, (1000, 110, 1350, 360), fill=(255, 255, 255), outline=(22, 163, 74), width=2)
    d.rounded_rectangle((1000, 110, 1350, 150), radius=8, fill=(22, 163, 74))
    d.text((1110, 120), "AUDIT_LOGS", fill=(255, 255, 255), font=FONTS['title'])
    audit_fields = [
        ("PK", "log_id : INT(11) AUTO_INC"),
        ("FK", "user_id : INT(11)"),
        ("  ", "action_type : VARCHAR(64)"),
        ("  ", "action_description : TEXT"),
        ("  ", "ip_address : VARCHAR(45)"),
        ("  ", "created_at : TIMESTAMP")
    ]
    y = 165
    for key, fld in audit_fields:
        color = (220, 38, 38) if key == "PK" else ((37, 99, 235) if key == "FK" else (71, 85, 105))
        d.text((1020, y), key, fill=color, font=FONTS['mono_bold'])
        d.text((1060, y), fld, fill=(30, 41, 59), font=FONTS['mono'])
        y += 26

    # Table 6: API_KEYS
    draw_card(d, (1000, 430, 1350, 680), fill=(255, 255, 255), outline=(217, 119, 6), width=2)
    d.rounded_rectangle((1000, 430, 1350, 470), radius=8, fill=(217, 119, 6))
    d.text((1125, 440), "API_KEYS", fill=(255, 255, 255), font=FONTS['title'])
    api_fields = [
        ("PK", "key_id : INT(11) AUTO_INC"),
        ("FK", "user_id : INT(11)"),
        ("UK", "key_hash : CHAR(64)"),
        ("  ", "key_name : VARCHAR(64)"),
        ("  ", "permissions_scope : VARCHAR(255)"),
        ("  ", "is_active : TINYINT(1)"),
        ("  ", "created_at : TIMESTAMP")
    ]
    y = 485
    for key, fld in api_fields:
        color = (220, 38, 38) if key == "PK" else ((37, 99, 235) if key == "FK" else (71, 85, 105))
        d.text((1020, y), key, fill=color, font=FONTS['mono_bold'])
        d.text((1060, y), fld, fill=(30, 41, 59), font=FONTS['mono'])
        y += 26

    # Table 7: SYSTEM_SETTINGS
    draw_card(d, (500, 550, 880, 710), fill=(255, 255, 255), outline=(220, 38, 38), width=2)
    d.rounded_rectangle((500, 550, 880, 590), radius=8, fill=(220, 38, 38))
    d.text((620, 560), "SYSTEM_SETTINGS", fill=(255, 255, 255), font=FONTS['title'])
    sys_fields = [
        ("PK", "setting_id : INT(11)"),
        ("  ", "lockdown_active : TINYINT(1)"),
        ("  ", "updated_at : TIMESTAMP")
    ]
    y = 605
    for key, fld in sys_fields:
        color = (220, 38, 38) if key == "PK" else (71, 85, 105)
        d.text((520, y), key, fill=color, font=FONTS['mono_bold'])
        d.text((560, y), fld, fill=(30, 41, 59), font=FONTS['mono'])
        y += 28

    # Relationships (Crow's Foot Lines)
    # ROLES -> USERS (1 to many)
    draw_arrow(d, (380, 190), (500, 230), color=(147, 51, 234), width=2)
    # USERS -> AUDIT_LOGS (1 to many)
    draw_arrow(d, (880, 230), (1000, 230), color=(22, 163, 74), width=2)
    # USERS -> API_KEYS (1 to many)
    draw_arrow(d, (880, 350), (1000, 520), color=(217, 119, 6), width=2)
    # ROLES -> ROLE_PERMISSIONS (1 to many)
    draw_arrow(d, (230, 280), (230, 340), color=(147, 51, 234), width=2)
    # PERMISSIONS -> ROLE_PERMISSIONS (1 to many)
    draw_arrow(d, (230, 540), (230, 480), color=(147, 51, 234), width=2)

    path = os.path.join(OUTPUT_DIR, "figure_5_2.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# FIGURE 5.3: PRIMARY AUTHENTICATION INTERFACE MOCKUP
# ==============================================================================
def gen_fig_5_3():
    W, H = 1000, 700
    img = Image.new('RGB', (W, H), (13, 17, 23)) # Dark background #0d1117
    d = ImageDraw.Draw(img)
    
    # Card Box
    draw_card(d, (280, 90, 720, 610), fill=(22, 27, 34), outline=(48, 54, 61), radius=12, width=2)
    
    # Shield Icon Box
    d.rounded_rectangle((470, 130, 530, 190), radius=14, fill=(31, 111, 235))
    d.text((490, 145), "[S]", fill=(255, 255, 255), font=FONTS['title'])

    # Title
    d.text((370, 215), "Sign in to Enterprise IAM", fill=(255, 255, 255), font=FONTS['title'])
    d.text((385, 255), "Enter your credentials to continue", fill=(139, 148, 158), font=FONTS['body'])

    # Email Label
    d.text((320, 305), "EMAIL ADDRESS", fill=(139, 148, 158), font=FONTS['small'])
    # Email Input Box
    d.rounded_rectangle((320, 325, 680, 375), radius=6, fill=(13, 17, 23), outline=(48, 54, 61))
    d.text((340, 342), "john.njoroge@starnet.com", fill=(240, 246, 252), font=FONTS['body'])

    # Password Label
    d.text((320, 400), "PASSWORD", fill=(139, 148, 158), font=FONTS['small'])
    # Password Input Box
    d.rounded_rectangle((320, 420, 680, 470), radius=6, fill=(13, 17, 23), outline=(48, 54, 61))
    d.text((340, 437), "••••••••••••••••••••", fill=(240, 246, 252), font=FONTS['body'])
    d.text((645, 437), "[O]", fill=(139, 148, 158), font=FONTS['body']) # Eye icon

    # Submit Button
    d.rounded_rectangle((320, 500, 680, 550), radius=6, fill=(31, 111, 235))
    d.text((465, 515), "Sign In  ->", fill=(255, 255, 255), font=FONTS['heading'])

    # Subtext
    d.text((345, 575), "RFC 6238 TOTP STANDARD · ZERO-TRUST PROTECTED", fill=(110, 118, 129), font=FONTS['small'])

    # Top bar
    d.text((40, 30), "Enterprise IAM  •  iam.secure-defense.internal", fill=(139, 148, 158), font=FONTS['body_bold'])

    path = os.path.join(OUTPUT_DIR, "figure_5_3.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# FIGURE 5.4: TOTP VERIFICATION INTERFACE MOCKUP
# ==============================================================================
def gen_fig_5_4():
    W, H = 1000, 700
    img = Image.new('RGB', (W, H), (13, 17, 23))
    d = ImageDraw.Draw(img)
    
    draw_card(d, (280, 90, 720, 610), fill=(22, 27, 34), outline=(48, 54, 61), radius=12, width=2)
    
    # Biometric / Fingerprint Icon Box
    d.rounded_rectangle((470, 125, 530, 185), radius=14, fill=(31, 111, 235))
    d.text((490, 140), "[F]", fill=(255, 255, 255), font=FONTS['title'])

    # Title
    d.text((380, 205), "Two-Step Verification", fill=(255, 255, 255), font=FONTS['title'])
    d.text((340, 240), "Enter the 6-digit passcode generated by authenticator app", fill=(139, 148, 158), font=FONTS['body'])

    # Account Badge
    d.rounded_rectangle((380, 270, 620, 305), radius=16, fill=(13, 17, 23), outline=(48, 54, 61))
    d.text((410, 280), "john.njoroge@starnet.com", fill=(88, 166, 255), font=FONTS['small'])

    # 6-Digit Label
    d.text((435, 335), "6-DIGIT SECURITY CODE", fill=(139, 148, 158), font=FONTS['small'])
    
    # High-Contrast Monospace Input Box
    d.rounded_rectangle((340, 360, 660, 430), radius=8, fill=(13, 17, 23), outline=(88, 166, 255), width=2)
    font_large = ImageFont.truetype('C:/Windows/Fonts/consolab.ttf', 32)
    d.text((425, 375), "7 7 1 2 4 9", fill=(255, 255, 255), font=font_large)

    # Rolling Progress Bar
    d.text((340, 445), "18s window", fill=(139, 148, 158), font=FONTS['small'])
    d.rounded_rectangle((450, 450, 660, 456), radius=3, fill=(33, 38, 45))
    d.rounded_rectangle((450, 450, 570, 456), radius=3, fill=(31, 111, 235)) # Progress

    # Verify Button
    d.rounded_rectangle((320, 490, 680, 540), radius=6, fill=(31, 111, 235))
    d.text((450, 505), "Verify Identity", fill=(255, 255, 255), font=FONTS['heading'])

    # Cancel
    d.text((420, 565), "<- Cancel and return to sign in", fill=(139, 148, 158), font=FONTS['body'])

    path = os.path.join(OUTPUT_DIR, "figure_5_4.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# FIGURE 5.5: SOC DASHBOARD MOCKUP
# ==============================================================================
def gen_fig_5_5():
    W, H = 1400, 850
    img = Image.new('RGB', (W, H), (13, 17, 23))
    d = ImageDraw.Draw(img)
    
    # Top Navbar
    draw_card(d, (20, 15, W-20, 75), fill=(22, 27, 34), outline=(48, 54, 61))
    d.text((40, 32), "Enterprise IAM", fill=(255, 255, 255), font=FONTS['title'])
    d.text((210, 36), "IDENTITY GOVERNANCE", fill=(139, 148, 158), font=FONTS['small'])
    
    # Search Box
    d.rounded_rectangle((400, 27, 750, 63), radius=6, fill=(13, 17, 23), outline=(48, 54, 61))
    d.text((420, 37), "Search users, roles, audit logs... (Ctrl+K)", fill=(110, 118, 129), font=FONTS['body'])

    # Emergency Lockdown Button
    d.rounded_rectangle((820, 27, 1040, 63), radius=6, fill=(218, 54, 51))
    d.text((840, 37), "[!] Emergency Lockdown", fill=(255, 255, 255), font=FONTS['heading'])

    # Profile Badge
    d.text((1070, 27), "John Njoroge", fill=(255, 255, 255), font=FONTS['heading'])
    d.text((1070, 47), "Chief Information Security Officer (CISO)", fill=(139, 148, 158), font=FONTS['small'])

    # Left Sidebar
    draw_card(d, (20, 90, 260, H-20), fill=(22, 27, 34), outline=(48, 54, 61))
    menu_items = [
        ("Overview", True),
        ("Authentication & MFA", False),
        ("Users & Directory", False),
        ("Roles & Permissions", False),
        ("Access Policies", False),
        ("Protected Vault", False),
        ("Audit Logs", False),
        ("Active Sessions", False),
        ("System Settings", False),
    ]
    y = 110
    for item, active in menu_items:
        fill_col = (31, 111, 235) if active else (22, 27, 34)
        txt_col = (255, 255, 255) if active else (139, 148, 158)
        if active:
            d.rounded_rectangle((35, y, 245, y+40), radius=6, fill=fill_col)
        d.text((50, y+10), item, fill=txt_col, font=FONTS['heading'])
        y += 50

    # Main Area: Personalized Welcome HUD
    draw_card(d, (280, 90, W-20, 170), fill=(16, 24, 39), outline=(31, 111, 235), width=2)
    d.text((310, 105), "Welcome back, John Njoroge!", fill=(255, 255, 255), font=FONTS['title'])
    d.text((310, 138), "ROLE: Admin  |  DEPARTMENT: Security Operations Center  |  CLEARANCE: Tier 3  |  STATUS: Air-Gapped Active", fill=(88, 166, 255), font=FONTS['body_bold'])

    # Telemetry Cards
    cards = [
        ("TOTAL IDENTITIES", "3 Registered", (31, 111, 235)),
        ("ACTIVE SESSIONS", "1 Online", (35, 134, 54)),
        ("AI SENTINEL RISK SCORE", "0 / 100 (Nominal)", (210, 153, 34)),
        ("7-DAY AUTH SUCCESS", "100%", (163, 113, 247))
    ]
    cx = 280
    for label, val, col in cards:
        draw_card(d, (cx, 185, cx+260, 270), fill=(22, 27, 34), outline=(48, 54, 61))
        d.text((cx+20, 200), label, fill=(139, 148, 158), font=FONTS['small'])
        d.text((cx+20, 225), val, fill=col, font=FONTS['title'])
        cx += 275

    # Users Directory Table
    draw_card(d, (280, 290, W-20, 550), fill=(22, 27, 34), outline=(48, 54, 61))
    d.text((310, 310), "Users & Directory", fill=(255, 255, 255), font=FONTS['subtitle'])
    d.rounded_rectangle((W-170, 305, W-40, 345), radius=6, fill=(31, 111, 235))
    d.text((W-150, 317), "+ Add User", fill=(255, 255, 255), font=FONTS['heading'])

    # Table Header
    d.rounded_rectangle((300, 360, W-40, 395), radius=4, fill=(13, 17, 23))
    cols = [(320, "UID"), (420, "ACCOUNT / IDENTITY"), (720, "ROLE"), (850, "CLEARANCE"), (980, "MFA STATUS"), (1120, "STATUS"), (1240, "ACTIONS")]
    for x, heading in cols:
        d.text((x, 370), heading, fill=(139, 148, 158), font=FONTS['small'])

    # Table Rows
    rows = [
        ("UID-0001", "john.njoroge@starnet.com (YOU)\nJohn Njoroge · SOC Lead", "Admin", "Tier 3", "Verified (TOTP)", "Active"),
        ("UID-0005", "Nderitupaul@Starnet.com\nPaul Nderitu · General Operations", "Auditor", "Tier 2", "Verified (TOTP)", "Active"),
        ("UID-0006", "wambuijessica@Starnet.com\nJessica Wambui · General Operations", "Staff", "Tier 1", "Verified (TOTP)", "Active"),
    ]
    ry = 410
    for uid, acc, role, clear, mfa, stat in rows:
        d.text((320, ry), uid, fill=(88, 166, 255), font=FONTS['mono_bold'])
        d.text((420, ry), acc, fill=(240, 246, 252), font=FONTS['body'])
        d.text((720, ry), role, fill=(163, 113, 247), font=FONTS['body_bold'])
        d.text((850, ry), clear, fill=(31, 111, 235), font=FONTS['body_bold'])
        d.text((980, ry), mfa, fill=(35, 134, 54), font=FONTS['body'])
        d.text((1120, ry), stat, fill=(35, 134, 54), font=FONTS['body_bold'])
        d.text((1240, ry), "[Edit]  [Del]", fill=(139, 148, 158), font=FONTS['small'])
        d.line([(300, ry+40), (W-40, ry+40)], fill=(33, 38, 45), width=1)
        ry += 48

    # Recent Audit Logs Preview
    draw_card(d, (280, 570, W-20, 810), fill=(22, 27, 34), outline=(48, 54, 61))
    d.text((310, 590), "Recent Audit Logs (Forensic Trail)", fill=(255, 255, 255), font=FONTS['subtitle'])
    d.rounded_rectangle((W-220, 585, W-40, 620), radius=6, fill=(33, 38, 45), outline=(48, 54, 61))
    d.text((W-200, 595), "Export Audit CSV", fill=(240, 246, 252), font=FONTS['small'])

    audit_entries = [
        ("2026-11-30 14:18:02", "AUTH_SUCCESS", "RFC 6238 TOTP verified successfully for john.njoroge@starnet.com", "127.0.0.1", "INFO"),
        ("2026-11-30 14:12:45", "LOCKDOWN_LIFTED", "Emergency Lockdown deactivated by CISO; normal enterprise access restored", "127.0.0.1", "WARNING"),
        ("2026-11-30 14:10:11", "LOCKDOWN_ACTIVE", "Emergency Lockdown triggered; all non-admin active sessions evicted globally", "127.0.0.1", "CRITICAL"),
        ("2026-11-30 13:58:20", "ROLE_UPDATED", "Security clearance updated for UID-0005 to Tier 2 Auditor by Administrator", "127.0.0.1", "INFO"),
    ]
    ay = 635
    for ts, ev, desc, ip, sev in audit_entries:
        sev_col = (218, 54, 51) if sev == "CRITICAL" else ((210, 153, 34) if sev == "WARNING" else (35, 134, 54))
        d.text((310, ay), ts, fill=(139, 148, 158), font=FONTS['mono'])
        d.text((480, ay), ev, fill=sev_col, font=FONTS['mono_bold'])
        d.text((640, ay), desc, fill=(240, 246, 252), font=FONTS['body'])
        d.text((1200, ay), ip, fill=(139, 148, 158), font=FONTS['mono'])
        d.line([(300, ay+32), (W-40, ay+32)], fill=(33, 38, 45), width=1)
        ay += 40

    path = os.path.join(OUTPUT_DIR, "figure_5_5.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# FIGURE 6.1: APPLICATION SUBSYSTEM INTEGRATION
# ==============================================================================
def gen_fig_6_1():
    W, H = 1200, 750
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure 6.1: Architectural Integration of Core Application Subsystems", fill=(255, 255, 255), font=FONTS['title'])

    # Client
    draw_card(d, (450, 110, 750, 180), fill=(239, 246, 255), outline=(37, 99, 235), width=2)
    d.text((490, 125), "Client Workstation Browser", fill=(30, 41, 59), font=FONTS['heading'])
    d.text((485, 150), "(https://iam.secure-defense.internal)", fill=(100, 116, 139), font=FONTS['small'])

    draw_arrow(d, (600, 180), (600, 230), color=(37, 99, 235), width=3)
    d.text((615, 200), "TLS 1.3 Transport", fill=(37, 99, 235), font=FONTS['small'])

    # Apache Web Daemon
    draw_card(d, (420, 230, 780, 300), fill=(254, 243, 199), outline=(217, 119, 6), width=2)
    d.text((475, 245), "Apache 2.4 HTTP Server (mod_ssl)", fill=(146, 64, 14), font=FONTS['heading'])
    d.text((465, 270), "HSTS Headers, 301 Redirect, .htaccess VirtualHost", fill=(120, 113, 108), font=FONTS['small'])

    draw_arrow(d, (600, 300), (600, 350), width=2)

    # Core Auth Router (index.php)
    draw_card(d, (400, 350, 800, 430), fill=(255, 255, 255), outline=(59, 130, 246), width=2)
    d.text((455, 365), "Primary Authentication Router (index.php)", fill=(30, 41, 59), font=FONTS['heading'])
    d.text((460, 395), "Bcrypt Verification & Pending Challenge Intercept", fill=(100, 116, 139), font=FONTS['small'])

    # Left Branch: TOTP Engine
    draw_arrow(d, (400, 390), (280, 480), color=(34, 197, 94), width=2)
    draw_card(d, (100, 480, 360, 570), fill=(240, 253, 244), outline=(34, 197, 94), width=2)
    d.text((120, 495), "RFC 6238 TOTP Engine", fill=(20, 83, 45), font=FONTS['heading'])
    d.text((140, 520), "(mfa_helper.php)", fill=(34, 197, 94), font=FONTS['mono_bold'])
    d.text((115, 542), "HMAC-SHA1 & Base32 Decryption", fill=(100, 116, 139), font=FONTS['small'])

    # Middle Branch: Command Center & RBAC
    draw_arrow(d, (600, 430), (600, 480), color=(59, 130, 246), width=2)
    draw_card(d, (440, 480, 760, 570), fill=(239, 246, 255), outline=(37, 99, 235), width=2)
    d.text((465, 495), "Security Command Center", fill=(30, 58, 138), font=FONTS['heading'])
    d.text((505, 520), "(dashboard.php)", fill=(37, 99, 235), font=FONTS['mono_bold'])
    d.text((460, 542), "RBAC Policy & Active Session Eviction", fill=(100, 116, 139), font=FONTS['small'])

    # Right Branch: AI Sentinel Risk Engine
    draw_arrow(d, (800, 390), (920, 480), color=(245, 158, 11), width=2)
    draw_card(d, (840, 480, 1100, 570), fill=(254, 243, 199), outline=(245, 158, 11), width=2)
    d.text((865, 495), "AI Sentinel Risk Engine", fill=(146, 64, 14), font=FONTS['heading'])
    d.text((895, 520), "(ai_sentinel.php)", fill=(217, 119, 6), font=FONTS['mono_bold'])
    d.text((860, 542), "Behavioral Telemetry & Scoring", fill=(120, 113, 108), font=FONTS['small'])

    # Bottom Database Tier
    draw_arrow(d, (230, 570), (450, 640), color=(71, 85, 105), width=2)
    draw_arrow(d, (600, 570), (600, 630), color=(71, 85, 105), width=2)
    draw_arrow(d, (970, 570), (750, 640), color=(71, 85, 105), width=2)

    draw_card(d, (350, 630, 850, 720), fill=(243, 232, 255), outline=(147, 51, 234), width=2)
    d.text((435, 648), "MariaDB Enterprise Relational Engine", fill=(88, 28, 135), font=FONTS['heading'])
    d.text((410, 675), "Least-Privilege User: iam_db_user  |  Schema: iam_secure_portal", fill=(107, 33, 168), font=FONTS['body_bold'])
    d.text((440, 695), "Tables: users, roles, permissions, audit_logs, api_keys, settings", fill=(100, 116, 139), font=FONTS['small'])

    path = os.path.join(OUTPUT_DIR, "figure_6_1.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# FIGURE A.1: STARNET ORGANIZATIONAL HIERARCHY
# ==============================================================================
def gen_fig_a_1():
    W, H = 1200, 750
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure A.1: Starnet Technologies Organizational and IT Governance Hierarchy", fill=(255, 255, 255), font=FONTS['title'])

    # Board / CEO
    draw_card(d, (430, 110, 770, 175), fill=(30, 41, 59), outline=(15, 23, 42))
    d.text((465, 125), "Board of Directors / Chief Executive Officer", fill=(255, 255, 255), font=FONTS['heading'])
    d.text((515, 150), "Executive Corporate Governance", fill=(203, 213, 225), font=FONTS['small'])

    draw_arrow(d, (600, 175), (600, 230), width=2)

    # 3 C-Suite Columns
    draw_arrow(d, (600, 210), (250, 210), width=2)
    draw_arrow(d, (250, 210), (250, 250), width=2)
    draw_arrow(d, (600, 210), (950, 210), width=2)
    draw_arrow(d, (950, 210), (950, 250), width=2)

    # CISO (Left)
    draw_card(d, (100, 250, 400, 330), fill=(239, 246, 255), outline=(37, 99, 235), width=2)
    d.text((120, 265), "Chief Information Security Officer (CISO)", fill=(30, 58, 138), font=FONTS['heading'])
    d.text((160, 290), "[Tier 3 Administrative Clearance]", fill=(37, 99, 235), font=FONTS['body_bold'])
    d.text((150, 310), "Direct Owner of IAM System Governance", fill=(100, 116, 139), font=FONTS['small'])

    # CIO (Middle)
    draw_card(d, (450, 250, 750, 330), fill=(254, 243, 199), outline=(217, 119, 6), width=2)
    d.text((490, 265), "Chief Information Officer (CIO)", fill=(146, 64, 14), font=FONTS['heading'])
    d.text((505, 290), "Enterprise IT Infrastructure & Systems", fill=(180, 83, 9), font=FONTS['body'])
    d.text((500, 310), "System Administration & Server Daemons", fill=(100, 116, 139), font=FONTS['small'])

    # CFO (Right)
    draw_card(d, (800, 250, 1100, 330), fill=(240, 253, 244), outline=(34, 197, 94), width=2)
    d.text((825, 265), "Chief Financial Officer & Compliance Lead", fill=(20, 83, 45), font=FONTS['heading'])
    d.text((850, 290), "[Tier 2 Compliance Auditor Clearance]", fill=(22, 163, 74), font=FONTS['body_bold'])
    d.text((845, 310), "Statutory Reporting & KDPA (2019) Auditing", fill=(100, 116, 139), font=FONTS['small'])

    # Direct Subordinates
    draw_arrow(d, (250, 330), (250, 390), width=2)
    draw_card(d, (100, 390, 400, 470), fill=(255, 255, 255), outline=(59, 130, 246))
    d.text((130, 405), "Security Operations Center (SOC)", fill=(15, 23, 42), font=FONTS['heading'])
    d.text((120, 430), "Threat Monitoring, Telemetry & Lockdown", fill=(100, 116, 139), font=FONTS['small'])

    draw_arrow(d, (600, 330), (600, 390), width=2)
    draw_card(d, (450, 390, 750, 470), fill=(255, 255, 255), outline=(245, 158, 11))
    d.text((485, 405), "System Administrators & NOC", fill=(15, 23, 42), font=FONTS['heading'])
    d.text((475, 430), "Intranet Host Hardening, TLS 1.3 & DB", fill=(100, 116, 139), font=FONTS['small'])

    draw_arrow(d, (950, 330), (950, 390), width=2)
    draw_card(d, (800, 390, 1100, 470), fill=(255, 255, 255), outline=(34, 197, 94))
    d.text((840, 405), "Internal Audit & Compliance Team", fill=(15, 23, 42), font=FONTS['heading'])
    d.text((830, 430), "Forensic Audit Trail Inspection & CSV Export", fill=(100, 116, 139), font=FONTS['small'])

    # Central IAM Platform
    draw_arrow(d, (250, 470), (600, 540), color=(37, 99, 235), width=2)
    draw_arrow(d, (600, 470), (600, 540), color=(217, 119, 6), width=2)
    draw_arrow(d, (950, 470), (600, 540), color=(22, 163, 74), width=2)

    draw_card(d, (350, 540, 850, 620), fill=(30, 41, 59), outline=(37, 99, 235), width=2)
    d.text((400, 555), "Enterprise Zero-Trust IAM Portal System", fill=(255, 255, 255), font=FONTS['title'])
    d.text((440, 588), "https://iam.secure-defense.internal  (Air-Gapped Intranet)", fill=(147, 197, 253), font=FONTS['small'])

    draw_arrow(d, (600, 620), (600, 660), width=2)
    
    # Operational Staff
    draw_card(d, (380, 660, 820, 725), fill=(241, 245, 249), outline=(100, 116, 139))
    d.text((435, 675), "Operational & Support Staff (Tier 1 Clearance)", fill=(15, 23, 42), font=FONTS['heading'])
    d.text((445, 700), "Protected Workstation Login via RFC 6238 TOTP", fill=(100, 116, 139), font=FONTS['small'])

    path = os.path.join(OUTPUT_DIR, "figure_a_1.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# FIGURE B.1: CPM NETWORK DIAGRAM (CRITICAL PATH)
# ==============================================================================
def gen_fig_b_1():
    W, H = 1400, 750
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure B.1: Project Activity Network Diagram Showing Critical Path (12 Weeks)", fill=(255, 255, 255), font=FONTS['title'])

    # CPM Nodes: [ID, Name, Duration, ES, EF, LS, LF, Critical?]
    nodes = [
        ("A", "Topic Approval", "1 Wk", (60, 320), True),
        ("B", "Objectives", "1 Wk", (180, 320), True),
        ("C", "Literature Rev", "1 Wk", (300, 320), True),
        ("D", "Fact-Finding", "1 Wk", (420, 320), True),
        ("E", "UML/DFD Modeling", "1 Wk", (540, 320), True),
        ("F", "3NF DB Design", "1 Wk", (660, 320), True),
        ("G", "Bcrypt Router", "1 Wk", (780, 220), True),
        ("H", "TOTP Engine", "1 Wk", (920, 220), True),
        ("I", "TLS Hardening", "1 Wk", (850, 440), False), # Non-critical (slack = 1 wk)
        ("J", "RBAC/Lockdown", "2 Wks", (1060, 320), True),
        ("K", "Testing & UAT", "1 Wk", (1200, 320), True),
        ("L", "Final Binding", "1 Wk", (1320, 320), True),
    ]

    for nid, name, dur, (nx, ny), is_crit in nodes:
        fill_col = (254, 226, 226) if is_crit else (239, 246, 255)
        out_col = (220, 38, 38) if is_crit else (37, 99, 235)
        draw_card(d, (nx-45, ny-45, nx+45, ny+45), fill=fill_col, outline=out_col, radius=8, width=2)
        d.text((nx-10, ny-35), nid, fill=out_col, font=FONTS['heading'])
        d.text((nx-35, ny-10), name[:9], fill=(15, 23, 42), font=FONTS['small'])
        d.text((nx-18, ny+12), dur, fill=(71, 85, 105), font=FONTS['small'])

    # Edges
    # A->B->C->D->E->F
    draw_arrow(d, (105, 320), (135, 320), color=(220, 38, 38), width=3)
    draw_arrow(d, (225, 320), (255, 320), color=(220, 38, 38), width=3)
    draw_arrow(d, (345, 320), (375, 320), color=(220, 38, 38), width=3)
    draw_arrow(d, (465, 320), (495, 320), color=(220, 38, 38), width=3)
    draw_arrow(d, (585, 320), (615, 320), color=(220, 38, 38), width=3)

    # F splits to G (critical) and I (slack)
    draw_arrow(d, (705, 300), (735, 230), color=(220, 38, 38), width=3)
    draw_arrow(d, (705, 340), (805, 430), color=(37, 99, 235), width=2) # Slack

    # G -> H
    draw_arrow(d, (825, 220), (875, 220), color=(220, 38, 38), width=3)

    # H -> J and I -> J
    draw_arrow(d, (965, 230), (1015, 300), color=(220, 38, 38), width=3)
    draw_arrow(d, (895, 430), (1015, 340), color=(37, 99, 235), width=2)

    # J -> K -> L
    draw_arrow(d, (1105, 320), (1155, 320), color=(220, 38, 38), width=3)
    draw_arrow(d, (1245, 320), (1275, 320), color=(220, 38, 38), width=3)

    # Legend
    d.rounded_rectangle((40, 640, 500, 710), radius=8, fill=(255, 255, 255), outline=(203, 213, 225))
    d.line([(60, 665), (100, 665)], fill=(220, 38, 38), width=3)
    d.text((110, 655), "Critical Path (Zero Slack): A -> B -> C -> D -> E -> F -> G -> H -> J -> K -> L = 12 Weeks", fill=(220, 38, 38), font=FONTS['small'])
    d.line([(60, 690), (100, 690)], fill=(37, 99, 235), width=2)
    d.text((110, 680), "Non-Critical Path (1 Week Slack): Task I (TLS 1.3 SSL Hardening)", fill=(37, 99, 235), font=FONTS['small'])

    path = os.path.join(OUTPUT_DIR, "figure_b_1.png")
    img.save(path)
    print("Generated:", path)

# ==============================================================================
# REMAINING UML & DFD DIAGRAMS (4.4, 4.5, 4.6)
# ==============================================================================
def gen_fig_4_4():
    # DFD Level 1
    W, H = 1400, 850
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure 4.4: Detailed Data Flow Diagram (DFD Level 1 Decomposition)", fill=(255, 255, 255), font=FONTS['title'])

    # 6 Processes (Rounded boxes)
    procs = [
        ("1.0", "Primary Bcrypt\nAuthentication", (250, 180)),
        ("2.0", "Out-of-Band TOTP\nMFA Verification", (250, 380)),
        ("3.0", "Dynamic RBAC\nPolicy Enforcement", (250, 580)),
        ("4.0", "AI Sentinel Behavioral\nRisk Scoring", (800, 180)),
        ("5.0", "Emergency Lockdown\nController", (800, 380)),
        ("6.0", "Forensic Audit\nReporting Engine", (800, 580)),
    ]
    for pid, pname, (px, py) in procs:
        draw_card(d, (px-90, py-40, px+90, py+40), fill=(239, 246, 255), outline=(37, 99, 235), width=2)
        d.text((px-80, py-30), pid, fill=(37, 99, 235), font=FONTS['heading'])
        d.text((px-50, py-20), pname, fill=(15, 23, 42), font=FONTS['body_bold'])

    # 4 Data Stores (Open-ended parallel lines)
    stores = [
        ("D1", "Users Store (users)", (520, 180)),
        ("D2", "Roles & Permissions (roles, permissions)", (520, 380)),
        ("D3", "Audit Logs Store (audit_logs)", (520, 580)),
        ("D4", "Active Session Store (system_settings)", (520, 740)),
    ]
    for sid, sname, (sx, sy) in stores:
        d.line([(sx-130, sy-25), (sx+130, sy-25)], fill=(71, 85, 105), width=2)
        d.line([(sx-130, sy+25), (sx+130, sy+25)], fill=(71, 85, 105), width=2)
        d.text((sx-120, sy-10), sid, fill=(220, 38, 38), font=FONTS['body_bold'])
        d.text((sx-80, sy-10), sname, fill=(15, 23, 42), font=FONTS['body'])

    # Arrows connecting procs and stores
    draw_arrow(d, (340, 180), (390, 180), width=2)
    draw_arrow(d, (250, 220), (250, 340), width=2) # 1.0 to 2.0
    draw_arrow(d, (250, 420), (250, 540), width=2) # 2.0 to 3.0
    draw_arrow(d, (340, 580), (390, 580), width=2) # 3.0 to D3
    draw_arrow(d, (710, 180), (650, 180), width=2) # 4.0 to D1
    draw_arrow(d, (800, 220), (800, 340), width=2) # 4.0 to 5.0
    draw_arrow(d, (710, 380), (650, 380), width=2) # 5.0 to D2
    draw_arrow(d, (710, 580), (650, 580), width=2) # 6.0 to D3
    draw_arrow(d, (800, 420), (800, 540), width=2) # 5.0 to 6.0

    path = os.path.join(OUTPUT_DIR, "figure_4_4.png")
    img.save(path)
    print("Generated:", path)

def gen_fig_4_5():
    # Activity Diagram
    W, H = 1200, 850
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure 4.5: Activity Diagram for Zero-Trust Authentication and MFA Intercept", fill=(255, 255, 255), font=FONTS['title'])

    # Initial node
    d.ellipse((585, 100, 615, 130), fill=(15, 23, 42))
    draw_arrow(d, (600, 130), (600, 170), width=2)

    # Action 1: User Submits Email & Password
    draw_card(d, (450, 170, 750, 220), fill=(255, 255, 255), outline=(37, 99, 235))
    d.text((475, 185), "User Submits Email & Password", fill=(15, 23, 42), font=FONTS['heading'])

    draw_arrow(d, (600, 220), (600, 260), width=2)

    # Decision 1: Bcrypt Verification
    d.polygon([(600, 260), (710, 300), (600, 340), (490, 300)], fill=(239, 246, 255), outline=(37, 99, 235))
    d.text((545, 290), "Bcrypt Valid?", fill=(15, 23, 42), font=FONTS['heading'])

    # No branch
    draw_arrow(d, (710, 300), (880, 300), color=(220, 38, 38), width=2)
    d.text((740, 280), "No (Invalid)", fill=(220, 38, 38), font=FONTS['small'])
    draw_card(d, (880, 275, 1140, 325), fill=(254, 242, 242), outline=(239, 68, 68))
    d.text((895, 290), "Increment Risk & Log AUTH_FAIL", fill=(185, 28, 28), font=FONTS['small'])

    # Yes branch
    draw_arrow(d, (600, 340), (600, 380), color=(22, 163, 74), width=2)
    d.text((610, 350), "Yes", fill=(22, 163, 74), font=FONTS['small'])

    # Action 2: Issue Pending MFA Token
    draw_card(d, (430, 380, 770, 430), fill=(254, 243, 199), outline=(217, 119, 6))
    d.text((455, 395), "Set $_SESSION['pending_user_id'] & Intercept", fill=(146, 64, 14), font=FONTS['heading'])

    draw_arrow(d, (600, 430), (600, 470), width=2)

    # Action 3: User Submits 6-Digit TOTP
    draw_card(d, (440, 470, 760, 520), fill=(255, 255, 255), outline=(37, 99, 235))
    d.text((465, 485), "User Submits 6-Digit TOTP Passcode", fill=(15, 23, 42), font=FONTS['heading'])

    draw_arrow(d, (600, 520), (600, 560), width=2)

    # Decision 2: TOTP Match (T-1, T, T+1)?
    d.polygon([(600, 560), (720, 600), (600, 640), (480, 600)], fill=(239, 246, 255), outline=(37, 99, 235))
    d.text((535, 590), "RFC 6238 Match?", fill=(15, 23, 42), font=FONTS['heading'])

    # No branch
    draw_arrow(d, (720, 600), (880, 600), color=(220, 38, 38), width=2)
    d.text((740, 580), "No (Drift/Bad)", fill=(220, 38, 38), font=FONTS['small'])
    draw_card(d, (880, 575, 1140, 625), fill=(254, 242, 242), outline=(239, 68, 68))
    d.text((895, 590), "Log MFA_FAIL & Prompt Retry", fill=(185, 28, 28), font=FONTS['small'])

    # Yes branch
    draw_arrow(d, (600, 640), (600, 680), color=(22, 163, 74), width=2)
    d.text((610, 650), "Yes", fill=(22, 163, 74), font=FONTS['small'])

    # Action 4: Provision Session & Redirect
    draw_card(d, (410, 680, 790, 740), fill=(240, 253, 244), outline=(34, 197, 94), width=2)
    d.text((435, 695), "Regenerate Session ID & Grant RBAC Clearance", fill=(20, 83, 45), font=FONTS['heading'])
    d.text((475, 718), "Log AUTH_SUCCESS -> Load dashboard.php", fill=(22, 163, 74), font=FONTS['small'])

    draw_arrow(d, (600, 740), (600, 780), width=2)

    # Final Node (Bullseye)
    d.ellipse((585, 780, 615, 810), fill=(255, 255, 255), outline=(15, 23, 42), width=2)
    d.ellipse((590, 785, 610, 805), fill=(15, 23, 42))

    path = os.path.join(OUTPUT_DIR, "figure_4_5.png")
    img.save(path)
    print("Generated:", path)

def gen_fig_4_6():
    # Sequence Diagram
    W, H = 1300, 800
    img = Image.new('RGB', (W, H), (248, 250, 252))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((40, 20, W-40, 75), radius=10, fill=(30, 41, 59))
    d.text((60, 35), "Figure 4.6: Sequence Diagram for Emergency Lockdown and Session Eviction", fill=(255, 255, 255), font=FONTS['title'])

    # Lifelines
    lifelines = [
        ("Admin (Tier 3)", 150),
        ("Dashboard Controller", 420),
        ("MariaDB Store", 680),
        ("Session Handler", 940),
        ("Staff (Tier 1)", 1180),
    ]
    for name, lx in lifelines:
        draw_card(d, (lx-80, 110, lx+80, 155), fill=(239, 246, 255), outline=(37, 99, 235))
        d.text((lx-60, 125), name, fill=(30, 41, 59), font=FONTS['heading'])
        d.line([(lx, 155), (lx, 740)], fill=(148, 163, 184), width=2)

    # Messages
    msgs = [
        (150, 420, 200, "1. Click Emergency Lockdown", (220, 38, 38)),
        (420, 150, 240, "2. Prompt Confirmation Modal", (71, 85, 105)),
        (150, 420, 280, "3. Confirm Lockdown Execution", (220, 38, 38)),
        (420, 680, 320, "4. UPDATE system_settings SET lockdown_active = 1", (220, 38, 38)),
        (680, 420, 360, "5. Transaction Committed (1 Row Affected)", (22, 163, 74)),
        (420, 680, 400, "6. INSERT INTO audit_logs (CRITICAL_LOCKDOWN)", (71, 85, 105)),
        (420, 940, 450, "7. Invalidate Non-Admin Session IDs", (220, 38, 38)),
        (1180, 420, 520, "8. Staff Requests Resource: GET /vault.php", (71, 85, 105)),
        (420, 680, 560, "9. SELECT lockdown_active FROM system_settings", (71, 85, 105)),
        (680, 420, 600, "10. lockdown_active = 1", (220, 38, 38)),
        (420, 940, 640, "11. Execute session_destroy() (Evict Session)", (220, 38, 38)),
        (420, 1180, 690, "12. Redirect to index.php?error=lockdown_active (< 12.4ms)", (220, 38, 38)),
    ]
    for x1, x2, y, txt, col in msgs:
        draw_arrow(d, (x1, y), (x2, y), color=col, width=2)
        mid_x = (x1 + x2) // 2
        d.text((mid_x - 120, y - 18), txt, fill=col, font=FONTS['small'])

    path = os.path.join(OUTPUT_DIR, "figure_4_6.png")
    img.save(path)
    print("Generated:", path)

def generate_all():
    print("Generating all 15 high-resolution academic diagrams...")
    gen_fig_2_1()
    gen_fig_4_1()
    gen_fig_4_2()
    gen_fig_4_3()
    gen_fig_4_4()
    gen_fig_4_5()
    gen_fig_4_6()
    gen_fig_5_1()
    gen_fig_5_2()
    gen_fig_5_3()
    gen_fig_5_4()
    gen_fig_5_5()
    gen_fig_6_1()
    gen_fig_a_1()
    gen_fig_b_1()
    print("All 15 figures successfully generated in:", OUTPUT_DIR)

if __name__ == "__main__":
    generate_all()
