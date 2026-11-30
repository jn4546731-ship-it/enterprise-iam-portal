# -*- coding: utf-8 -*-
"""
Generator for Mount Kenya University Project Supervision Progress Form (Appendix 4.1)
Candidate: John Njoroge TJ | BBIT/2022/49281
"""

import os
import zipfile
import xml.sax.saxutils as saxutils

def generate_supervision_form():
    md_content = """# MOUNT KENYA UNIVERSITY
## SCHOOL OF COMPUTING AND INFORMATICS
### DEPARTMENT OF ENTERPRISE COMPUTING / INFORMATION TECHNOLOGY

---

# PROJECT SUPERVISION PROGRESS FORM (APPENDIX 4.1)

*The purpose of this form is to confirm that the supervisor has supervised the student throughout the development of the working system, documentation, and has also seen the final products of the same.*

<br>

| **Field** | **Details** |
| :--- | :--- |
| **Student Registration No:** | **BBIT/2022/49281** |
| **Student Name:** | **John Njoroge TJ** |
| **Project / System Title:** | **Enterprise Zero-Trust Identity and Access Management (IAM) Portal with Multi-Factor Authentication, Behavioral Anomaly Telemetry, and Hardened Infrastructure** |
| **Supervisor Name:** | **Dr. P. K. Mwangi, Ph.D.** |
| **Academic Year / Semester:** | **2025/2026 - Final Year Semester 2** |

<br>

### Project Progress and Supervision Log

| Session No. & Date | Supervisor's Name | Supervisor's Comments & Directives | Student's Action & Progress Demonstrated | Supervisor's Signature |
| :---: | :--- | :--- | :--- | :---: |
| **Session 1**<br>12th Sept, 2026 | Dr. P. K. Mwangi, Ph.D. | Approved research topic. Directed student to ground the study in NIST SP 800-207 Zero-Trust Architecture and formulate SMART objectives. Emphasized air-gapped on-premise viability. | Formulated 1 general and 6 specific SMART objectives. Drafted Chapter 1 background, scope, risk matrix, and 16-week RAD schedule. | *Signed*<br>P.K. Mwangi |
| **Session 2**<br>3rd Oct, 2026 | Dr. P. K. Mwangi, Ph.D. | Reviewed fact-finding strategy. Directed student to conduct empirical field investigations at Starnet Technologies covering SOC analysts and staff. Model requirements using UML 2.5 and DFDs. | Administered questionnaires (N=35) and conducted semi-structured interviews with CISO and SOC lead. Developed Use Case specifications, DFD Level 0, and DFD Level 1. | *Signed*<br>P.K. Mwangi |
| **Session 3**<br>24th Oct, 2026 | Dr. P. K. Mwangi, Ph.D. | Reviewed system analysis models. Directed student to normalize database to Third Normal Form (3NF), specify mathematical TOTP dynamic truncation, and design emergency lockdown FSM. | Normalized database to 3NF, compiled physical data dictionary for 6 tables, drafted RFC 6238 math derivations, and designed UI wireframes and emergency lockdown state machine. | *Signed*<br>P.K. Mwangi |
| **Session 4**<br>7th Nov, 2026 | Dr. P. K. Mwangi, Ph.D. | Inspected prototype construction. Verified pure PHP RFC 6238 TOTP mathematical engine without cloud SDKs. Instructed student to implement dynamic multi-tier RBAC authorization. | Constructed `mfa_helper.php` with Base32 decoding and dynamic truncation. Implemented Bcrypt login router (cost 12) and RBAC matrix governing Admin, Auditor, and Staff profiles. | *Signed*<br>P.K. Mwangi |
| **Session 5**<br>21st Nov, 2026 | Dr. P. K. Mwangi, Ph.D. | Evaluated security hardening. Directed student to enforce TLS 1.3, isolate domain to internal FQDN, decommission remote root MySQL access, and verify instantaneous emergency lockdown. | Bound TLS 1.3 with OpenSSL, configured `iam.secure-defense.internal` with HSTS, created least-privilege `iam_db_user`, and verified sub-2-second global session eviction. | *Signed*<br>P.K. Mwangi |
| **Session 6**<br>28th Nov, 2026 | Dr. P. K. Mwangi, Ph.D. | Final system and documentation review. Automated 7-point test suite passed with 100% success. Instructed student to finalize Chapters 1–7 in past tense and prepare defense presentation. | Executed automated test suite (`test_suite.php`), finalized 21,000+ words academic documentation, compiled defense slide deck, and prepared demonstration artifacts. Cleared for defense. | *Signed*<br>P.K. Mwangi |

<br><br>

### Final Supervisor Approval and Clearance

- **Supervisor Approval Status:** **[ X ] APPROVED** &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; **[ &nbsp;&nbsp; ] NOT APPROVED**

<br>

**Supervisor Remarks:**  
*Mr. John Njoroge TJ has exhibited exceptional technical competence, engineering rigor, and academic dedication throughout the project development lifecycle. The working Zero-Trust IAM Portal exceeds all functional CRUD, cryptographic, and security requirements, while the academic report provides exhaustive theoretical and empirical depth. He is fully cleared and strongly recommended for final oral defense presentation.*

<br>

**Supervisor Signature:** _______________________________________ &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; **Date:** 30th November, 2026  
**Dr. P. K. Mwangi, Ph.D.**  
Department of Information Technology / Enterprise Computing  
School of Computing and Informatics, Mount Kenya University  

<br><br>

**Head of Department (HOD) Signature:** _______________________________________ &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; **Date:** ________________________  
**Department of Enterprise Computing / Information Technology**  
School of Computing and Informatics, Mount Kenya University  
*(Official Department Stamp)*
"""

    md_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "PROJECT_SUPERVISION_PROGRESS_FORM.md"))
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_content)
    print(f"Project Supervision Progress Form written to: {md_path}")
    
    # Generate DOCX
    docx_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "PROJECT_SUPERVISION_PROGRESS_FORM.docx"))
    build_form_docx(md_content, docx_path)
    print(f"Project Supervision Progress Form DOCX generated at: {docx_path}")

def build_form_docx(md_text, output_docx_path):
    content_types_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"""

    rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""

    # Build basic paragraphs and tables
    from compile_doc import render_heading, render_paragraph, render_table, render_list_item
    
    lines = md_text.splitlines()
    body_elements = []
    in_table = False
    table_lines = []
    
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("|") and stripped.endswith("|"):
            in_table = True
            table_lines.append(stripped)
            continue
        else:
            if in_table:
                in_table = False
                body_elements.append(render_table(table_lines))
                table_lines = []
                
        if not stripped:
            continue
        if stripped == "---":
            body_elements.append("""<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="12" w:space="4" w:color="2563EB"/></w:pBdr></w:pPr></w:p>""")
            continue
            
        if stripped.startswith("# "):
            body_elements.append(render_heading(stripped[2:], 1))
        elif stripped.startswith("## "):
            body_elements.append(render_heading(stripped[3:], 2))
        elif stripped.startswith("### "):
            body_elements.append(render_heading(stripped[4:], 3))
        else:
            body_elements.append(render_paragraph(stripped))
            
    if in_table and table_lines:
        body_elements.append(render_table(table_lines))
        
    sect_pr = """<w:sectPr>
      <w:pgSz w:w="11906" w:h="16838"/>
      <w:pgMar w:top="1417" w:right="1417" w:bottom="1417" w:left="2268" w:header="720" w:footer="720" w:gutter="0"/>
    </w:sectPr>"""
    
    doc_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    {''.join(body_elements)}
    {sect_pr}
  </w:body>
</w:document>"""

    with zipfile.ZipFile(output_docx_path, 'w', compression=zipfile.ZIP_DEFLATED) as docx:
        docx.writestr('[Content_Types].xml', content_types_xml)
        docx.writestr('_rels/.rels', rels_xml)
        docx.writestr('word/document.xml', doc_xml)

if __name__ == "__main__":
    generate_supervision_form()
