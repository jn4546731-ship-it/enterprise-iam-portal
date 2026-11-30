# -*- coding: utf-8 -*-
"""
Final Academic Documentation Compiler with Embedded Image Figures
Mount Kenya University - School of Computing and Informatics
Candidate: Gachanja John Njoroge (BIT202474648)
Supervisor: Lecturer Ndinda
"""

import os
import re
import zipfile
import xml.sax.saxutils as saxutils
from PIL import Image

WORKSPACE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FIGURES_DIR = os.path.join(WORKSPACE_DIR, "figures")

DIAGRAM_MAP = {
    "Figure 2.1": ("figure_2_1.png", "Figure 2.1: Conceptual Framework of the Zero-Trust IAM System"),
    "Figure 4.1": ("figure_4_1.png", "Figure 4.1: System Flowchart of Legacy Authentication Workflow"),
    "Figure 4.2": ("figure_4_2.png", "Figure 4.2: Complete System Use Case Diagram"),
    "Figure 4.3": ("figure_4_3.png", "Figure 4.3: Context Diagram (DFD Level 0)"),
    "Figure 4.4": ("figure_4_4.png", "Figure 4.4: Detailed Data Flow Diagram (DFD Level 1)"),
    "Figure 4.5": ("figure_4_5.png", "Figure 4.5: Activity Diagram for Zero-Trust Authentication and MFA Intercept"),
    "Figure 4.6": ("figure_4_6.png", "Figure 4.6: Sequence Diagram for Emergency Lockdown and Session Eviction"),
    "Figure 5.1": ("figure_5_1.png", "Figure 5.1: Multi-Layered Zero-Trust Defense-in-Depth Architecture"),
    "Figure 5.2": ("figure_5_2.png", "Figure 5.2: Entity-Relationship Diagram (ERD) in Third Normal Form (3NF)"),
    "Figure 5.3": ("figure_5_3.png", "Figure 5.3: Primary Authentication Portal Interface Layout"),
    "Figure 5.4": ("figure_5_4.png", "Figure 5.4: Out-of-Band TOTP Verification Interface Layout"),
    "Figure 5.5": ("figure_5_5.png", "Figure 5.5: Enterprise IAM Security Operations Dashboard Layout"),
    "Figure 6.1": ("figure_6_1.png", "Figure 6.1: Architectural Integration of Core Application Subsystems"),
    "Figure A.1": ("figure_a_1.png", "Figure A.1: Starnet Technologies Organizational and IT Governance Hierarchy"),
    "Figure B.1": ("figure_b_1.png", "Figure B.1: Project Activity Network Diagram Showing Critical Path"),
}

def escape(text):
    return saxutils.escape(text)

def get_full_document_text():
    # Read the text provided by the user
    text_path = os.path.join(os.path.dirname(__file__), "mku_final_text.txt")
    with open(text_path, "r", encoding="utf-8") as f:
        return f.read()

def build_markdown_with_images(raw_text):
    md_text = raw_text
    for key, (filename, caption) in DIAGRAM_MAP.items():
        pattern = rf'\|\s*\[INSERT DIAGRAM HERE:\s*{re.escape(key)}[^\]]*\]\s*\|'
        replacement = f"\n\n![{caption}](figures/{filename})\n\n*{caption}*\n\n"
        md_text = re.sub(pattern, replacement, md_text, flags=re.IGNORECASE)
    return md_text

def build_docx_with_embedded_images(raw_text, output_path):
    print("Building OpenXML DOCX with all 15 embedded diagram figures...")
    
    # 1. Content types
    content_types_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>"""

    # 2. Package rels
    rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""

    # 3. Styles (Times New Roman, 1.5 line spacing, 12pt body)
    styles_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:docDefaults>
    <w:rPrDefault>
      <w:rPr>
        <w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/>
        <w:sz w:val="24"/>
        <w:szCs w:val="24"/>
        <w:color w:val="111827"/>
      </w:rPr>
    </w:rPrDefault>
    <w:pPrDefault>
      <w:pPr>
        <w:spacing w:line="360" w:lineRule="auto" w:after="160"/>
      </w:pPr>
    </w:pPrDefault>
  </w:docDefaults>
</w:styles>"""

    # Document relationships (for images)
    doc_relationships = []
    image_files_to_pack = {} # rel_id -> (filename, full_path)
    
    rel_counter = 10
    diagram_rel_map = {}
    for key, (fname, caption) in DIAGRAM_MAP.items():
        rel_id = f"rId_fig_{rel_counter}"
        rel_counter += 1
        diagram_rel_map[key] = (rel_id, fname, caption)
        doc_relationships.append(f"""  <Relationship Id="{rel_id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/{fname}"/>""")
        img_path = os.path.join(FIGURES_DIR, fname)
        image_files_to_pack[fname] = img_path

    doc_rels_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
{''.join(doc_relationships)}
</Relationships>"""

    # Process text into OpenXML body
    lines = raw_text.splitlines()
    body_elements = []
    
    in_table = False
    table_lines = []
    
    for line in lines:
        stripped = line.strip()
        
        # Check if line is a diagram placeholder
        diag_match = None
        for key in DIAGRAM_MAP.keys():
            if f"[INSERT DIAGRAM HERE: {key}" in stripped or f"[INSERT DIAGRAM HERE:{key}" in stripped:
                diag_match = key
                break
                
        if diag_match:
            if in_table:
                in_table = False
                body_elements.append(render_table(table_lines))
                table_lines = []
            rel_id, fname, caption = diagram_rel_map[diag_match]
            body_elements.append(render_embedded_image(rel_id, fname, caption))
            continue
            
        # Tables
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
            
        # Headings & Chapters
        if stripped.startswith("CHAPTER ") or stripped.startswith("MOUNT KENYA UNIVERSITY") or stripped.startswith("DECLARATION") or stripped.startswith("DEDICATION") or stripped.startswith("ACKNOWLEDGEMENTS") or stripped.startswith("ABSTRACT") or stripped.startswith("TABLE OF CONTENTS") or stripped.startswith("LIST OF TABLES") or stripped.startswith("LIST OF FIGURES") or stripped.startswith("LIST OF ABBREVIATIONS") or stripped.startswith("REFERENCES") or stripped.startswith("APPENDICES"):
            body_elements.append(render_heading(stripped, level=1))
        elif re.match(r'^\d+\.\d+\s+', stripped) or stripped.startswith("Appendix "):
            body_elements.append(render_heading(stripped, level=2))
        elif re.match(r'^\d+\.\d+\.\d+\s+', stripped) or stripped.startswith("Table ") or stripped.startswith("Figure "):
            body_elements.append(render_heading(stripped, level=3))
        # Bullet list items
        elif stripped.startswith("- ") or stripped.startswith("* ") or re.match(r'^\d+\.\s+', stripped):
            body_elements.append(render_list_item(stripped))
        else:
            body_elements.append(render_paragraph(stripped))
            
    if in_table and table_lines:
        body_elements.append(render_table(table_lines))

    # Margin specs: 4.0cm left (2268 dxa), 2.5cm top/right/bottom (1417 dxa)
    sect_pr = """<w:sectPr>
      <w:pgSz w:w="11906" w:h="16838"/>
      <w:pgMar w:top="1417" w:right="1417" w:bottom="1417" w:left="2268" w:header="720" w:footer="720" w:gutter="0"/>
      <w:cols w:space="720"/>
    </w:sectPr>"""

    doc_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
            xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
            xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"
            xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body>
    {''.join(body_elements)}
    {sect_pr}
  </w:body>
</w:document>"""

    with zipfile.ZipFile(output_path, 'w', compression=zipfile.ZIP_DEFLATED) as docx:
        docx.writestr('[Content_Types].xml', content_types_xml)
        docx.writestr('_rels/.rels', rels_xml)
        docx.writestr('word/_rels/document.xml.rels', doc_rels_xml)
        docx.writestr('word/styles.xml', styles_xml)
        docx.writestr('word/document.xml', doc_xml)
        
        # Pack images
        for fname, fpath in image_files_to_pack.items():
            if os.path.exists(fpath):
                with open(fpath, 'rb') as img_f:
                    docx.writestr(f"word/media/{fname}", img_f.read())
            else:
                print("Warning: Figure file not found:", fpath)

def render_embedded_image(rel_id, fname, caption):
    # Calculate scaled dimensions in EMUs (1 inch = 914400 EMUs)
    # Target width = 5.6 inches = 5,120,640 EMUs
    target_width_emu = 5120640
    img_path = os.path.join(FIGURES_DIR, fname)
    if os.path.exists(img_path):
        with Image.open(img_path) as im:
            w, h = im.size
            aspect = h / float(w)
            target_height_emu = int(target_width_emu * aspect)
    else:
        target_height_emu = 2880000

    escaped_cap = escape(caption)
    return f"""<w:p>
      <w:pPr>
        <w:jc w:val="center"/>
        <w:spacing w:before="240" w:after="120" w:line="240" w:lineRule="auto"/>
      </w:pPr>
      <w:r>
        <w:drawing>
          <wp:inline distT="0" distB="0" distL="0" distR="0">
            <wp:extent cx="{target_width_emu}" cy="{target_height_emu}"/>
            <wp:docPr id="{rel_id.replace('rId_', '')}" name="{fname}"/>
            <a:graphic>
              <a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
                <pic:pic>
                  <pic:nvPicPr>
                    <pic:cNvPr id="0" name="{fname}"/>
                    <pic:cNvPicPr/>
                  </pic:nvPicPr>
                  <pic:blipFill>
                    <a:blip r:embed="{rel_id}"/>
                    <a:stretch><a:fillRect/></a:stretch>
                  </pic:blipFill>
                  <pic:spPr>
                    <a:xfrm>
                      <a:off x="0" y="0"/>
                      <a:ext cx="{target_width_emu}" cy="{target_height_emu}"/>
                    </a:xfrm>
                    <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
                  </pic:spPr>
                </pic:pic>
              </a:graphicData>
            </a:graphic>
          </wp:inline>
        </w:drawing>
      </w:r>
    </w:p>
    <w:p>
      <w:pPr>
        <w:jc w:val="center"/>
        <w:spacing w:before="60" w:after="240" w:line="240" w:lineRule="auto"/>
      </w:pPr>
      <w:r>
        <w:rPr>
          <w:i/>
          <w:b/>
          <w:sz w:val="20"/>
          <w:szCs w:val="20"/>
          <w:color w:val="334155"/>
        </w:rPr>
        <w:t>{escaped_cap}</w:t>
      </w:r>
    </w:p>"""

def render_heading(text, level=1):
    escaped_text = escape(text)
    if level == 1:
        return f"""<w:p>
          <w:pPr>
            <w:jc w:val="center"/>
            <w:spacing w:before="360" w:after="240" w:line="360" w:lineRule="auto"/>
          </w:pPr>
          <w:r>
            <w:rPr>
              <w:b/>
              <w:sz w:val="28"/>
              <w:szCs w:val="28"/>
            </w:rPr>
            <w:t>{escaped_text}</w:t>
          </w:r>
        </w:p>"""
    elif level == 2:
        return f"""<w:p>
          <w:pPr>
            <w:spacing w:before="240" w:after="160" w:line="360" w:lineRule="auto"/>
          </w:pPr>
          <w:r>
            <w:rPr>
              <w:b/>
              <w:sz w:val="26"/>
              <w:szCs w:val="26"/>
            </w:rPr>
            <w:t>{escaped_text}</w:t>
          </w:r>
        </w:p>"""
    else:
        return f"""<w:p>
          <w:pPr>
            <w:spacing w:before="180" w:after="120" w:line="360" w:lineRule="auto"/>
          </w:pPr>
          <w:r>
            <w:rPr>
              <w:b/>
              <w:sz w:val="24"/>
              <w:szCs w:val="24"/>
            </w:rPr>
            <w:t>{escaped_text}</w:t>
          </w:r>
        </w:p>"""

def render_paragraph(text):
    escaped_text = escape(text)
    return f"""<w:p>
      <w:pPr>
        <w:jc w:val="both"/>
        <w:spacing w:line="360" w:lineRule="auto" w:after="140"/>
      </w:pPr>
      <w:r>
        <w:t xml:space="preserve">{escaped_text}</w:t>
      </w:r>
    </w:p>"""

def render_list_item(text):
    escaped_text = escape(text)
    return f"""<w:p>
      <w:pPr>
        <w:ind w:left="720" w:hanging="360"/>
        <w:spacing w:line="360" w:lineRule="auto" w:after="100"/>
      </w:pPr>
      <w:r>
        <w:t xml:space="preserve">{escaped_text}</w:t>
      </w:r>
    </w:p>"""

def render_table(table_lines):
    if len(table_lines) < 2:
        return ""
    headers = [c.strip() for c in table_lines[0].split("|")[1:-1]]
    header_cells = []
    for h in headers:
        header_cells.append(f"""<w:tc>
          <w:tcPr>
            <w:shd w:val="clear" w:color="auto" w:fill="E2E8F0"/>
            <w:tcMar><w:top w:w="120" w:type="dxa"/><w:left w:w="160" w:type="dxa"/><w:bottom w:w="120" w:type="dxa"/><w:right w:w="160" w:type="dxa"/></w:tcMar>
          </w:tcPr>
          <w:p>
            <w:pPr><w:spacing w:line="240" w:lineRule="auto"/><w:jc w:val="center"/></w:pPr>
            <w:r><w:rPr><w:b/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr><w:t>{escape(h)}</w:t></w:r>
          </w:p>
        </w:tc>""")
    rows = [f"<w:tr>{''.join(header_cells)}</w:tr>"]
    
    start_row = 1
    if len(table_lines) > 1 and "---" in table_lines[1]:
        start_row = 2
        
    for line in table_lines[start_row:]:
        cols = [c.strip() for c in line.split("|")[1:-1]]
        if not any(cols):
            continue
        data_cells = []
        for c in cols:
            data_cells.append(f"""<w:tc>
              <w:tcPr>
                <w:tcMar><w:top w:w="100" w:type="dxa"/><w:left w:w="140" w:type="dxa"/><w:bottom w:w="100" w:type="dxa"/><w:right w:w="140" w:type="dxa"/></w:tcMar>
              </w:tcPr>
              <w:p>
                <w:pPr><w:spacing w:line="240" w:lineRule="auto"/></w:pPr>
                <w:r><w:rPr><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr><w:t>{escape(c)}</w:t></w:r>
              </w:p>
            </w:tc>""")
        rows.append(f"<w:tr>{''.join(data_cells)}</w:tr>")
        
    return f"""<w:tbl>
      <w:tblPr>
        <w:tblW w:w="0" w:type="auto"/>
        <w:tblBorders>
          <w:top w:val="single" w:sz="4" w:space="0" w:color="94A3B8"/>
          <w:left w:val="single" w:sz="4" w:space="0" w:color="94A3B8"/>
          <w:bottom w:val="single" w:sz="4" w:space="0" w:color="94A3B8"/>
          <w:right w:val="single" w:sz="4" w:space="0" w:color="94A3B8"/>
          <w:insideH w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>
          <w:insideV w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>
        </w:tblBorders>
      </w:tblPr>
      {''.join(rows)}
    </w:tbl><w:p><w:pPr><w:spacing w:line="240" w:lineRule="auto" w:after="160"/></w:pPr></w:p>"""

def compile_all():
    raw_text = get_full_document_text()
    
    # 1. Output Markdown with Images
    md_output = build_markdown_with_images(raw_text)
    md_path = os.path.join(WORKSPACE_DIR, "FINAL_PROJECT_DOCUMENTATION.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_output)
    print("Markdown documentation written to:", md_path)
    
    # 2. Output DOCX with Embedded Images
    docx_path = os.path.join(WORKSPACE_DIR, "FINAL_PROJECT_DOCUMENTATION.docx")
    build_docx_with_embedded_images(raw_text, docx_path)
    print("Official DOCX with all 15 embedded figures written to:", docx_path)

if __name__ == "__main__":
    compile_all()
