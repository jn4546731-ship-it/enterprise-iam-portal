# -*- coding: utf-8 -*-
"""
Full Document Compiler (Markdown & DOCX)
Mount Kenya University BBIT Final Project Documentation
Candidate: John Njoroge TJ | BBIT/2022/49281
"""

import os
import re
import sys
import zipfile
import xml.sax.saxutils as saxutils

# Import modular section generators
from gen_prelim import get_preliminary_markdown
from gen_ch1 import get_chapter_1_markdown
from gen_ch2 import get_chapter_2_markdown
from gen_ch3 import get_chapter_3_markdown
from gen_ch4 import get_chapter_4_markdown
from gen_ch5 import get_chapter_5_markdown
from gen_ch6 import get_chapter_6_markdown
from gen_ch7 import get_chapter_7_markdown
from gen_ref_app import get_references_and_appendices_markdown

def compile_all():
    print("Compiling full project documentation...")
    
    sections = [
        get_preliminary_markdown(),
        get_chapter_1_markdown(),
        get_chapter_2_markdown(),
        get_chapter_3_markdown(),
        get_chapter_4_markdown(),
        get_chapter_5_markdown(),
        get_chapter_6_markdown(),
        get_chapter_7_markdown(),
        get_references_and_appendices_markdown()
    ]
    
    full_markdown = "\n\n".join(sections)
    
    # Write FINAL_PROJECT_DOCUMENTATION.md in workspace root
    md_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "FINAL_PROJECT_DOCUMENTATION.md"))
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(full_markdown)
    
    word_count = len(re.findall(r'\b\w+\b', full_markdown))
    print(f"Markdown documentation successfully written to: {md_path}")
    print(f"Total word count: {word_count:,} words")
    
    # Generate DOCX
    docx_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "FINAL_PROJECT_DOCUMENTATION.docx"))
    build_docx(full_markdown, docx_path)
    print(f"Official MKU DOCX successfully generated at: {docx_path}")

def build_docx(markdown_text, output_docx_path):
    """
    Constructs a standards-compliant Microsoft Word (.docx) file from markdown text
    strictly applying Mount Kenya University formatting guidelines:
    - Times New Roman font exclusively
    - 4.0 cm left margin, 2.5 cm top, right, bottom margins
    - 1.5 line spacing for body text
    - Centered 14pt bold chapter headings
    - Formatted tables and callout boxes
    """
    print("Building OpenXML DOCX document adhering to MKU formatting specifications...")
    
    # OpenXML boilerplate
    content_types_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>"""

    rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""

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

    # Parse markdown into OpenXML elements
    lines = markdown_text.splitlines()
    body_elements = []
    
    in_code_block = False
    code_lines = []
    in_table = False
    table_lines = []
    
    for line in lines:
        stripped = line.strip()
        
        # Code blocks
        if stripped.startswith("```"):
            if in_code_block:
                in_code_block = False
                body_elements.append(render_code_block(code_lines))
                code_lines = []
            else:
                in_code_block = True
                code_lines = []
            continue
        
        if in_code_block:
            code_lines.append(line)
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
                
        # Page break markers
        if "page-break-after" in stripped or stripped == "---":
            body_elements.append("""<w:p><w:r><w:br w:type="page"/></w:r></w:p>""")
            continue
            
        # Empty lines
        if not stripped:
            continue
            
        # Headings
        if stripped.startswith("# "):
            title = stripped[2:].strip()
            body_elements.append(render_heading(title, level=1))
        elif stripped.startswith("## "):
            title = stripped[3:].strip()
            body_elements.append(render_heading(title, level=2))
        elif stripped.startswith("### "):
            title = stripped[4:].strip()
            body_elements.append(render_heading(title, level=3))
        elif stripped.startswith("#### "):
            title = stripped[5:].strip()
            body_elements.append(render_heading(title, level=4))
        # Bullet list items
        elif stripped.startswith("- ") or stripped.startswith("* "):
            item_text = stripped[2:].strip()
            body_elements.append(render_list_item(item_text))
        # Numbered list items
        elif re.match(r'^\d+\.\s+', stripped):
            item_text = re.sub(r'^\d+\.\s+', '', stripped)
            body_elements.append(render_list_item(item_text, is_numbered=True))
        # Standard paragraph
        else:
            body_elements.append(render_paragraph(stripped))
            
    if in_table and table_lines:
        body_elements.append(render_table(table_lines))

    # Section properties (Margins: 4.0cm left = 2268 dxa, 2.5cm top/right/bottom = 1417 dxa)
    sect_pr = """<w:sectPr>
      <w:pgSz w:w="11906" w:h="16838"/>
      <w:pgMar w:top="1417" w:right="1417" w:bottom="1417" w:left="2268" w:header="720" w:footer="720" w:gutter="0"/>
      <w:cols w:space="720"/>
    </w:sectPr>"""
    
    document_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    {''.join(body_elements)}
    {sect_pr}
  </w:body>
</w:document>"""

    with zipfile.ZipFile(output_docx_path, 'w', compression=zipfile.ZIP_DEFLATED) as docx:
        docx.writestr('[Content_Types].xml', content_types_xml)
        docx.writestr('_rels/.rels', rels_xml)
        docx.writestr('word/styles.xml', styles_xml)
        docx.writestr('word/document.xml', document_xml)

def escape(text):
    return saxutils.escape(text)

def render_heading(text, level=1):
    escaped_text = escape(text)
    if level == 1:
        # Chapter / Major title: 14pt bold, uppercase, centered
        return f"""<w:p>
          <w:pPr>
            <w:jc w:val="center"/>
            <w:spacing w:before="360" w:after="240" w:line="360" w:lineRule="auto"/>
          </w:pPr>
          <w:r>
            <w:rPr>
              <w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/>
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
              <w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/>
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
              <w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/>
              <w:b/>
              <w:sz w:val="24"/>
              <w:szCs w:val="24"/>
            </w:rPr>
            <w:t>{escaped_text}</w:t>
          </w:r>
        </w:p>"""

def render_paragraph(text):
    # Process markdown bold/italic tags
    runs = parse_markdown_runs(text)
    return f"""<w:p>
      <w:pPr>
        <w:jc w:val="both"/>
        <w:spacing w:line="360" w:lineRule="auto" w:after="140"/>
      </w:pPr>
      {''.join(runs)}
    </w:p>"""

def render_list_item(text, is_numbered=False):
    runs = parse_markdown_runs(text)
    bullet_symbol = "•  " if not is_numbered else ""
    return f"""<w:p>
      <w:pPr>
        <w:ind w:left="720" w:hanging="360"/>
        <w:spacing w:line="360" w:lineRule="auto" w:after="100"/>
      </w:pPr>
      <w:r>
        <w:rPr><w:b/></w:rPr>
        <w:t>{escape(bullet_symbol)}</w:t>
      </w:r>
      {''.join(runs)}
    </w:p>"""

def render_code_block(lines):
    escaped_lines = [escape(l) for l in lines]
    text_content = "&#10;".join(escaped_lines)
    return f"""<w:p>
      <w:pPr>
        <w:pBdr>
          <w:top w:val="single" w:sz="6" w:space="4" w:color="D1D5DB"/>
          <w:bottom w:val="single" w:sz="6" w:space="4" w:color="D1D5DB"/>
          <w:left w:val="single" w:sz="24" w:space="8" w:color="2563EB"/>
          <w:right w:val="single" w:sz="6" w:space="4" w:color="D1D5DB"/>
        </w:pBdr>
        <w:shd w:val="clear" w:color="auto" w:fill="F9FAFB"/>
        <w:ind w:left="360" w:right="360"/>
        <w:spacing w:line="240" w:lineRule="auto" w:before="120" w:after="120"/>
      </w:pPr>
      <w:r>
        <w:rPr>
          <w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/>
          <w:sz w:val="19"/>
          <w:szCs w:val="19"/>
          <w:color w:val="1E293B"/>
        </w:rPr>
        <w:t xml:space="preserve">{text_content}</w:t>
      </w:r>
    </w:p>"""

def render_table(table_lines):
    if len(table_lines) < 2:
        return ""
    
    rows = []
    # Header row
    headers = [c.strip() for c in table_lines[0].split("|")[1:-1]]
    
    header_cells = []
    for h in headers:
        header_cells.append(f"""<w:tc>
          <w:tcPr>
            <w:shd w:val="clear" w:color="auto" w:fill="E2E8F0"/>
            <w:tcMar>
              <w:top w:w="120" w:type="dxa"/>
              <w:left w:w="160" w:type="dxa"/>
              <w:bottom w:w="120" w:type="dxa"/>
              <w:right w:w="160" w:type="dxa"/>
            </w:tcMar>
          </w:tcPr>
          <w:p>
            <w:pPr><w:spacing w:line="240" w:lineRule="auto"/><w:jc w:val="center"/></w:pPr>
            <w:r><w:rPr><w:b/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr><w:t>{escape(h)}</w:t></w:r>
          </w:p>
        </w:tc>""")
    rows.append(f"<w:tr>{''.join(header_cells)}</w:tr>")
    
    # Data rows (skip line 1 which is separator |---|---|)
    for line in table_lines[2:]:
        cols = [c.strip() for c in line.split("|")[1:-1]]
        if not any(cols):
            continue
        data_cells = []
        for c in cols:
            data_cells.append(f"""<w:tc>
              <w:tcPr>
                <w:tcMar>
                  <w:top w:w="100" w:type="dxa"/>
                  <w:left w:w="140" w:type="dxa"/>
                  <w:bottom w:w="100" w:type="dxa"/>
                  <w:right w:w="140" w:type="dxa"/>
                </w:tcMar>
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

def parse_markdown_runs(text):
    """Parses inline bold (**text**), italics (*text*), and code (`code`) into OpenXML w:r runs."""
    # Simplified parser: handle bold and regular text
    parts = re.split(r'(\*\*.*?\*\*|\*.*?\*|`.*?`)', text)
    runs = []
    for part in parts:
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) >= 4:
            inner = escape(part[2:-2])
            runs.append(f"""<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">{inner}</w:t></w:r>""")
        elif part.startswith("*") and part.endswith("*") and len(part) >= 2:
            inner = escape(part[1:-1])
            runs.append(f"""<w:r><w:rPr><w:i/></w:rPr><w:t xml:space="preserve">{inner}</w:t></w:r>""")
        elif part.startswith("`") and part.endswith("`") and len(part) >= 2:
            inner = escape(part[1:-1])
            runs.append(f"""<w:r><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/><w:sz w:val="20"/><w:szCs w:val="20"/><w:color w:val="B91C1C"/></w:rPr><w:t xml:space="preserve">{inner}</w:t></w:r>""")
        else:
            runs.append(f"""<w:r><w:t xml:space="preserve">{escape(part)}</w:t></w:r>""")
    return runs

if __name__ == "__main__":
    compile_all()
