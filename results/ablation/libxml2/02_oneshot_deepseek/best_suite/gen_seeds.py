#!/usr/bin/env python3
"""Generate diverse seed corpus for libxml2 xmlreader fuzz harness.

Writes 20-35 seed files into out_dir (sys.argv[1]).
Each seed is either:
  - raw XML (starts with '<' or UTF-8 BOM), or
  - 4-byte control header + XML payload.
"""
import os
import sys
import struct

OUT_DIR = sys.argv[1] if len(sys.argv) > 1 else "seeds"
os.makedirs(OUT_DIR, exist_ok=True)

# Control header: (opt_sel, path_sel, attr_sel, misc_sel)
def hdr(opt, path, attr, misc):
    return struct.pack("BBBB", opt & 0xFF, path & 0xFF, attr & 0xFF, misc & 0xFF)

# Raw XML documents (no control header).
RAW_DOCS = [
    b'<?xml version="1.0"?><root><child a="1" b="2">text</child></root>',
    b'<?xml version="1.0" encoding="UTF-8"?>\n<doc xmlns="urn:x" xmlns:p="urn:p">'
    b'<p:elem p:attr="v">hello</p:elem></doc>',
    b'<a><b><c><d>deep</d></c></b></a>',
    b'<root><!-- comment --><![CDATA[cdata text]]><?pi data?></root>',
    b'<root attr1="v1" attr2="v2" attr3="v3" attr4="v4"/>',
    b'<root xmlns:x="http://example.com/x"><x:item x:id="1"/></root>',
    b'<root xml:lang="en" xml:space="preserve">text</root>',
    b'<root><empty/><selfclose a="b"/></root>',
    b'<root>text &amp; more &lt; entities</root>',
    b'<root><a>1</a><a>2</a><a>3</a></root>',
    b'<root>\n  <item id="1">one</item>\n  <item id="2">two</item>\n</root>',
    b'<root><nested><inner attr="x">y</inner></nested></root>',
    b'<root xmlns="urn:default"><child/></root>',
    b'<root><![CDATA[<not-xml>]]></root>',
    b'<root a="1" b="2" c="3" d="4" e="5" f="6"/>',
    b'<root><p:x xmlns:p="urn:p" p:a="1"/></root>',
    b'<root><a/><b/><c/></root>',
    b'<root>mixed <b>bold</b> text</root>',
    b'<root><item attr="value with spaces"/></root>',
    b'<root><x:y xmlns:x="urn:x">z</x:y></root>',
]

# Malformed / edge-case documents.
MALFORMED_DOCS = [
    b'<root><unclosed>',
    b'<root attr="unterminated>',
    b'<root><a></b></root>',
    b'<root>&undefined;</root>',
    b'<root><![CDATA[unterminated',
    b'<root><!-- unterminated comment',
    b'<root><a b="1" b="2"/></root>',
    b'<root xmlns:a="urn:a" xmlns:a="urn:b"/>',
    b'<root><a><b><c></a></root>',
    b'<?xml version="1.0"?><root><child/></root>trailing',
    b'<root><a x="1" y="2" z="3" w="4" v="5" u="6" t="7"/></root>',
    b'<root><a>text<b>more</b>tail</a></root>',
    b'<root><a xmlns="urn:1"><b xmlns="urn:2"/></a></root>',
    b'<root><a><b><c><d><e>deep</e></d></c></b></a></root>',
    b'<root><a attr="&amp;&lt;&gt;&quot;&apos;"/></root>',
]

# Control-header variants exercising different API paths.
CONTROL_VARIANTS = [
    # (opt, path, attr, misc, payload)
    (0x00, 0xFF, 0xFF, 0x00, b'<root a="1" b="2"><child>text</child></root>'),
    (0x01, 0xFF, 0xFF, 0x00, b'<root a="1"><child>text</child></root>'),
    (0x02, 0xFF, 0xFF, 0x00, b'<root a="1"><child>text</child></root>'),
    (0x04, 0xFF, 0xFF, 0x00, b'<root a="1"><child>text</child></root>'),
    (0x10, 0xFF, 0xFF, 0x00, b'<root>\n  <a>1</a>\n  <b>2</b>\n</root>'),
    (0x20, 0xFF, 0xFF, 0x00, b'<root xmlns:x="urn:x"><x:a x:b="1"/></root>'),
    (0x40, 0xFF, 0xFF, 0x00, b'<root><![CDATA[cdata]]></root>'),
    (0x80, 0xFF, 0xFF, 0x00, b'<root><a><b>c</b></a></root>'),
    (0x00, 0x01, 0x00, 0x00, b'<root a="1" b="2"/>'),
    (0x00, 0x02, 0xFF, 0x00, b'<root a="1" b="2" c="3"/>'),
    (0x00, 0x04, 0x00, 0x00, b'<root a="1" b="2"/>'),
    (0x00, 0x08, 0xFF, 0x00, b'<root a="1"><child>text</child></root>'),
    (0x00, 0x10, 0x00, 0x00, b'<root><child a="1">text</child></root>'),
    (0x00, 0x20, 0x00, 0x00, b'<root><child a="1">text</child></root>'),
    (0x00, 0x40, 0x00, 0x00, b'<root><child a="1">text</child></root>'),
    (0x00, 0x80, 0x00, 0x01, b'<root><a>1</a><b>2</b></root>'),
    (0x00, 0x80, 0x00, 0x02, b'<root><a>1</a><b>2</b></root>'),
    (0x00, 0xFF, 0xFF, 0x01, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x02, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x03, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x04, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x08, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x10, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x20, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x24, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x28, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x2C, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x30, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x3C, b'<root a="1">text</root>'),
    (0x00, 0xFF, 0xFF, 0x00, b'<root xmlns="urn:d" xmlns:p="urn:p"><p:a p:b="1"/></root>'),
    (0x00, 0xFF, 0xFF, 0x00, b'<root xml:lang="en" xml:space="preserve">t</root>'),
    (0x00, 0xFF, 0xFF, 0x00, b'<root><a><b><c><d>deep</d></c></b></a></root>'),
    (0x00, 0xFF, 0xFF, 0x00, b'<root><a x="1" y="2" z="3" w="4" v="5"/></root>'),
    (0x00, 0xFF, 0xFF, 0x00, b'<root><a>text<b>more</b>tail</a></root>'),
    (0x00, 0xFF, 0xFF, 0x00, b'<root><a xmlns="urn:1"><b xmlns="urn:2"/></a></root>'),
]

def write_seed(name, content):
    if len(content) > 4096:
        content = content[:4096]
    path = os.path.join(OUT_DIR, name)
    with open(path, "wb") as f:
        f.write(content)

count = 0

# Raw XML seeds.
for i, doc in enumerate(RAW_DOCS):
    write_seed(f"raw_{i:02d}.xml", doc)
    count += 1

# Malformed seeds.
for i, doc in enumerate(MALFORMED_DOCS):
    write_seed(f"mal_{i:02d}.xml", doc)
    count += 1

# Control-header seeds.
for i, (opt, path, attr, misc, payload) in enumerate(CONTROL_VARIANTS):
    write_seed(f"ctl_{i:02d}.bin", hdr(opt, path, attr, misc) + payload)
    count += 1

# Ensure we have at least 20 and at most 35 seeds.
# Trim if too many.
files = sorted(os.listdir(OUT_DIR))
if len(files) > 35:
    for f in files[35:]:
        os.remove(os.path.join(OUT_DIR, f))
    count = 35

print(f"Generated {count} seeds in {OUT_DIR}")
