```c
#include <libxml/xmlreader.h>
#include <libxml/parser.h>
#include <libxml/xmlmemory.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * Multi-path libxml2 xmlreader.c fuzz harness.
 *
 * Input layout (dual-compatible):
 *   - If the first byte is '<' (0x3C) or the buffer starts with a UTF-8 BOM,
 *     the whole buffer is treated as a raw XML document (no control header).
 *   - Otherwise the first 4 bytes are control flags:
 *       ctrl[0] : option bitmask selector
 *       ctrl[1] : API-path selector
 *       ctrl[2] : attribute/cursor selector
 *       ctrl[3] : misc selector (encoding, prop, etc.)
 *     and the remaining bytes (data+4 .. size-4) are the XML payload.
 *
 * All non-const xmlChar* returns are freed with xmlFree().
 * Const returns are never freed.
 * xmlTextReaderExpand() / CurrentNode() / Preserve() nodes are borrowed.
 * xmlTextReaderGetRemainder() is NOT combined with ReadAttributeValue()+Close().
 */

static int is_raw_xml(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    if (data[0] == '<') return 1;
    /* UTF-8 BOM */
    if (size >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF)
        return 1;
    return 0;
}

static int build_options(uint8_t sel) {
    int opts = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    if (sel & 0x01) opts |= XML_PARSE_RECOVER;
    if (sel & 0x02) opts |= XML_PARSE_NOENT;
    if (sel & 0x04) opts |= XML_PARSE_DTDLOAD;
    if (sel & 0x08) opts |= XML_PARSE_DTDATTR;
    if (sel & 0x10) opts |= XML_PARSE_NOBLANKS;
    if (sel & 0x20) opts |= XML_PARSE_NSCLEAN;
    if (sel & 0x40) opts |= XML_PARSE_NOCDATA;
    if (sel & 0x80) opts |= XML_PARSE_COMPACT;
    return opts;
}

static void free_if_nonnull(xmlChar *p) {
    if (p != NULL) xmlFree(p);
}

/* Exercise the "const" accessors (borrowed pointers, never freed). */
static void probe_const_accessors(xmlTextReaderPtr reader) {
    (void)xmlTextReaderConstName(reader);
    (void)xmlTextReaderConstLocalName(reader);
    (void)xmlTextReaderConstNamespaceUri(reader);
    (void)xmlTextReaderConstPrefix(reader);
    (void)xmlTextReaderConstBaseUri(reader);
    (void)xmlTextReaderConstXmlLang(reader);
    (void)xmlTextReaderConstValue(reader);
    (void)xmlTextReaderConstEncoding(reader);
    (void)xmlTextReaderConstXmlVersion(reader);
    (void)xmlTextReaderConstString(reader, (const xmlChar *)"probe");
}

/* Exercise the "allocating" accessors (must free). */
static void probe_alloc_accessors(xmlTextReaderPtr reader) {
    free_if_nonnull(xmlTextReaderName(reader));
    free_if_nonnull(xmlTextReaderLocalName(reader));
    free_if_nonnull(xmlTextReaderNamespaceUri(reader));
    free_if_nonnull(xmlTextReaderPrefix(reader));
    free_if_nonnull(xmlTextReaderBaseUri(reader));
    free_if_nonnull(xmlTextReaderXmlLang(reader));
    free_if_nonnull(xmlTextReaderValue(reader));
}

static void probe_scalar_accessors(xmlTextReaderPtr reader) {
    (void)xmlTextReaderNodeType(reader);
    (void)xmlTextReaderDepth(reader);
    (void)xmlTextReaderAttributeCount(reader);
    (void)xmlTextReaderHasAttributes(reader);
    (void)xmlTextReaderHasValue(reader);
    (void)xmlTextReaderIsDefault(reader);
    (void)xmlTextReaderIsEmptyElement(reader);
    (void)xmlTextReaderQuoteChar(reader);
    (void)xmlTextReaderReadState(reader);
    (void)xmlTextReaderIsNamespaceDecl(reader);
    (void)xmlTextReaderIsValid(reader);
    (void)xmlTextReaderStandalone(reader);
    (void)xmlTextReaderNormalization(reader);
    (void)xmlTextReaderGetParserLineNumber(reader);
    (void)xmlTextReaderGetParserColumnNumber(reader);
    (void)xmlTextReaderByteConsumed(reader);
    (void)xmlTextReaderGetLastError(reader);
}

/* Attribute navigation: move-to-* + get-* (get-* results freed). */
static void probe_attributes(xmlTextReaderPtr reader, uint8_t sel) {
    int count = xmlTextReaderAttributeCount(reader);
    if (count < 0) count = 0;
    if (count > 32) count = 32;

    if (sel & 0x01) {
        if (xmlTextReaderMoveToFirstAttribute(reader) == 1) {
            unsigned guard = 0;
            do {
                free_if_nonnull(xmlTextReaderValue(reader));
                free_if_nonnull(xmlTextReaderName(reader));
                free_if_nonnull(xmlTextReaderLocalName(reader));
                free_if_nonnull(xmlTextReaderNamespaceUri(reader));
                free_if_nonnull(xmlTextReaderPrefix(reader));
                (void)xmlTextReaderIsDefault(reader);
                (void)xmlTextReaderIsNamespaceDecl(reader);
                (void)xmlTextReaderQuoteChar(reader);
                if (++guard > 64) break;
            } while (xmlTextReaderMoveToNextAttribute(reader) == 1);
            (void)xmlTextReaderMoveToElement(reader);
        }
    }

    if (sel & 0x02) {
        for (int i = 0; i < count; i++) {
            if (xmlTextReaderMoveToAttributeNo(reader, i) == 1) {
                free_if_nonnull(xmlTextReaderValue(reader));
                free_if_nonnull(xmlTextReaderName(reader));
            }
        }
        (void)xmlTextReaderMoveToElement(reader);
    }

    if (sel & 0x04) {
        for (int i = 0; i < count; i++) {
            free_if_nonnull(xmlTextReaderGetAttributeNo(reader, i));
        }
    }

    if (sel & 0x08) {
        /* Try a few common attribute names. */
        static const char *names[] = {
            "id", "name", "xmlns", "xml:lang", "xml:space",
            "href", "type", "version", "encoding", "class"
        };
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            free_if_nonnull(xmlTextReaderGetAttribute(reader, (const xmlChar *)names[i]));
            (void)xmlTextReaderMoveToAttribute(reader, (const xmlChar *)names[i]);
        }
        (void)xmlTextReaderMoveToElement(reader);
    }

    if (sel & 0x10) {
        free_if_nonnull(xmlTextReaderGetAttributeNs(reader,
                        (const xmlChar *)"id", NULL));
        free_if_nonnull(xmlTextReaderGetAttributeNs(reader,
                        (const xmlChar *)"lang",
                        (const xmlChar *)"http://www.w3.org/XML/1998/namespace"));
        (void)xmlTextReaderMoveToAttributeNs(reader,
                        (const xmlChar *)"id", NULL);
        (void)xmlTextReaderMoveToElement(reader);
    }

    if (sel & 0x20) {
        free_if_nonnull(xmlTextReaderLookupNamespace(reader, NULL));
        free_if_nonnull(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"xml"));
        free_if_nonnull(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"x"));
        free_if_nonnull(xmlTextReaderLookupNamespace(reader, (const xmlChar *)""));
    }
}

/* Read attribute value sub-cursor (no GetRemainder/Close combo). */
static void probe_read_attribute_value(xmlTextReaderPtr reader) {
    if (xmlTextReaderMoveToFirstAttribute(reader) == 1) {
        unsigned guard = 0;
        do {
            if (xmlTextReaderReadAttributeValue(reader) == 1) {
                (void)xmlTextReaderConstValue(reader);
                free_if_nonnull(xmlTextReaderValue(reader));
                (void)xmlTextReaderNodeType(reader);
            }
            if (++guard > 32) break;
        } while (xmlTextReaderMoveToNextAttribute(reader) == 1);
        (void)xmlTextReaderMoveToElement(reader);
    }
}

/* ReadString / ReadInnerXml / ReadOuterXml (all freed). */
static void probe_read_strings(xmlTextReaderPtr reader, uint8_t sel) {
    if (sel & 0x01) free_if_nonnull(xmlTextReaderReadString(reader));
    if (sel & 0x02) free_if_nonnull(xmlTextReaderReadInnerXml(reader));
    if (sel & 0x04) free_if_nonnull(xmlTextReaderReadOuterXml(reader));
}

/* Inspect Expand() node (borrowed) read-only. */
static void probe_expand(xmlTextReaderPtr reader) {
    xmlNodePtr node = xmlTextReaderExpand(reader);
    if (node != NULL) {
        (void)node->type;
        (void)node->name;
        (void)node->content;
        (void)node->line;
        (void)node->properties;
        (void)node->children;
        (void)node->next;
        (void)node->parent;
    }
    xmlNodePtr cur = xmlTextReaderCurrentNode(reader);
    if (cur != NULL) {
        (void)cur->type;
        (void)cur->name;
    }
}

/* Preserve() returns a borrowed node owned by the reader. */
static void probe_preserve(xmlTextReaderPtr reader) {
    xmlNodePtr p = xmlTextReaderPreserve(reader);
    if (p != NULL) {
        (void)p->type;
        (void)p->name;
    }
}

/* Parser property get/set. */
static void probe_parser_props(xmlTextReaderPtr reader, uint8_t sel) {
    static const int props[] = {
        XML_PARSER_LOADDTD, XML_PARSER_DEFAULTATTRS,
        XML_PARSER_VALIDATE, XML_PARSER_SUBST_ENTITIES
    };
    for (size_t i = 0; i < sizeof(props) / sizeof(props[0]); i++) {
        (void)xmlTextReaderGetParserProp(reader, props[i]);
        if (sel & (1u << i)) {
            (void)xmlTextReaderSetParserProp(reader, props[i], 1);
            (void)xmlTextReaderGetParserProp(reader, props[i]);
            (void)xmlTextReaderSetParserProp(reader, props[i], 0);
        }
    }
}

/* Main read loop with mixed per-node probing. */
static void run_reader(xmlTextReaderPtr reader, uint8_t path_sel,
                       uint8_t attr_sel, uint8_t misc_sel) {
    unsigned iter = 0;
    while (iter < 128) {
        int rc = xmlTextReaderRead(reader);
        if (rc != 1) break;
        iter++;

        probe_scalar_accessors(reader);
        probe_const_accessors(reader);

        if (path_sel & 0x01) probe_alloc_accessors(reader);
        if (path_sel & 0x02) probe_attributes(reader, attr_sel);
        if (path_sel & 0x04) probe_read_attribute_value(reader);
        if (path_sel & 0x08) probe_read_strings(reader, attr_sel);
        if (path_sel & 0x10) probe_expand(reader);
        if (path_sel & 0x20) probe_preserve(reader);
        if (path_sel & 0x40) probe_parser_props(reader, misc_sel);

        if (path_sel & 0x80) {
            /* Skip / next navigation. */
            if (misc_sel & 0x01) {
                (void)xmlTextReaderNext(reader);
            } else if (misc_sel & 0x02) {
                (void)xmlTextReaderNextSibling(reader);
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    const uint8_t *payload;
    size_t payload_len;
    uint8_t opt_sel, path_sel, attr_sel, misc_sel;

    if (is_raw_xml(data, size)) {
        payload = data;
        payload_len = size;
        /* Derive pseudo-controls from payload bytes for variety. */
        opt_sel  = (uint8_t)(data[0] ^ (size & 0xFF));
        path_sel = (uint8_t)(data[size - 1] ^ 0x5A);
        attr_sel = (uint8_t)(data[size / 2] ^ 0xA5);
        misc_sel = (uint8_t)(data[1] ^ 0x3C);
    } else {
        opt_sel  = data[0];
        path_sel = data[1];
        attr_sel = data[2];
        misc_sel = data[3];
        payload = data + 4;
        payload_len = size - 4;
    }

    if (payload_len == 0) {
        return 0;
    }

    int options = build_options(opt_sel);

    /* Encoding selector: NULL, UTF-8, ISO-8859-1, UTF-16. */
    const char *encoding = NULL;
    switch (misc_sel & 0x03) {
        case 1: encoding = "UTF-8"; break;
        case 2: encoding = "ISO-8859-1"; break;
        case 3: encoding = "UTF-16"; break;
        default: encoding = NULL; break;
    }

    xmlTextReaderPtr reader = xmlReaderForMemory(
        (const char *)payload, (int)payload_len,
        NULL, encoding, options);
    if (reader == NULL) {
        return 0;
    }

    /* Optional amplification cap. */
    if (misc_sel & 0x04) {
        xmlTextReaderSetMaxAmplification(reader, 1000);
    }

    /* Optional parser property tweaks before reading. */
    if (misc_sel & 0x08) {
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_SUBST_ENTITIES, 1);
    }
    if (misc_sel & 0x10) {
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_DEFAULTATTRS, 1);
    }

    run_reader(reader, path_sel, attr_sel, misc_sel);

    /* Post-loop probes (safe: no GetRemainder + ReadAttributeValue + Close). */
    if (path_sel & 0x01) {
        free_if_nonnull(xmlTextReaderReadString(reader));
    }

    /* Optionally close before free (safe path). */
    if (misc_sel & 0x20) {
        (void)xmlTextReaderClose(reader);
    }

    xmlFreeTextReader(reader);
    return 0;
}
```

```python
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
```

```dict
"<?xml"
"version="
"encoding="
"UTF-8"
"UTF-16"
"ISO-8859-1"
"standalone="
"<!DOCTYPE"
"<!ENTITY"
"<!ELEMENT"
"<!ATTLIST"
"<![CDATA["
"]]>"
"<!--"
"-->"
"<?pi"
"?>"
"xmlns:"
"xmlns="
"xml:lang"
"xml:space"
"xml:base"
"http://www.w3.org/XML/1998/namespace"
"http://www.w3.org/2000/xmlns/"
"&amp;"
"&lt;"
"&gt;"
"&quot;"
"&apos;"
"&#"
"&#x"
"<root"
"</root>"
"<child"
"</child>"
"<item"
"</item>"
"<a "
"<b "
"<c "
"<d "
"<e "
"attr="
"id="
"name="
"href="
"type="
"class="
"value="
"text"
"SYSTEM"
"PUBLIC"
"NDATA"
"#PCDATA"
"#REQUIRED"
"#IMPLIED"
"#FIXED"
"\x00\x00\x00\x00"
"\x01\x02\x03\x04"
"\xff\xff\xff\xff"
"\xef\xbb\xbf"
"\x3c\x3f\x78\x6d\x6c"
"\x3c\x21\x44\x4f"
"\x3c\x21\x5b\x43"
"\x3c\x21\x2d\x2d"
"\x3c\x2f"
"\x2f\x3e"
"\x3d\x22"
"\x22\x3e"
```