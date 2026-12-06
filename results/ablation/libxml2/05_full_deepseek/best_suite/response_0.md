```c
#include <libxml/xmlreader.h>
#include <libxml/parser.h>
#include <libxml/xmlmemory.h>
#include <libxml/tree.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Silence generic errors so stderr stays clean under fuzzing. */
static void silent_generic(void *ctx, const char *msg, ...) {
    (void)ctx; (void)msg;
}
static void silent_structured(void *ctx, xmlErrorPtr err) {
    (void)ctx; (void)err;
}

/* Free a possibly-NULL heap xmlChar* returned by non-Const APIs. */
static void free_xmlchar(xmlChar *p) {
    if (p != NULL) xmlFree(p);
}

/* Exercise attribute cursor APIs on the current node. */
static void exercise_attributes(xmlTextReaderPtr reader, unsigned flags) {
    int count = xmlTextReaderAttributeCount(reader);
    if (count < 0) count = 0;
    if (count > 32) count = 32;

    /* Move to first attribute and walk. */
    if (xmlTextReaderMoveToFirstAttribute(reader) == 1) {
        unsigned steps = 0;
        do {
            (void)xmlTextReaderNodeType(reader);
            (void)xmlTextReaderConstName(reader);
            (void)xmlTextReaderConstLocalName(reader);
            (void)xmlTextReaderConstNamespaceUri(reader);
            (void)xmlTextReaderConstPrefix(reader);
            (void)xmlTextReaderConstValue(reader);
            (void)xmlTextReaderIsDefault(reader);
            (void)xmlTextReaderIsNamespaceDecl(reader);
            (void)xmlTextReaderQuoteChar(reader);

            if (flags & 1u) {
                free_xmlchar(xmlTextReaderName(reader));
            }
            if (flags & 2u) {
                free_xmlchar(xmlTextReaderLocalName(reader));
            }
            if (flags & 4u) {
                free_xmlchar(xmlTextReaderValue(reader));
            }
            if (flags & 8u) {
                free_xmlchar(xmlTextReaderNamespaceUri(reader));
            }
            if (flags & 16u) {
                free_xmlchar(xmlTextReaderPrefix(reader));
            }
            if (flags & 32u) {
                free_xmlchar(xmlTextReaderBaseUri(reader));
            }
            if (flags & 64u) {
                free_xmlchar(xmlTextReaderXmlLang(reader));
            }

            /* Read attribute value sub-nodes. */
            if (xmlTextReaderReadAttributeValue(reader) == 1) {
                (void)xmlTextReaderConstValue(reader);
                (void)xmlTextReaderNodeType(reader);
                (void)xmlTextReaderHasValue(reader);
                if (flags & 128u) {
                    free_xmlchar(xmlTextReaderValue(reader));
                }
            }
            if (++steps > 64) break;
        } while (xmlTextReaderMoveToNextAttribute(reader) == 1);
    }

    /* Random access by index. */
    if (count > 0) {
        int idx = (int)(flags % (unsigned)count);
        if (xmlTextReaderMoveToAttributeNo(reader, idx) == 1) {
            (void)xmlTextReaderConstName(reader);
            (void)xmlTextReaderConstValue(reader);
            free_xmlchar(xmlTextReaderGetAttributeNo(reader, idx));
        }
    }

    /* Get attribute by name (use current element's name as a guess). */
    const xmlChar *nm = xmlTextReaderConstName(reader);
    if (nm != NULL) {
        free_xmlchar(xmlTextReaderGetAttribute(reader, nm));
        if (xmlTextReaderMoveToAttribute(reader, nm) == 1) {
            (void)xmlTextReaderConstValue(reader);
        }
    }

    /* Namespaced attribute lookup. */
    const xmlChar *ln = xmlTextReaderConstLocalName(reader);
    const xmlChar *ns = xmlTextReaderConstNamespaceUri(reader);
    if (ln != NULL) {
        free_xmlchar(xmlTextReaderGetAttributeNs(reader, ln, ns));
        (void)xmlTextReaderMoveToAttributeNs(reader, ln, ns);
    }

    (void)xmlTextReaderMoveToElement(reader);
}

/* Exercise namespace lookup + read-string helpers. */
static void exercise_node_extras(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1u) {
        free_xmlchar(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"xml"));
    }
    if (flags & 2u) {
        free_xmlchar(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"x"));
    }
    if (flags & 4u) {
        free_xmlchar(xmlTextReaderLookupNamespace(reader, NULL));
    }
    if (flags & 8u) {
        free_xmlchar(xmlTextReaderReadString(reader));
    }
    if (flags & 16u) {
        free_xmlchar(xmlTextReaderReadInnerXml(reader));
    }
    if (flags & 32u) {
        free_xmlchar(xmlTextReaderReadOuterXml(reader));
    }
    if (flags & 64u) {
        (void)xmlTextReaderExpand(reader);
    }
    if (flags & 128u) {
        (void)xmlTextReaderCurrentNode(reader);
    }
}

/* Exercise parser property get/set. */
static void exercise_props(xmlTextReaderPtr reader, unsigned flags) {
    int props[] = { XML_PARSER_LOADDTD, XML_PARSER_DEFAULTATTRS,
                    XML_PARSER_VALIDATE, XML_PARSER_SUBST_ENTITIES };
    for (unsigned i = 0; i < 4; ++i) {
        (void)xmlTextReaderGetParserProp(reader, props[i]);
    }
    if (flags & 1u) {
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_SUBST_ENTITIES, 1);
    }
    if (flags & 2u) {
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_DEFAULTATTRS, 1);
    }
    if (flags & 4u) {
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_LOADDTD, 1);
    }
    if (flags & 8u) {
        (void)xmlTextReaderNormalization(reader);
    }
}

/* Exercise skip/seek/next helpers. */
static void exercise_nav(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1u) {
        (void)xmlTextReaderNext(reader);
    }
    if (flags & 2u) {
        (void)xmlTextReaderNextSibling(reader);
    }
    if (flags & 4u) {
        (void)xmlTextReaderIsEmptyElement(reader);
    }
    if (flags & 8u) {
        (void)xmlTextReaderIsValid(reader);
    }
    if (flags & 16u) {
        (void)xmlTextReaderStandalone(reader);
    }
    if (flags & 32u) {
        (void)xmlTextReaderByteConsumed(reader);
    }
    if (flags & 64u) {
        (void)xmlTextReaderGetParserLineNumber(reader);
        (void)xmlTextReaderGetParserColumnNumber(reader);
    }
    if (flags & 128u) {
        (void)xmlTextReaderReadState(reader);
    }
}

/* Main reader walk. */
static void run_reader(xmlTextReaderPtr reader, unsigned mode_flags,
                        unsigned attr_flags, unsigned extra_flags,
                        unsigned prop_flags, unsigned nav_flags) {
    if (reader == NULL) return;

    /* Install silent error handlers. */
    xmlTextReaderSetErrorHandler(reader, NULL, NULL);
    xmlTextReaderSetStructuredErrorHandler(reader, silent_structured, NULL);

    unsigned iter = 0;
    while (iter < 128 && xmlTextReaderRead(reader) == 1) {
        ++iter;

        int nt = xmlTextReaderNodeType(reader);
        (void)nt;
        (void)xmlTextReaderDepth(reader);
        (void)xmlTextReaderHasAttributes(reader);
        (void)xmlTextReaderHasValue(reader);
        (void)xmlTextReaderIsDefault(reader);
        (void)xmlTextReaderIsEmptyElement(reader);
        (void)xmlTextReaderIsNamespaceDecl(reader);
        (void)xmlTextReaderQuoteChar(reader);
        (void)xmlTextReaderReadState(reader);

        (void)xmlTextReaderConstName(reader);
        (void)xmlTextReaderConstLocalName(reader);
        (void)xmlTextReaderConstNamespaceUri(reader);
        (void)xmlTextReaderConstPrefix(reader);
        (void)xmlTextReaderConstValue(reader);
        (void)xmlTextReaderConstBaseUri(reader);
        (void)xmlTextReaderConstXmlLang(reader);
        (void)xmlTextReaderConstEncoding(reader);
        (void)xmlTextReaderConstXmlVersion(reader);
        (void)xmlTextReaderConstString(reader, (const xmlChar *)"x");

        if (mode_flags & 1u) free_xmlchar(xmlTextReaderName(reader));
        if (mode_flags & 2u) free_xmlchar(xmlTextReaderLocalName(reader));
        if (mode_flags & 4u) free_xmlchar(xmlTextReaderValue(reader));
        if (mode_flags & 8u) free_xmlchar(xmlTextReaderNamespaceUri(reader));
        if (mode_flags & 16u) free_xmlchar(xmlTextReaderPrefix(reader));
        if (mode_flags & 32u) free_xmlchar(xmlTextReaderBaseUri(reader));
        if (mode_flags & 64u) free_xmlchar(xmlTextReaderXmlLang(reader));

        if (xmlTextReaderHasAttributes(reader) == 1) {
            exercise_attributes(reader, attr_flags);
        }

        exercise_node_extras(reader, extra_flags);
        exercise_nav(reader, nav_flags);

        if ((iter & 7u) == 0) {
            exercise_props(reader, prop_flags);
        }
    }

    /* Final state probes. */
    (void)xmlTextReaderReadState(reader);
    (void)xmlTextReaderByteConsumed(reader);
    (void)xmlTextReaderGetLastError(reader);
    (void)xmlTextReaderIsValid(reader);
    (void)xmlTextReaderStandalone(reader);
    (void)xmlTextReaderConstEncoding(reader);
    (void)xmlTextReaderConstXmlVersion(reader);

    /* Preserve a node (borrowed; do not free). */
    (void)xmlTextReaderPreserve(reader);

    /* Close then free. */
    (void)xmlTextReaderClose(reader);
    xmlFreeTextReader(reader);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) return 0;

    /* Detect control-header mode: first byte is a magic 0xF7 marker. */
    int control_mode = (data[0] == 0xF7);

    const uint8_t *payload;
    size_t payload_len;
    unsigned mode_flags = 0x7F, attr_flags = 0xFF, extra_flags = 0xFF;
    unsigned prop_flags = 0x0F, nav_flags = 0xFF;
    unsigned entry_sel = 0;
    int options = XML_PARSE_NONET | XML_PARSE_NO_XXE |
                  XML_PARSE_NOERROR | XML_PARSE_NOWARNING;

    if (control_mode && size >= 8) {
        mode_flags  = data[1];
        attr_flags  = data[2];
        extra_flags = data[3];
        prop_flags  = data[4];
        nav_flags   = data[5];
        entry_sel   = data[6];
        options    |= (int)(data[7] & 0x1F);
        payload = data + 8;
        payload_len = size - 8;
    } else {
        /* Raw XML mode: derive flags from first bytes but keep payload whole. */
        mode_flags  = data[0];
        attr_flags  = data[1];
        extra_flags = data[2];
        nav_flags   = data[3];
        payload = data;
        payload_len = size;
    }

    if (payload_len == 0) return 0;

    /* Ensure payload is NUL-terminated copy for xmlReaderForDoc safety. */
    char *buf = (char *)xmlMalloc(payload_len + 1);
    if (buf == NULL) return 0;
    memcpy(buf, payload, payload_len);
    buf[payload_len] = '\0';

    xmlTextReaderPtr reader = NULL;

    switch (entry_sel & 3u) {
    case 0:
        reader = xmlReaderForMemory((const char *)payload, (int)payload_len,
                                    NULL, NULL, options);
        break;
    case 1:
        reader = xmlReaderForDoc((const xmlChar *)buf, NULL, NULL, options);
        break;
    case 2:
        reader = xmlReaderForMemory((const char *)payload, (int)payload_len,
                                    "http://example.org/doc.xml", "UTF-8",
                                    options);
        break;
    default:
        reader = xmlReaderForMemory((const char *)payload, (int)payload_len,
                                    NULL, NULL, options);
        break;
    }

    if (reader != NULL) {
        run_reader(reader, mode_flags, attr_flags, extra_flags,
                   prop_flags, nav_flags);
    }

    /* Second pass: xmlReaderNewMemory reuse path. */
    if ((mode_flags & 0x80u) && payload_len > 0) {
        xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
        if (r2 != NULL) {
            if (xmlReaderNewMemory(r2, (const char *)payload,
                                   (int)payload_len, NULL, NULL,
                                   options) == 0) {
                run_reader(r2, mode_flags, attr_flags, extra_flags,
                           prop_flags, nav_flags);
            } else {
                xmlFreeTextReader(r2);
            }
        }
    }

    xmlFree(buf);
    return 0;
}
```

```python
#!/usr/bin/env python3
"""Generate diverse XML reader seeds for libxml2 xmlreader fuzzing."""
import os
import sys
import struct

MAGIC = 0xF7

def ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF,
         entry=0, opts=0x00):
    return bytes([MAGIC, mode & 0xFF, attr & 0xFF, extra & 0xFF,
                  prop & 0xFF, nav & 0xFF, entry & 0xFF, opts & 0xFF])

def write(out_dir, name, data):
    if len(data) > 4096:
        data = data[:4096]
    with open(os.path.join(out_dir, name), "wb") as f:
        f.write(data)

def main():
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    seeds = []

    # 1. Simple element with attributes.
    seeds.append(("s01_simple.xml", b'<root a="1" b="2"><child x="y">text</child></root>'))

    # 2. Namespaced document.
    seeds.append(("s02_ns.xml",
        b'<root xmlns="urn:a" xmlns:p="urn:b"><p:child p:attr="v">t</p:child></root>'))

    # 3. Multiple attributes for cursor walking.
    seeds.append(("s03_manyattrs.xml",
        b'<e a="1" b="2" c="3" d="4" e="5" f="6" g="7" h="8">x</e>'))

    # 4. Nested elements for depth.
    seeds.append(("s04_nested.xml",
        b'<a><b><c><d><e>deep</e></d></c></b></a>'))

    # 5. CDATA section.
    seeds.append(("s05_cdata.xml",
        b'<r><![CDATA[<not> & markup]]></r>'))

    # 6. Comment and PI.
    seeds.append(("s06_comment_pi.xml",
        b'<?xml version="1.0"?><!-- c --><r><?pi data?></r>'))

    # 7. DOCTYPE with internal subset.
    seeds.append(("s07_doctype.xml",
        b'<!DOCTYPE r [<!ENTITY e "val">]><r>&e;</r>'))

    # 8. Entity reference.
    seeds.append(("s08_entity.xml",
        b'<!DOCTYPE r [<!ENTITY x "hello">]><r>pre&x;post</r>'))

    # 9. Whitespace / significant whitespace.
    seeds.append(("s09_ws.xml",
        b'<r>  <a>  </a>  <b>text</b>  </r>'))

    # 10. Empty elements.
    seeds.append(("s10_empty.xml",
        b'<r><a/><b></b><c x="1"/></r>'))

    # 11. Mixed content.
    seeds.append(("s11_mixed.xml",
        b'<r>text<a>inner</a>more<b/>tail</r>'))

    # 12. Malformed: unclosed tag.
    seeds.append(("s12_malformed1.xml", b'<r><a>text'))

    # 13. Malformed: bad attribute.
    seeds.append(("s13_malformed2.xml", b'<r a= b="2">x</r>'))

    # 14. Malformed: mismatched close.
    seeds.append(("s14_malformed3.xml", b'<r><a></b></r>'))

    # 15. XML declaration with encoding.
    seeds.append(("s15_decl.xml",
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><r/>'))

    # 16. Namespace declarations on multiple levels.
    seeds.append(("s16_nsdeep.xml",
        b'<a xmlns="urn:1"><b xmlns="urn:2"><c xmlns:p="urn:3" p:x="1"/></b></a>'))

    # 17. Attribute with entity.
    seeds.append(("s17_attrent.xml",
        b'<!DOCTYPE r [<!ENTITY v "V">]><r a="&v;"/>'))

    # 18. Large-ish text content.
    seeds.append(("s18_bigtext.xml",
        b'<r>' + b'x' * 500 + b'</r>'))

    # 19. Many siblings.
    seeds.append(("s19_siblings.xml",
        b'<r>' + b''.join(b'<i>%d</i>' % i for i in range(20)) + b'</r>'))

    # 20. Processing instruction with pseudo-attrs.
    seeds.append(("s20_pi.xml",
        b'<r><?target key="value" other="x"?></r>'))

    # 21. Control-mode: full exploration on simple doc.
    seeds.append(("s21_ctrl_simple.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<root a="1" b="2"><child x="y">text</child></root>'))

    # 22. Control-mode: attribute-heavy.
    seeds.append(("s22_ctrl_attrs.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<e a="1" b="2" c="3" d="4" e="5" f="6" g="7" h="8">x</e>'))

    # 23. Control-mode: namespaced with lookup.
    seeds.append(("s23_ctrl_ns.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<root xmlns="urn:a" xmlns:p="urn:b"><p:child p:attr="v">t</p:child></root>'))

    # 24. Control-mode: entry=1 (xmlReaderForDoc path).
    seeds.append(("s24_ctrl_doc.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=1)
        + b'<r><a>1</a><b>2</b></r>'))

    # 25. Control-mode: entry=2 (URL path).
    seeds.append(("s25_ctrl_url.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=2)
        + b'<r><a x="1"/></r>'))

    # 26. Control-mode: reuse path (mode bit 0x80).
    seeds.append(("s26_ctrl_reuse.bin",
        ctrl(mode=0xFF, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<r><a>1</a><b>2</b></r>'))

    # 27. Control-mode: options with NOENT.
    seeds.append(("s27_ctrl_noent.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x02)
        + b'<!DOCTYPE r [<!ENTITY e "val">]><r>&e;</r>'))

    # 28. Control-mode: options with DTDATTR.
    seeds.append(("s28_ctrl_dtdattr.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x08)
        + b'<!DOCTYPE r [<!ATTLIST r a CDATA "def">]><r/>'))

    # 29. Control-mode: options with NOBLANKS.
    seeds.append(("s29_ctrl_noblanks.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x100 & 0xFF)
        + b'<r>  <a>  </a>  <b>text</b>  </r>'))

    # 30. Control-mode: options with RECOVER on malformed.
    seeds.append(("s30_ctrl_recover.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x01)
        + b'<r><a>text'))

    # 31. Control-mode: options with NOCDATA.
    seeds.append(("s31_ctrl_nocdata.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x4000 & 0xFF)
        + b'<r><![CDATA[data]]></r>'))

    # 32. Control-mode: options with NSCLEAN.
    seeds.append(("s32_ctrl_nsclean.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x2000 & 0xFF)
        + b'<a xmlns="urn:1"><b xmlns="urn:1"><c/></b></a>'))

    # 33. Control-mode: minimal flags (fewer API calls).
    seeds.append(("s33_ctrl_minimal.bin",
        ctrl(mode=0x01, attr=0x01, extra=0x00, prop=0x00, nav=0x00, entry=0)
        + b'<r><a x="1">t</a></r>'))

    # 34. Control-mode: max flags.
    seeds.append(("s34_ctrl_max.bin",
        ctrl(mode=0xFF, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<r xmlns:p="urn:x"><a p:q="1" r="2">t</a><b/></r>'))

    # 35. Control-mode: deep nesting with attributes.
    seeds.append(("s35_ctrl_deep.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<a x="1"><b y="2"><c z="3"><d w="4">deep</d></c></b></a>'))

    for name, data in seeds:
        write(out_dir, name, data)

    print("Wrote %d seeds to %s" % (len(seeds), out_dir))

if __name__ == "__main__":
    main()
```

```dict
"<?xml"
"version="
"encoding="
"standalone="
"<!DOCTYPE"
"<!ENTITY"
"<!ATTLIST"
"<!ELEMENT"
"<![CDATA["
"]]>"
"<!--"
"-->"
"<?"
"?>"
"xmlns="
"xmlns:"
"&amp;"
"&lt;"
"&gt;"
"&quot;"
"&apos;"
"&#"
"&#x"
"<root"
"</root>"
"<a "
"<b "
"<c "
"<child"
"<element"
"<item"
"<node"
"<r>"
"</r>"
"<r/>"
"<a/>"
"<b/>"
"<c/>"
"<x>"
"</x>"
"<y>"
"</y>"
"<z>"
"</z>"
"<p:"
"</p:"
"urn:"
"http://"
"UTF-8"
"UTF-16"
"ISO-8859-1"
"CDATA"
"SYSTEM"
"PUBLIC"
"NDATA"
"#PCDATA"
"#REQUIRED"
"#IMPLIED"
"#FIXED"
"EMPTY"
"ANY"
"\x00"
"\x01"
"\x09"
"\x0a"
"\x0d"
"\x20"
"\x3c"
"\x3e"
"\x2f"
"\x3d"
"\x22"
"\x27"
"\x26"
"\xf7"
"\xef\xbb\xbf"
"\xff\xfe"
"\xfe\xff"
"a=\"1\""
"b=\"2\""
"x=\"y\""
"attr="
"value="
"id=\""
"name=\""
"type=\""
"href=\""
"xml:lang="
"xml:space="
"xml:base="
"xml:id="
"xmlns:x="
"xmlns:p="
"xmlns:ns="
"xmlns:foo="
"xmlns:bar="
"xmlns:default="
"<a x=\"1\">"
"<b y=\"2\">"
"<c z=\"3\">"
"<d w=\"4\">"
"<e v=\"5\">"
"<f u=\"6\">"
"<g t=\"7\">"
"<h s=\"8\">"
"<i r=\"9\">"
"<j q=\"10\">"
"<k p=\"11\">"
"<l o=\"12\">"
"<m n=\"13\">"
"<n m=\"14\">"
"<o l=\"15\">"
"<p k=\"16\">"
"<q j=\"17\">"
"<r i=\"18\">"
"<s h=\"19\">"
"<t g=\"20\">"
"<u f=\"21\">"
"<v e=\"22\">"
"<w d=\"23\">"
"<x c=\"24\">"
"<y b=\"25\">"
"<z a=\"26\">"
"<root xmlns=\"urn:a\">"
"<root xmlns:p=\"urn:b\">"
"<p:child p:attr=\"v\">"
"</p:child>"
"<![CDATA[<not> & markup]]>"
"<!DOCTYPE r [<!ENTITY e \"val\">]>"
"<!DOCTYPE r [<!ENTITY x \"hello\">]>"
"<!DOCTYPE r [<!ATTLIST r a CDATA \"def\">]>"
"<?xml version=\"1.0\"?>"
"<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>"
"<?target key=\"value\" other=\"x\"?>"
"<?pi data?>"
"<!-- comment -->"
"<r>text<a>inner</a>more<b/>tail</r>"
"<r><a>1</a><b>2</b></r>"
"<r><a x=\"1\"/></r>"
"<r><a>text"
"<r a= b=\"2\">x</r>"
"<r><a></b></r>"
"<a><b><c><d><e>deep</e></d></c></b></a>"
"<a x=\"1\"><b y=\"2\"><c z=\"3\"><d w=\"4\">deep</d></c></b></a>"
"<r xmlns:p=\"urn:x\"><a p:q=\"1\" r=\"2\">t</a><b/></r>"
"<a xmlns=\"urn:1\"><b xmlns=\"urn:2\"><c xmlns:p=\"urn:3\" p:x=\"1\"/></b></a>"
"<a xmlns=\"urn:1\"><b xmlns=\"urn:1\"><c/></b></a>"
"<r>  <a>  </a>  <b>text</b>  </r>"
"<r><a/><b></b><c x=\"1\"/></r>"
"<r><![CDATA[data]]></r>"
"<e a=\"1\" b=\"2\" c=\"3\" d=\"4\" e=\"5\" f=\"6\" g=\"7\" h=\"8\">x</e>"
"<root a=\"1\" b=\"2\"><child x=\"y\">text</child></root>"
"<r><a>  </a>  <b>text</b>  </r>"
"<r><a>text</a></r>"
"<r><a>1</a></r>"
"<r><a/></r>"
"<r><a></a></r>"
"<r><a x=\"1\"></a></r>"
"<r><a x=\"1\"/></r>"
"<r><a x=\"1\">t</a></r>"
"<r><a x=\"1\">t</a><b/></r>"
"<r><a x=\"1\">t</a><b y=\"2\"/></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c/></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\"/></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\">v</c></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\">v</c><d/></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\">v</c><d w=\"4\"/></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\">v</c><d w=\"4\">s</d></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\">v</c><d w=\"4\">s</d><e/></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\">v</c><d w=\"4\">s</d><e v=\"5\"/></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\">v</c><d w=\"4\">s</d><e v=\"5\">r</e></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\">v</c><d w=\"4\">s</d><e v=\"5\">r</e><f/></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\">v</c><d w=\"4\">s</d><e v=\"5\">r</e><f u=\"6\"/></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\">v</c><d w=\"4\">s</d><e v=\"5\">r</e><f u=\"6\">q</f></r>"
"<r><a x=\"1\">t</a><b y=\"2\">u</b><c z=\"3\">v</c><d w=\"4\">s</d><e v=\"5\">r</e><f u=\"6\">q</f><g/></r>"
"<r><a x=\"1\">t</a><b