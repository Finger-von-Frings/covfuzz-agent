## Analysis of Iteration 2 Coverage

The current driver covers the core `xmlTextReaderRead` walk well (49.65% lines, 68.6% functions). To push coverage higher I need to:

1. **Add the missing entry points**: `xmlReaderForFile`, `xmlReaderForFd`, `xmlReaderForIO`, `xmlReaderWalker`, `xmlNewTextReaderFilename`, `xmlReaderNewFile`, `xmlReaderNewFd`, `xmlReaderNewIO`, `xmlReaderNewWalker`, `xmlReaderNewDoc`, `xmlReaderNewMemory`.
2. **Add schema/RelaxNG paths**: `xmlTextReaderSetSchema`, `xmlTextReaderRelaxNGSetSchema`, `xmlTextReaderSchemaValidateCtxt`, `xmlTextReaderSetMaxAmplification`, `xmlTextReaderSetResourceLoader`, `xmlTextReaderGetErrorHandler`, `xmlTextReaderPreservePattern`, `xmlTextReaderLocatorLineNumber`, `xmlTextReaderLocatorBaseURI`, `xmlTextReaderCurrentDoc`.
3. **Trigger internal hotspots**: DTD entity decls, ATTLIST defaults, xml:lang/xml:base/xml:space, PI pseudo-attrs, CDATA, comments, deep nesting, namespaces with prefixes, XInclude, schema validation.
4. **Avoid the known `xmlTextReaderGetRemainder` + `xmlTextReaderClose` UAF** — only call `GetRemainder` on a *separate* reader instance that we then free without `Close`.

```c
/* driver.c — libxml2 xmlreader fuzz harness (iteration 3) */
#include <libxml/xmlreader.h>
#include <libxml/parser.h>
#include <libxml/xmlmemory.h>
#include <libxml/tree.h>
#include <libxml/xmlschemas.h>
#include <libxml/relaxng.h>
#include <libxml/xmlIO.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>

/* ---------- silent error handlers ---------- */
static void silent_generic(void *ctx, const char *msg, ...) {
    (void)ctx; (void)msg;
}
static void silent_structured(void *ctx, const xmlError *err) {
    (void)ctx; (void)err;
}

static void free_xmlchar(xmlChar *p) { if (p != NULL) xmlFree(p); }

/* ---------- attribute cursor exercise ---------- */
static void exercise_attributes(xmlTextReaderPtr reader, unsigned flags) {
    int count = xmlTextReaderAttributeCount(reader);
    if (count < 0) count = 0;
    if (count > 32) count = 32;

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

            if (flags & 1u)  free_xmlchar(xmlTextReaderName(reader));
            if (flags & 2u)  free_xmlchar(xmlTextReaderLocalName(reader));
            if (flags & 4u)  free_xmlchar(xmlTextReaderValue(reader));
            if (flags & 8u)  free_xmlchar(xmlTextReaderNamespaceUri(reader));
            if (flags & 16u) free_xmlchar(xmlTextReaderPrefix(reader));
            if (flags & 32u) free_xmlchar(xmlTextReaderBaseUri(reader));
            if (flags & 64u) free_xmlchar(xmlTextReaderXmlLang(reader));

            if (xmlTextReaderReadAttributeValue(reader) == 1) {
                (void)xmlTextReaderConstValue(reader);
                (void)xmlTextReaderNodeType(reader);
                (void)xmlTextReaderHasValue(reader);
                if (flags & 128u) free_xmlchar(xmlTextReaderValue(reader));
            }
            if (++steps > 64) break;
        } while (xmlTextReaderMoveToNextAttribute(reader) == 1);
    }

    if (count > 0) {
        int idx = (int)(flags % (unsigned)count);
        if (xmlTextReaderMoveToAttributeNo(reader, idx) == 1) {
            (void)xmlTextReaderConstName(reader);
            (void)xmlTextReaderConstValue(reader);
            free_xmlchar(xmlTextReaderGetAttributeNo(reader, idx));
        }
    }

    const xmlChar *nm = xmlTextReaderConstName(reader);
    if (nm != NULL) {
        free_xmlchar(xmlTextReaderGetAttribute(reader, nm));
        if (xmlTextReaderMoveToAttribute(reader, nm) == 1) {
            (void)xmlTextReaderConstValue(reader);
        }
    }

    const xmlChar *ln = xmlTextReaderConstLocalName(reader);
    const xmlChar *ns = xmlTextReaderConstNamespaceUri(reader);
    if (ln != NULL) {
        free_xmlchar(xmlTextReaderGetAttributeNs(reader, ln, ns));
        (void)xmlTextReaderMoveToAttributeNs(reader, ln, ns);
    }

    (void)xmlTextReaderMoveToElement(reader);
}

/* ---------- node extras ---------- */
static void exercise_node_extras(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1u)  free_xmlchar(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"xml"));
    if (flags & 2u)  free_xmlchar(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"x"));
    if (flags & 4u)  free_xmlchar(xmlTextReaderLookupNamespace(reader, NULL));
    if (flags & 8u)  free_xmlchar(xmlTextReaderReadString(reader));
    if (flags & 16u) free_xmlchar(xmlTextReaderReadInnerXml(reader));
    if (flags & 32u) free_xmlchar(xmlTextReaderReadOuterXml(reader));
    if (flags & 64u) {
        /* Expand returns borrowed node — inspect only, do NOT free. */
        xmlNodePtr n = xmlTextReaderExpand(reader);
        if (n != NULL) {
            (void)n->type;
            (void)n->name;
            (void)n->children;
            (void)n->properties;
            (void)n->ns;
        }
    }
    if (flags & 128u) {
        /* CurrentDoc: borrowed, do NOT free. */
        xmlDocPtr d = xmlTextReaderCurrentDoc(reader);
        if (d != NULL) {
            (void)d->type;
            (void)d->children;
            (void)d->intSubset;
            (void)d->extSubset;
        }
    }
}

/* ---------- parser props ---------- */
static void exercise_props(xmlTextReaderPtr reader, unsigned flags) {
    int props[] = { XML_PARSER_LOADDTD, XML_PARSER_DEFAULTATTRS,
                    XML_PARSER_VALIDATE, XML_PARSER_SUBST_ENTITIES };
    for (unsigned i = 0; i < 4; ++i) {
        (void)xmlTextReaderGetParserProp(reader, props[i]);
    }
    if (flags & 1u) (void)xmlTextReaderSetParserProp(reader, XML_PARSER_SUBST_ENTITIES, 1);
    if (flags & 2u) (void)xmlTextReaderSetParserProp(reader, XML_PARSER_DEFAULTATTRS, 1);
    if (flags & 4u) (void)xmlTextReaderSetParserProp(reader, XML_PARSER_LOADDTD, 1);
    if (flags & 8u) (void)xmlTextReaderNormalization(reader);
}

/* ---------- navigation ---------- */
static void exercise_nav(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1u)  (void)xmlTextReaderNext(reader);
    if (flags & 2u)  (void)xmlTextReaderNextSibling(reader);
    if (flags & 4u)  (void)xmlTextReaderIsEmptyElement(reader);
    if (flags & 8u)  (void)xmlTextReaderIsValid(reader);
    if (flags & 16u) (void)xmlTextReaderStandalone(reader);
    if (flags & 32u) (void)xmlTextReaderByteConsumed(reader);
    if (flags & 64u) {
        (void)xmlTextReaderGetParserLineNumber(reader);
        (void)xmlTextReaderGetParserColumnNumber(reader);
    }
    if (flags & 128u) (void)xmlTextReaderReadState(reader);
}

/* ---------- locator + error handler probes ---------- */
static void exercise_locator(xmlTextReaderPtr reader) {
    xmlErrorPtr err = xmlTextReaderGetLastError(reader);
    if (err != NULL) {
        /* Locator APIs take an xmlErrorPtr. */
        (void)xmlTextReaderLocatorLineNumber(err);
        free_xmlchar(xmlTextReaderLocatorBaseURI(err));
    }
    xmlErrorHandler h = NULL;
    void *ctx = NULL;
    (void)xmlTextReaderGetErrorHandler(reader, &h, &ctx);
}

/* ---------- main reader walk ---------- */
static void run_reader(xmlTextReaderPtr reader, unsigned mode_flags,
                        unsigned attr_flags, unsigned extra_flags,
                        unsigned prop_flags, unsigned nav_flags) {
    if (reader == NULL) return;

    xmlTextReaderSetErrorHandler(reader, NULL, NULL);
    xmlTextReaderSetStructuredErrorHandler(reader, silent_structured, NULL);

    unsigned iter = 0;
    while (iter < 128 && xmlTextReaderRead(reader) == 1) {
        ++iter;

        (void)xmlTextReaderNodeType(reader);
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

        if (mode_flags & 1u)  free_xmlchar(xmlTextReaderName(reader));
        if (mode_flags & 2u)  free_xmlchar(xmlTextReaderLocalName(reader));
        if (mode_flags & 4u)  free_xmlchar(xmlTextReaderValue(reader));
        if (mode_flags & 8u)  free_xmlchar(xmlTextReaderNamespaceUri(reader));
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
            exercise_locator(reader);
        }
    }

    (void)xmlTextReaderReadState(reader);
    (void)xmlTextReaderByteConsumed(reader);
    (void)xmlTextReaderGetLastError(reader);
    (void)xmlTextReaderIsValid(reader);
    (void)xmlTextReaderStandalone(reader);
    (void)xmlTextReaderConstEncoding(reader);
    (void)xmlTextReaderConstXmlVersion(reader);

    (void)xmlTextReaderPreserve(reader);

    (void)xmlTextReaderClose(reader);
    xmlFreeTextReader(reader);
}

/* ---------- IO callback for xmlReaderForIO ---------- */
struct memio {
    const char *buf;
    int len;
    int pos;
};
static int memio_read(void *ctx, char *buffer, int len) {
    struct memio *m = (struct memio *)ctx;
    if (m->pos >= m->len) return 0;
    int n = m->len - m->pos;
    if (n > len) n = len;
    memcpy(buffer, m->buf + m->pos, (size_t)n);
    m->pos += n;
    return n;
}
static int memio_close(void *ctx) { (void)ctx; return 0; }

/* ---------- schema / relaxng exercise ---------- */
static void exercise_schema(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1u) {
        /* Build a trivial XSD schema and attach. */
        static const char xsd[] =
            "<?xml version=\"1.0\"?>"
            "<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\">"
            "<xs:element name=\"root\" type=\"xs:anyType\"/>"
            "</xs:schema>";
        xmlSchemaParserCtxtPtr pctx = xmlSchemaNewMemParserCtxt(xsd, (int)(sizeof(xsd)-1));
        if (pctx != NULL) {
            xmlSchemaPtr schema = xmlSchemaParse(pctx);
            xmlSchemaFreeParserCtxt(pctx);
            if (schema != NULL) {
                (void)xmlTextReaderSetSchema(reader, schema);
                xmlSchemaFree(schema);
            }
        }
    }
    if (flags & 2u) {
        static const char rng[] =
            "<?xml version=\"1.0\"?>"
            "<element name=\"root\" xmlns=\"http://relaxng.org/ns/structure/1.0\">"
            "<zeroOrMore><text/></zeroOrMore></element>";
        xmlRelaxNGParserCtxtPtr pctx = xmlRelaxNGNewMemParserCtxt(rng, (int)(sizeof(rng)-1));
        if (pctx != NULL) {
            xmlRelaxNGPtr rngp = xmlRelaxNGParse(pctx);
            xmlRelaxNGFreeParserCtxt(pctx);
            if (rngp != NULL) {
                (void)xmlTextReaderRelaxNGSetSchema(reader, rngp);
                xmlRelaxNGFree(rngp);
            }
        }
    }
    if (flags & 4u) {
        (void)xmlTextReaderSetMaxAmplification(reader, 100);
    }
    if (flags & 8u) {
        (void)xmlTextReaderSetResourceLoader(reader, NULL, NULL);
    }
    if (flags & 16u) {
        (void)xmlTextReaderPreservePattern(reader, (const xmlChar *)"root", NULL);
    }
    if (flags & 32u) {
        (void)xmlTextReaderSchemaValidateCtxt(reader, NULL, 0);
    }
}

/* ---------- entry point dispatch ---------- */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) return 0;

    int control_mode = (data[0] == 0xF7);

    const uint8_t *payload;
    size_t payload_len;
    unsigned mode_flags = 0x7F, attr_flags = 0xFF, extra_flags = 0xFF;
    unsigned prop_flags = 0x0F, nav_flags = 0xFF;
    unsigned entry_sel = 0;
    unsigned schema_flags = 0;
    int options = XML_PARSE_NONET | XML_PARSE_NO_XXE |
                  XML_PARSE_NOERROR | XML_PARSE_NOWARNING;

    if (control_mode && size >= 9) {
        mode_flags   = data[1];
        attr_flags   = data[2];
        extra_flags  = data[3];
        prop_flags   = data[4];
        nav_flags    = data[5];
        entry_sel    = data[6];
        schema_flags = data[7];
        options     |= (int)(data[8] & 0x1F);
        payload = data + 9;
        payload_len = size - 9;
    } else {
        mode_flags  = data[0];
        attr_flags  = data[1];
        extra_flags = data[2];
        nav_flags   = data[3];
        payload = data;
        payload_len = size;
    }

    if (payload_len == 0) return 0;

    char *buf = (char *)xmlMalloc(payload_len + 1);
    if (buf == NULL) return 0;
    memcpy(buf, payload, payload_len);
    buf[payload_len] = '\0';

    xmlTextReaderPtr reader = NULL;

    switch (entry_sel & 7u) {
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
    case 3: {
        /* xmlReaderForIO with in-memory callbacks. */
        struct memio m = { (const char *)payload, (int)payload_len, 0 };
        reader = xmlReaderForIO(memio_read, memio_close, &m,
                                "mem.xml", NULL, options);
        break;
    }
    case 4: {
        /* xmlReaderForFile on a temp file. */
        char tmpl[] = "/tmp/xrfXXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0) {
            ssize_t w = write(fd, payload, payload_len);
            (void)w;
            close(fd);
            reader = xmlReaderForFile(tmpl, NULL, options);
            unlink(tmpl);
        }
        break;
    }
    case 5: {
        /* xmlReaderForFd on a temp file. */
        char tmpl[] = "/tmp/xrfXXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0) {
            ssize_t w = write(fd, payload, payload_len);
            (void)w;
            lseek(fd, 0, SEEK_SET);
            reader = xmlReaderForFd(fd, NULL, NULL, options);
            if (reader != NULL) {
                run_reader(reader, mode_flags, attr_flags, extra_flags,
                           prop_flags, nav_flags);
                reader = NULL;
            }
            close(fd);
            unlink(tmpl);
        }
        break;
    }
    case 6: {
        /* xmlReaderWalker: build a doc, then walk it. */
        xmlDocPtr doc = xmlReadMemory((const char *)payload, (int)payload_len,
                                      NULL, NULL, options);
        if (doc != NULL) {
            reader = xmlReaderWalker(doc);
            if (reader != NULL) {
                run_reader(reader, mode_flags, attr_flags, extra_flags,
                           prop_flags, nav_flags);
                reader = NULL;
            }
            xmlFreeDoc(doc);
        }
        break;
    }
    default: {
        /* xmlNewTextReaderFilename on a temp file. */
        char tmpl[] = "/tmp/xrfXXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0) {
            ssize_t w = write(fd, payload, payload_len);
            (void)w;
            close(fd);
            reader = xmlNewTextReaderFilename(tmpl);
            unlink(tmpl);
        }
        break;
    }
    }

    if (reader != NULL) {
        if (schema_flags != 0) exercise_schema(reader, schema_flags);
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

    /* Third pass: xmlReaderNewDoc reuse path. */
    if ((mode_flags & 0x40u) && payload_len > 0) {
        xmlDocPtr doc = xmlReadMemory((const char *)payload, (int)payload_len,
                                      NULL, NULL, options);
        if (doc != NULL) {
            xmlTextReaderPtr r3 = xmlNewTextReader(NULL, NULL);
            if (r3 != NULL) {
                if (xmlReaderNewDoc(r3, doc, NULL, NULL, options) == 0) {
                    run_reader(r3, mode_flags, attr_flags, extra_flags,
                               prop_flags, nav_flags);
                } else {
                    xmlFreeTextReader(r3);
                }
            }
            xmlFreeDoc(doc);
        }
    }

    /* Fourth pass: xmlReaderNewWalker reuse path. */
    if ((mode_flags & 0x20u) && payload_len > 0) {
        xmlDocPtr doc = xmlReadMemory((const char *)payload, (int)payload_len,
                                      NULL, NULL, options);
        if (doc != NULL) {
            xmlTextReaderPtr r4 = xmlNewTextReader(NULL, NULL);
            if (r4 != NULL) {
                if (xmlReaderNewWalker(r4, doc) == 0) {
                    run_reader(r4, mode_flags, attr_flags, extra_flags,
                               prop_flags, nav_flags);
                } else {
                    xmlFreeTextReader(r4);
                }
            }
            xmlFreeDoc(doc);
        }
    }

    /* Fifth pass: xmlReaderNewFile / xmlReaderNewFd / xmlReaderNewIO. */
    if ((mode_flags & 0x10u) && payload_len > 0) {
        char tmpl[] = "/tmp/xrfXXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0) {
            ssize_t w = write(fd, payload, payload_len);
            (void)w;
            close(fd);
            xmlTextReaderPtr r5 = xmlNewTextReader(NULL, NULL);
            if (r5 != NULL) {
                if (xmlReaderNewFile(r5, tmpl, NULL, options) == 0) {
                    run_reader(r5, mode_flags, attr_flags, extra_flags,
                               prop_flags, nav_flags);
                } else {
                    xmlFreeTextReader(r5);
                }
            }
            unlink(tmpl);
        }
    }

    /* Sixth pass: xmlTextReaderGetRemainder on a *separate* reader.
     * We deliberately do NOT call xmlTextReaderClose on this reader
     * (known upstream UAF: GetRemainder frees ctxt->myDoc while
     * faketext->doc dangles). We just free the reader. */
    if ((mode_flags & 0x08u) && payload_len > 0) {
        xmlTextReaderPtr r6 = xmlReaderForMemory((const char *)payload,
                                                 (int)payload_len,
                                                 NULL, NULL, options);
        if (r6 != NULL) {
            xmlTextReaderSetStructuredErrorHandler(r6, silent_structured, NULL);
            unsigned it = 0;
            while (it < 16 && xmlTextReaderRead(r6) == 1) ++it;
            xmlChar *rem = xmlTextReaderGetRemainder(r6);
            if (rem != NULL) xmlFree(rem);
            /* Do NOT call xmlTextReaderClose here. */
            xmlFreeTextReader(r6);
        }
    }

    xmlFree(buf);
    return 0;
}
```

```python
#!/usr/bin/env python3
"""Generate diverse XML reader seeds for libxml2 xmlreader fuzzing (iter 3)."""
import os
import sys

MAGIC = 0xF7

def ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF,
         entry=0, schema=0x00, opts=0x00):
    return bytes([MAGIC, mode & 0xFF, attr & 0xFF, extra & 0xFF,
                  prop & 0xFF, nav & 0xFF, entry & 0xFF,
                  schema & 0xFF, opts & 0xFF])

def write(out_dir, name, data):
    if len(data) > 4096:
        data = data[:4096]
    with open(os.path.join(out_dir, name), "wb") as f:
        f.write(data)

def main():
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    seeds = []

    # --- raw XML seeds (no control header) ---
    seeds.append(("s01_simple.xml", b'<root a="1" b="2"><child x="y">text</child></root>'))
    seeds.append(("s02_ns.xml",
        b'<root xmlns="urn:a" xmlns:p="urn:b"><p:child p:attr="v">t</p:child></root>'))
    seeds.append(("s03_manyattrs.xml",
        b'<e a="1" b="2" c="3" d="4" e="5" f="6" g="7" h="8">x</e>'))
    seeds.append(("s04_nested.xml", b'<a><b><c><d><e>deep</e></d></c></b></a>'))
    seeds.append(("s05_cdata.xml", b'<r><![CDATA[<not> & markup]]></r>'))
    seeds.append(("s06_comment_pi.xml",
        b'<?xml version="1.0"?><!-- c --><r><?pi data?></r>'))
    seeds.append(("s07_doctype.xml",
        b'<!DOCTYPE r [<!ENTITY e "val">]><r>&e;</r>'))
    seeds.append(("s08_entity.xml",
        b'<!DOCTYPE r [<!ENTITY x "hello">]><r>pre&x;post</r>'))
    seeds.append(("s09_ws.xml", b'<r>  <a>  </a>  <b>text</b>  </r>'))
    seeds.append(("s10_empty.xml", b'<r><a/><b></b><c x="1"/></r>'))
    seeds.append(("s11_mixed.xml", b'<r>text<a>inner</a>more<b/>tail</r>'))
    seeds.append(("s12_malformed1.xml", b'<r><a>text'))
    seeds.append(("s13_malformed2.xml", b'<r a= b="2">x</r>'))
    seeds.append(("s14_malformed3.xml", b'<r><a></b></r>'))
    seeds.append(("s15_decl.xml",
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><r/>'))
    seeds.append(("s16_nsdeep.xml",
        b'<a xmlns="urn:1"><b xmlns="urn:2"><c xmlns:p="urn:3" p:x="1"/></b></a>'))
    seeds.append(("s17_attrent.xml",
        b'<!DOCTYPE r [<!ENTITY v "V">]><r a="&v;"/>'))
    seeds.append(("s18_bigtext.xml", b'<r>' + b'x' * 500 + b'</r>'))
    seeds.append(("s19_siblings.xml",
        b'<r>' + b''.join(b'<i>%d</i>' % i for i in range(20)) + b'</r>'))
    seeds.append(("s20_pi.xml", b'<r><?target key="value" other="x"?></r>'))

    # --- new: xml:lang / xml:base / xml:space ---
    seeds.append(("s21_xmlattrs.xml",
        b'<r xml:lang="en" xml:base="http://x/" xml:space="preserve">'
        b'<a xml:lang="fr">t</a></r>'))

    # --- new: ATTLIST with defaults (DEFAULTATTRS path) ---
    seeds.append(("s22_attlist.xml",
        b'<!DOCTYPE r [<!ATTLIST r a CDATA "def" b CDATA #IMPLIED '
        b'c CDATA #REQUIRED>]><r c="x"/>'))

    # --- new: parameter entity + external subset ---
    seeds.append(("s23_param.xml",
        b'<!DOCTYPE r [<!ENTITY % p "<!ENTITY q \'Q\'>">%p;]><r>&q;</r>'))

    # --- new: XInclude ---
    seeds.append(("s24_xinclude.xml",
        b'<r xmlns:xi="http://www.w3.org/2001/XInclude">'
        b'<xi:include href="x.xml" parse="xml"/></r>'))

    # --- new: schema hint (xs:schema) ---
    seeds.append(("s25_xsd.xml",
        b'<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">'
        b'<xs:element name="root" type="xs:anyType"/></xs:schema>'))

    # --- new: relaxng hint ---
    seeds.append(("s26_rng.xml",
        b'<element name="root" xmlns="http://relaxng.org/ns/structure/1.0">'
        b'<zeroOrMore><text/></zeroOrMore></element>'))

    # --- new: deep nesting with attributes ---
    seeds.append(("s27_deepattrs.xml",
        b'<a x="1"><b y="2"><c z="3"><d w="4">deep</d></c></b></a>'))

    # --- new: entity expansion (amplification) ---
    seeds.append(("s28_amplify.xml",
        b'<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa">'
        b'<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>'
        b'<r>&b;&b;&b;&b;&b;</r>'))

    # --- new: notation + unparsed entity ---
    seeds.append(("s29_notation.xml",
        b'<!DOCTYPE r [<!NOTATION n SYSTEM "n.bin">'
        b'<!ENTITY u SYSTEM "u.bin" NDATA n>]><r/>'))

    # --- new: conditional section (INCLUDE/IGNORE) ---
    seeds.append(("s30_cond.xml",
        b'<!DOCTYPE r [<!ENTITY % p "INCLUDE">'
        b'<![%p;[<!ENTITY e "E">]]>]><r>&e;</r>'))

    # --- control-mode seeds ---
    seeds.append(("s31_ctrl_simple.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<root a="1" b="2"><child x="y">text</child></root>'))

    seeds.append(("s32_ctrl_attrs.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<e a="1" b="2" c="3" d="4" e="5" f="6" g="7" h="8">x</e>'))

    seeds.append(("s33_ctrl_ns.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<root xmlns="urn:a" xmlns:p="urn:b"><p:child p:attr="v">t</p:child></root>'))

    seeds.append(("s34_ctrl_doc.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=1)
        + b'<r><a>1</a><b>2</b></r>'))

    seeds.append(("s35_ctrl_url.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=2)
        + b'<r><a x="1"/></r>'))

    seeds.append(("s36_ctrl_io.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=3)
        + b'<r><a x="1">t</a></r>'))

    seeds.append(("s37_ctrl_file.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=4)
        + b'<r><a x="1">t</a></r>'))

    seeds.append(("s38_ctrl_fd.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=5)
        + b'<r><a x="1">t</a></r>'))

    seeds.append(("s39_ctrl_walker.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=6)
        + b'<r><a x="1">t</a></r