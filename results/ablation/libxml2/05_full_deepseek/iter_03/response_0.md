## Analysis of Iteration 3 Results

Coverage jumped to **49.65% lines / 68.6% functions** — the reader walk is solid. To push further I need to:

1. **Add the missing entry points**: `xmlReaderForFile`, `xmlReaderForFd`, `xmlReaderForIO`, `xmlNewTextReaderFilename`, `xmlReaderWalker`, `xmlReaderNewWalker`, `xmlReaderNewDoc`, `xmlReaderNewFd`, `xmlReaderNewIO`, `xmlReaderNewFile`.
2. **Add schema/RelaxNG paths**: `xmlTextReaderSetSchema`, `xmlTextReaderRelaxNGSetSchema`, `xmlTextReaderSchemaValidateCtxt`, `xmlTextReaderPreservePattern`, `xmlTextReaderSetResourceLoader`, `xmlTextReaderSetMaxAmplification`, `xmlTextReaderGetErrorHandler`, `xmlTextReaderCurrentDoc`, `xmlTextReaderLocatorLineNumber`, `xmlTextReaderLocatorBaseURI`.
3. **Trigger internal hotspots**: DTD entity decls, ATTLIST defaults, XInclude, xml:lang/xml:base/xml:space, PI pseudo-attrs, CDATA, comments, deep nesting, malformed recovery.
4. **Avoid the known UAF**: never call `xmlTextReaderGetRemainder` together with `xmlTextReaderReadAttributeValue` + `xmlTextReaderClose`. I'll gate `GetRemainder` behind a dedicated flag and skip attribute-value walking when it's set.

For file/fd/IO entry points I write the payload to a temp file (or pipe) so the reader can consume it, then unlink.

```c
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
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>

/* ---- silent error handlers ---- */
static void silent_generic(void *ctx, const char *msg, ...) {
    (void)ctx; (void)msg;
}
static void silent_structured(void *ctx, const xmlError *err) {
    (void)ctx; (void)err;
}

static void free_xmlchar(xmlChar *p) { if (p) xmlFree(p); }

/* ---- attribute cursor walk ---- */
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

/* ---- node extras ---- */
static void exercise_node_extras(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1u)  free_xmlchar(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"xml"));
    if (flags & 2u)  free_xmlchar(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"x"));
    if (flags & 4u)  free_xmlchar(xmlTextReaderLookupNamespace(reader, NULL));
    if (flags & 8u)  free_xmlchar(xmlTextReaderReadString(reader));
    if (flags & 16u) free_xmlchar(xmlTextReaderReadInnerXml(reader));
    if (flags & 32u) free_xmlchar(xmlTextReaderReadOuterXml(reader));
    if (flags & 64u) {
        /* Borrowed node — inspect only, do not free. */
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
        (void)xmlTextReaderCurrentNode(reader);
    }
}

/* ---- parser props ---- */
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

/* ---- nav helpers ---- */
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

/* ---- locator probes (via error handler) ---- */
static void locator_probe(void *arg, const char *msg, xmlParserSeverities sev,
                          xmlTextReaderLocatorPtr loc) {
    (void)arg; (void)msg; (void)sev;
    if (loc != NULL) {
        (void)xmlTextReaderLocatorLineNumber(loc);
        free_xmlchar(xmlTextReaderLocatorBaseURI(loc));
    }
}

/* ---- schema / relaxng probes ---- */
static void exercise_schemas(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1u) {
        /* Build a tiny inline schema doc and try to set it. */
        static const char *xsd =
            "<?xml version=\"1.0\"?>"
            "<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\">"
            "<xs:element name=\"r\" type=\"xs:anyType\"/>"
            "</xs:schema>";
        xmlSchemaParserCtxtPtr pctxt = xmlSchemaNewMemParserCtxt(xsd, (int)strlen(xsd));
        if (pctxt != NULL) {
            xmlSchemaPtr schema = xmlSchemaParse(pctxt);
            xmlSchemaFreeParserCtxt(pctxt);
            if (schema != NULL) {
                (void)xmlTextReaderSetSchema(reader, schema);
                xmlSchemaFree(schema);
            }
        }
    }
    if (flags & 2u) {
        static const char *rng =
            "<?xml version=\"1.0\"?>"
            "<element name=\"r\" xmlns=\"http://relaxng.org/ns/structure/1.0\">"
            "<zeroOrMore><text/></zeroOrMore></element>";
        xmlRelaxNGParserCtxtPtr pctxt = xmlRelaxNGNewMemParserCtxt(rng, (int)strlen(rng));
        if (pctxt != NULL) {
            xmlRelaxNGPtr schema = xmlRelaxNGParse(pctxt);
            xmlRelaxNGFreeParserCtxt(pctxt);
            if (schema != NULL) {
                (void)xmlTextReaderRelaxNGSetSchema(reader, schema);
                xmlRelaxNGFree(schema);
            }
        }
    }
    if (flags & 4u) {
        /* Schema validation context path. */
        static const char *xsd =
            "<?xml version=\"1.0\"?>"
            "<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\">"
            "<xs:element name=\"r\" type=\"xs:anyType\"/>"
            "</xs:schema>";
        xmlSchemaParserCtxtPtr pctxt = xmlSchemaNewMemParserCtxt(xsd, (int)strlen(xsd));
        if (pctxt != NULL) {
            xmlSchemaPtr schema = xmlSchemaParse(pctxt);
            xmlSchemaFreeParserCtxt(pctxt);
            if (schema != NULL) {
                xmlSchemaValidCtxtPtr vctxt = xmlSchemaNewValidCtxt(schema);
                if (vctxt != NULL) {
                    (void)xmlTextReaderSchemaValidateCtxt(reader, vctxt, 0);
                    xmlSchemaFreeValidCtxt(vctxt);
                }
                xmlSchemaFree(schema);
            }
        }
    }
    if (flags & 8u) {
        (void)xmlTextReaderSetMaxAmplification(reader, 100);
    }
    if (flags & 16u) {
        (void)xmlTextReaderPreservePattern(reader, (const xmlChar *)"*", NULL);
    }
    if (flags & 32u) {
        xmlTextReaderErrorFunc f = NULL;
        void *arg = NULL;
        (void)xmlTextReaderGetErrorHandler(reader, &f, &arg);
    }
    if (flags & 64u) {
        /* CurrentDoc: borrowed; do NOT free. */
        xmlDocPtr d = xmlTextReaderCurrentDoc(reader);
        if (d != NULL) {
            (void)d->type;
            (void)d->children;
            (void)d->intSubset;
        }
    }
    if (flags & 128u) {
        (void)xmlTextReaderSetResourceLoader(reader, NULL, NULL);
    }
}

/* ---- main reader walk ---- */
static void run_reader(xmlTextReaderPtr reader, unsigned mode_flags,
                        unsigned attr_flags, unsigned extra_flags,
                        unsigned prop_flags, unsigned nav_flags,
                        unsigned schema_flags, int allow_remainder) {
    if (reader == NULL) return;

    xmlTextReaderSetErrorHandler(reader, locator_probe, NULL);
    xmlTextReaderSetStructuredErrorHandler(reader, silent_structured, NULL);

    if (schema_flags) exercise_schemas(reader, schema_flags);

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

        if ((iter & 7u) == 0) exercise_props(reader, prop_flags);
    }

    (void)xmlTextReaderReadState(reader);
    (void)xmlTextReaderByteConsumed(reader);
    (void)xmlTextReaderGetLastError(reader);
    (void)xmlTextReaderIsValid(reader);
    (void)xmlTextReaderStandalone(reader);
    (void)xmlTextReaderConstEncoding(reader);
    (void)xmlTextReaderConstXmlVersion(reader);

    (void)xmlTextReaderPreserve(reader);

    /* GetRemainder is only safe when we did NOT walk attribute values
     * and will NOT call Close afterwards (known upstream UAF). */
    if (allow_remainder) {
        free_xmlchar(xmlTextReaderGetRemainder(reader));
        xmlFreeTextReader(reader);
        return;
    }

    (void)xmlTextReaderClose(reader);
    xmlFreeTextReader(reader);
}

/* ---- IO callbacks for xmlReaderForIO ---- */
static int io_read(void *ctx, char *buf, int len) {
    FILE *f = (FILE *)ctx;
    if (f == NULL || len <= 0) return 0;
    size_t n = fread(buf, 1, (size_t)len, f);
    return (int)n;
}
static int io_close(void *ctx) {
    FILE *f = (FILE *)ctx;
    if (f) fclose(f);
    return 0;
}

/* ---- temp file helper ---- */
static char *write_temp(const uint8_t *data, size_t len) {
    char tmpl[] = "/tmp/xrfzXXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) return NULL;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) { close(fd); unlink(tmpl); return NULL; }
        off += (size_t)w;
    }
    close(fd);
    return strdup(tmpl);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) return 0;

    int control_mode = (data[0] == 0xF7);

    const uint8_t *payload;
    size_t payload_len;
    unsigned mode_flags = 0x7F, attr_flags = 0xFF, extra_flags = 0xFF;
    unsigned prop_flags = 0x0F, nav_flags = 0xFF, schema_flags = 0;
    unsigned entry_sel = 0;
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

    /* GetRemainder is only safe when we skip attribute-value walking. */
    int allow_remainder = ((entry_sel & 0x80u) != 0) && ((attr_flags & 0x80u) == 0);

    xmlTextReaderPtr reader = NULL;
    char *tmpfile_path = NULL;
    FILE *tmpfp = NULL;

    switch (entry_sel & 0x0Fu) {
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
    case 3:
        /* xmlReaderForFile */
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            reader = xmlReaderForFile(tmpfile_path, NULL, options);
        }
        break;
    case 4:
        /* xmlNewTextReaderFilename */
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            reader = xmlNewTextReaderFilename(tmpfile_path);
        }
        break;
    case 5:
        /* xmlReaderForFd */
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            int fd = open(tmpfile_path, O_RDONLY);
            if (fd >= 0) {
                reader = xmlReaderForFd(fd, NULL, NULL, options);
                /* reader owns fd? xmlReaderForFd does NOT close fd on
                 * failure; on success xmlFreeTextReader closes it. */
                if (reader == NULL) close(fd);
            }
        }
        break;
    case 6:
        /* xmlReaderForIO */
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            tmpfp = fopen(tmpfile_path, "rb");
            if (tmpfp != NULL) {
                reader = xmlReaderForIO(io_read, io_close, tmpfp,
                                        NULL, NULL, options);
                if (reader == NULL) { fclose(tmpfp); tmpfp = NULL; }
            }
        }
        break;
    case 7:
        /* xmlReaderWalker over a parsed doc */
        {
            xmlDocPtr doc = xmlReadMemory((const char *)payload,
                                          (int)payload_len, NULL, NULL,
                                          options);
            if (doc != NULL) {
                reader = xmlReaderWalker(doc);
                if (reader == NULL) xmlFreeDoc(doc);
                /* xmlReaderWalker takes ownership of doc. */
            }
        }
        break;
    case 8:
        /* xmlReaderNewMemory reuse */
        {
            xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
            if (r2 != NULL) {
                if (xmlReaderNewMemory(r2, (const char *)payload,
                                       (int)payload_len, NULL, NULL,
                                       options) == 0) {
                    reader = r2;
                } else {
                    xmlFreeTextReader(r2);
                }
            }
        }
        break;
    case 9:
        /* xmlReaderNewDoc reuse */
        {
            xmlDocPtr doc = xmlReadMemory((const char *)payload,
                                          (int)payload_len, NULL, NULL,
                                          options);
            if (doc != NULL) {
                xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
                if (r2 != NULL) {
                    if (xmlReaderNewDoc(r2, doc, NULL, NULL, options) == 0) {
                        reader = r2;
                        doc = NULL; /* ownership transferred */
                    } else {
                        xmlFreeTextReader(r2);
                    }
                }
                if (doc != NULL) xmlFreeDoc(doc);
            }
        }
        break;
    case 10:
        /* xmlReaderNewWalker reuse */
        {
            xmlDocPtr doc = xmlReadMemory((const char *)payload,
                                          (int)payload_len, NULL, NULL,
                                          options);
            if (doc != NULL) {
                xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
                if (r2 != NULL) {
                    if (xmlReaderNewWalker(r2, doc) == 0) {
                        reader = r2;
                        doc = NULL;
                    } else {
                        xmlFreeTextReader(r2);
                    }
                }
                if (doc != NULL) xmlFreeDoc(doc);
            }
        }
        break;
    case 11:
        /* xmlReaderNewFile reuse */
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
            if (r2 != NULL) {
                if (xmlReaderNewFile(r2, tmpfile_path, NULL, options) == 0) {
                    reader = r2;
                } else {
                    xmlFreeTextReader(r2);
                }
            }
        }
        break;
    case 12:
        /* xmlReaderNewFd reuse */
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            int fd = open(tmpfile_path, O_RDONLY);
            if (fd >= 0) {
                xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
                if (r2 != NULL) {
                    if (xmlReaderNewFd(r2, fd, NULL, NULL, options) == 0) {
                        reader = r2;
                    } else {
                        xmlFreeTextReader(r2);
                        close(fd);
                    }
                } else {
                    close(fd);
                }
            }
        }
        break;
    case 13:
        /* xmlReaderNewIO reuse */
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            tmpfp = fopen(tmpfile_path, "rb");
            if (tmpfp != NULL) {
                xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
                if (r2 != NULL) {
                    if (xmlReaderNewIO(r2, io_read, io_close, tmpfp,
                                       NULL, NULL, options) == 0) {
                        reader = r2;
                        tmpfp = NULL; /* ownership transferred */
                    } else {
                        xmlFreeTextReader(r2);
                    }
                }
                if (tmpfp != NULL) { fclose(tmpfp); tmpfp = NULL; }
            }
        }
        break;
    default:
        reader = xmlReaderForMemory((const char *)payload, (int)payload_len,
                                    NULL, NULL, options);
        break;
    }

    if (reader != NULL) {
        run_reader(reader, mode_flags, attr_flags, extra_flags,
                   prop_flags, nav_flags, schema_flags, allow_remainder);
    }

    if (tmpfp != NULL) fclose(tmpfp);
    if (tmpfile_path != NULL) {
        unlink(tmpfile_path);
        free(tmpfile_path);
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

    # ---- raw XML seeds (no control header) ----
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

    # ---- new raw seeds targeting internal hotspots ----
    # ATTLIST with defaults (xmlParseEntityDecl / xmlParseAttlistDecl)
    seeds.append(("s21_attlist.xml",
        b'<!DOCTYPE r [<!ATTLIST r a CDATA "def" b CDATA #IMPLIED '
        b'c (x|y) "x" d CDATA #REQUIRED>]><r/>'))
    # xml:lang / xml:base / xml:space
    seeds.append(("s22_xmlattrs.xml",
        b'<r xml:lang="en" xml:base="http://e.org/" xml:space="preserve">'
        b'<a xml:lang="fr">t</a></r>'))
    # XInclude
    seeds.append(("s23_xinclude.xml",
        b'<r xmlns:xi="http://www.w3.org/2001/XInclude">'
        b'<xi:include href="missing.xml" parse="xml"/></r>'))
    # Parameter entity + external subset
    seeds.append(("s24_param.xml",
        b'<!DOCTYPE r [<!ENTITY % p "<!ENTITY e \'v\'>">%p;]><r>&e;</r>'))
    # Nested entity expansion
    seeds.append(("s25_nested_ent.xml",
        b'<!DOCTYPE r [<!ENTITY a "A"><!ENTITY b "&a;&a;">]><r>&b;</r>'))
    # Element content model
    seeds.append(("s26_elemdecl.xml",
        b'<!DOCTYPE r [<!ELEMENT r (a,b*)><!ELEMENT a (#PCDATA)>'
        b'<!ELEMENT b EMPTY>]><r><a>x</a><b/><b/></r>'))
    # Notation + unparsed entity
    seeds.append(("s27_notation.xml",
        b'<!DOCTYPE r [<!NOTATION n SYSTEM "n.bin">'
        b'<!ENTITY u SYSTEM "u.bin" NDATA n>]><r/>'))
    # Conditional section (external subset only, but try)
    seeds.append(("s28_cond.xml",
        b'<!DOCTYPE r [<![INCLUDE[<!ENTITY e "v">]]>]><r>&e;</r>'))
    # Deep nesting for xmlParseStartTag2
    seeds.append(("s29_deep.xml",
        b'<a>' * 40 + b'x' + b'</a>' * 40))
    # Many attributes on one element
    seeds.append(("s30_wideattrs.xml",
        b'<e ' + b' '.join(b'a%d="v%d"' % (i, i) for i in range(30)) + b'/>'))
    # Namespace-heavy
    seeds.append(("s31_nsheavy.xml",
        b'<r xmlns:a="urn:a" xmlns:b="urn:b" xmlns:c="urn:c">'
        b'<a:x b:y="1" c:z="2"><b:w/></a:x></r>'))
    # Comment with dashes
    seeds.append(("s32_comment.xml",
        b'<r><!-- a - b -- c --><a/></r>'))
    # CDATA with brackets
    seeds.append(("s33_cdata2.xml",
        b'<r><![CDATA[]]]]><![CDATA[>]]></r>'))
    # PI with pseudo-attributes
    seeds.append(("s34_pi2.xml",
        b'<?xml-stylesheet type="text/xsl" href="s.xsl"?><r/>'))

    # ---- control-mode seeds ----
    # entry=0 memory
    seeds.append(("s35_ctrl_mem.bin",
        ctrl(entry=0) + b'<root a="1" b="2"><child x="y">text</child></root>'))
    # entry=1 doc
    seeds.append(("s36_ctrl_doc.bin",
        ctrl(entry=1) + b'<r><a>1</a><b>2</b></r>'))
    # entry=2 url
    seeds.append(("s37_ctrl_url.bin",
        ctrl(entry=2) + b'<r><a x="1"/></r>'))
    # entry=3 file
    seeds.append(("s38_ctrl_file.bin",
        ctrl(entry=3) + b'<r><a x="1">t</a></r>'))
    # entry=4 filename
    seeds.append(("s39_ctrl_filename.bin",
        ctrl