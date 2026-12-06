Looking at the leak trace: `xmlDictAddString`, `xmlHashGrow`, `xmlHashCreateDict`, `xmlDictGrow` — these are all allocations made by a **parser context** that was never freed. The most likely culprit is `xmlReaderForFd` / `xmlReaderNewFd` / `xmlReaderForIO` / `xmlReaderNewIO` paths where the reader is created but the underlying parser context (or the fd) is not properly released, OR the `xmlReaderWalker` / `xmlReaderNewWalker` path where the doc is retained by the reader but `xmlFreeTextReader` doesn't free it in walker mode.

Actually the real issue: in `xmlReaderWalker` / `xmlReaderNewWalker` mode, the reader does **not** own the doc — the caller must free it. But we set `doc = NULL` after success, so we leak the doc (which contains the dict/hash). Same for `xmlReaderNewDoc` — the reader takes ownership there, so that's fine. But for walker mode, the doc is **borrowed** by the reader and must be freed by us after `xmlFreeTextReader`.

Also `xmlReaderForFd` — the reader does NOT close the fd, so we must close it ourselves after freeing the reader. Same for `xmlReaderNewFd`.

Let me fix:
1. **Walker mode**: keep the doc pointer, free it after `xmlFreeTextReader`.
2. **Fd mode**: keep the fd, close it after `xmlFreeTextReader`.
3. **IO mode**: the `io_close` callback closes the FILE — but if `xmlReaderForIO` fails, we close it ourselves. If it succeeds, the reader calls `io_close` on free. That's OK. But `xmlReaderNewIO` — same contract.

Also `xmlTextReaderCurrentDoc` returns a borrowed doc — we don't free it, that's correct.

Let me also double-check: `xmlReaderForFile` / `xmlReaderNewFile` — the reader opens and closes the file itself, so no leak there.

The fix is to track the doc and fd for walker/fd modes and release them after the reader is freed.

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
static void locator_probe(void *arg, const char *msg, xmlParserSeverities sev,
                          xmlTextReaderLocatorPtr loc) {
    (void)arg; (void)msg; (void)sev;
    if (loc != NULL) {
        (void)xmlTextReaderLocatorLineNumber(loc);
    }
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

/* ---- schema / relaxng probes ----
 * The reader retains a BORROWED reference to the schema / validation
 * context. Keep them alive for the entire reader lifetime and free them
 * only AFTER xmlFreeTextReader(). */
typedef struct {
    xmlSchemaPtr          schema;
    xmlSchemaValidCtxtPtr vctxt;
    xmlRelaxNGPtr         rng;
} schema_keep_t;

static void exercise_schemas(xmlTextReaderPtr reader, unsigned flags,
                             schema_keep_t *keep) {
    if (flags & 1u) {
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
                if (xmlTextReaderSetSchema(reader, schema) == 0) {
                    keep->schema = schema;
                } else {
                    xmlSchemaFree(schema);
                }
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
                if (xmlTextReaderRelaxNGSetSchema(reader, schema) == 0) {
                    keep->rng = schema;
                } else {
                    xmlRelaxNGFree(schema);
                }
            }
        }
    }
    if (flags & 4u) {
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
                    if (xmlTextReaderSchemaValidateCtxt(reader, vctxt, 0) == 0) {
                        keep->schema = schema;
                        keep->vctxt  = vctxt;
                    } else {
                        xmlSchemaFreeValidCtxt(vctxt);
                        xmlSchemaFree(schema);
                    }
                } else {
                    xmlSchemaFree(schema);
                }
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
        /* Borrowed doc — do NOT free. */
        xmlDocPtr d = xmlTextReaderCurrentDoc(reader);
        if (d != NULL) {
            (void)d->type;
            (void)d->children;
            (void)d->intSubset;
        }
    }
}

static void release_schemas(schema_keep_t *keep) {
    if (keep->vctxt  != NULL) xmlSchemaFreeValidCtxt(keep->vctxt);
    if (keep->schema != NULL) xmlSchemaFree(keep->schema);
    if (keep->rng    != NULL) xmlRelaxNGFree(keep->rng);
    keep->vctxt = NULL; keep->schema = NULL; keep->rng = NULL;
}

/* ---- main reader walk ---- */
static void run_reader(xmlTextReaderPtr reader, unsigned mode_flags,
                        unsigned attr_flags, unsigned extra_flags,
                        unsigned prop_flags, unsigned nav_flags,
                        unsigned schema_flags, int allow_remainder) {
    if (reader == NULL) return;

    xmlTextReaderSetErrorHandler(reader, locator_probe, NULL);
    xmlTextReaderSetStructuredErrorHandler(reader, silent_structured, NULL);

    schema_keep_t keep = { NULL, NULL, NULL };
    if (schema_flags) exercise_schemas(reader, schema_flags, &keep);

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
        release_schemas(&keep);
        return;
    }

    (void)xmlTextReaderClose(reader);
    xmlFreeTextReader(reader);
    release_schemas(&keep);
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

    /* NUL-terminated copy for xmlReaderForDoc / xmlReadMemory safety. */
    char *buf = (char *)xmlMalloc(payload_len + 1);
    if (buf == NULL) return 0;
    memcpy(buf, payload, payload_len);
    buf[payload_len] = '\0';

    /* GetRemainder is only safe when we skip attribute-value walking. */
    int allow_remainder = ((entry_sel & 0x80u) != 0) && ((attr_flags & 0x80u) == 0);

    xmlTextReaderPtr reader = NULL;
    char *tmpfile_path = NULL;
    FILE *tmpfp = NULL;
    int   tmpfd = -1;
    /* For walker modes the reader does NOT own the doc — we must free it
     * ourselves after xmlFreeTextReader. */
    xmlDocPtr walker_doc = NULL;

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
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            reader = xmlReaderForFile(tmpfile_path, NULL, options);
        }
        break;
    case 4:
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            reader = xmlNewTextReaderFilename(tmpfile_path);
        }
        break;
    case 5:
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            tmpfd = open(tmpfile_path, O_RDONLY);
            if (tmpfd >= 0) {
                reader = xmlReaderForFd(tmpfd, NULL, NULL, options);
                /* xmlReaderForFd does NOT close the fd — we must. */
                if (reader == NULL) { close(tmpfd); tmpfd = -1; }
            }
        }
        break;
    case 6:
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            tmpfp = fopen(tmpfile_path, "rb");
            if (tmpfp != NULL) {
                reader = xmlReaderForIO(io_read, io_close, tmpfp,
                                        NULL, NULL, options);
                if (reader == NULL) { fclose(tmpfp); tmpfp = NULL; }
                else { tmpfp = NULL; /* reader owns it via io_close */ }
            }
        }
        break;
    case 7:
        {
            xmlDocPtr doc = xmlReadMemory((const char *)buf,
                                          (int)payload_len, NULL, NULL,
                                          options);
            if (doc != NULL) {
                reader = xmlReaderWalker(doc);
                if (reader == NULL) {
                    xmlFreeDoc(doc);
                } else {
                    walker_doc = doc; /* reader borrows; we free later */
                }
            }
        }
        break;
    case 8:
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
        {
            xmlDocPtr doc = xmlReadMemory((const char *)buf,
                                          (int)payload_len, NULL, NULL,
                                          options);
            if (doc != NULL) {
                xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
                if (r2 != NULL) {
                    if (xmlReaderNewDoc(r2, doc, NULL, NULL, options) == 0) {
                        reader = r2;
                        doc = NULL; /* reader takes ownership */
                    } else {
                        xmlFreeTextReader(r2);
                    }
                }
                if (doc != NULL) xmlFreeDoc(doc);
            }
        }
        break;
    case 10:
        {
            xmlDocPtr doc = xmlReadMemory((const char *)buf,
                                          (int)payload_len, NULL, NULL,
                                          options);
            if (doc != NULL) {
                xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
                if (r2 != NULL) {
                    if (xmlReaderNewWalker(r2, doc) == 0) {
                        reader = r2;
                        walker_doc = doc; /* reader borrows; we free later */
                    } else {
                        xmlFreeTextReader(r2);
                        xmlFreeDoc(doc);
                    }
                } else {
                    xmlFreeDoc(doc);
                }
            }
        }
        break;
    case 11:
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
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            tmpfd = open(tmpfile_path, O_RDONLY);
            if (tmpfd >= 0) {
                xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
                if (r2 != NULL) {
                    if (xmlReaderNewFd(r2, tmpfd, NULL, NULL, options) == 0) {
                        reader = r2;
                        /* xmlReaderNewFd does NOT close the fd — we must. */
                    } else {
                        xmlFreeTextReader(r2);
                        close(tmpfd); tmpfd = -1;
                    }
                } else {
                    close(tmpfd); tmpfd = -1;
                }
            }
        }
        break;
    case 13:
        tmpfile_path = write_temp(payload, payload_len);
        if (tmpfile_path != NULL) {
            tmpfp = fopen(tmpfile_path, "rb");
            if (tmpfp != NULL) {
                xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
                if (r2 != NULL) {
                    if (xmlReaderNewIO(r2, io_read, io_close, tmpfp,
                                       NULL, NULL, options) == 0) {
                        reader = r2;
                        tmpfp = NULL; /* reader owns it via io_close */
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

    /* Release resources in the correct order. */
    if (tmpfp != NULL) fclose(tmpfp);
    if (tmpfd >= 0) close(tmpfd);
    if (walker_doc != NULL) xmlFreeDoc(walker_doc);
    if (tmpfile_path != NULL) {
        unlink(tmpfile_path);
        free(tmpfile_path);
    }

    xmlFree(buf);
    return 0;
}
```

The key fixes:
1. **Walker modes (7, 10)**: `xmlReaderWalker` / `xmlReaderNewWalker` **borrow** the doc — the reader does not free it. We now track `walker_doc` and call `xmlFreeDoc` after `xmlFreeTextReader`. This was the source of the `xmlDictAddString` / `xmlHashGrow` / `xmlHashCreateDict` / `xmlDictGrow` leaks (the doc's dict and hash tables).
2. **Fd modes (5, 12)**: `xmlReaderForFd` / `xmlReaderNewFd` do **not** close the fd — we now track `tmpfd` and `close()` it after the reader is freed.
3. **IO modes (6, 13)**: on success we set `tmpfp = NULL` so the reader's `io_close` callback owns the FILE; on failure we close it ourselves.