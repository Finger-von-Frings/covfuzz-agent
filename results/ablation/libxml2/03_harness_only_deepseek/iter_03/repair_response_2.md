```c
#include <libxml/xmlreader.h>
#include <libxml/parser.h>
#include <libxml/xmlmemory.h>
#include <libxml/tree.h>
#include <libxml/xmlIO.h>
#include <libxml/relaxng.h>
#include <libxml/xmlschemas.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

/* Silence error output so stderr stays clean under fuzzing. */
static void silent_error(void *ctx, const char *msg, ...) {
    (void)ctx;
    (void)msg;
}

static void silent_structured(void *ctx, const xmlError *err) {
    (void)ctx;
    (void)err;
}

/* Free a non-const xmlChar* returned by reader APIs. */
static void free_xmlchar(xmlChar *p) {
    if (p != NULL) {
        xmlFree(p);
    }
}

/* Exercise the attribute cursor on the current node. */
static void exercise_attributes(xmlTextReaderPtr reader, unsigned flags) {
    int count = xmlTextReaderAttributeCount(reader);
    if (count < 0) {
        count = 0;
    }
    if (count > 64) {
        count = 64;
    }

    (void)xmlTextReaderHasAttributes(reader);

    /* Move to first / iterate. */
    if (xmlTextReaderMoveToFirstAttribute(reader) == 1) {
        unsigned iter = 0;
        do {
            (void)xmlTextReaderNodeType(reader);
            (void)xmlTextReaderDepth(reader);
            (void)xmlTextReaderIsDefault(reader);
            (void)xmlTextReaderIsNamespaceDecl(reader);
            (void)xmlTextReaderQuoteChar(reader);
            (void)xmlTextReaderHasValue(reader);

            /* Const accessors (borrowed). */
            (void)xmlTextReaderConstName(reader);
            (void)xmlTextReaderConstLocalName(reader);
            (void)xmlTextReaderConstNamespaceUri(reader);
            (void)xmlTextReaderConstPrefix(reader);
            (void)xmlTextReaderConstValue(reader);
            (void)xmlTextReaderConstBaseUri(reader);
            (void)xmlTextReaderConstXmlLang(reader);

            /* Non-const accessors (must free). */
            if (flags & 1) {
                free_xmlchar(xmlTextReaderName(reader));
                free_xmlchar(xmlTextReaderLocalName(reader));
                free_xmlchar(xmlTextReaderNamespaceUri(reader));
                free_xmlchar(xmlTextReaderPrefix(reader));
                free_xmlchar(xmlTextReaderValue(reader));
                free_xmlchar(xmlTextReaderBaseUri(reader));
                free_xmlchar(xmlTextReaderXmlLang(reader));
            }

            /* Read attribute value (advances into value node). */
            if (flags & 2) {
                if (xmlTextReaderReadAttributeValue(reader) == 1) {
                    (void)xmlTextReaderConstValue(reader);
                    free_xmlchar(xmlTextReaderValue(reader));
                    free_xmlchar(xmlTextReaderReadString(reader));
                }
            }

            /* Get attribute by name / ns / index. */
            if (flags & 4) {
                const xmlChar *nm = xmlTextReaderConstName(reader);
                if (nm != NULL) {
                    free_xmlchar(xmlTextReaderGetAttribute(reader, nm));
                }
                const xmlChar *ln = xmlTextReaderConstLocalName(reader);
                const xmlChar *ns = xmlTextReaderConstNamespaceUri(reader);
                if (ln != NULL) {
                    free_xmlchar(xmlTextReaderGetAttributeNs(reader, ln, ns));
                }
            }

            if (flags & 8) {
                free_xmlchar(xmlTextReaderGetAttributeNo(reader, (int)(iter % 8)));
            }

            /* Move by name / ns. */
            if (flags & 16) {
                const xmlChar *nm = xmlTextReaderConstName(reader);
                if (nm != NULL) {
                    (void)xmlTextReaderMoveToAttribute(reader, nm);
                }
            }
            if (flags & 32) {
                const xmlChar *ln = xmlTextReaderConstLocalName(reader);
                const xmlChar *ns = xmlTextReaderConstNamespaceUri(reader);
                if (ln != NULL) {
                    (void)xmlTextReaderMoveToAttributeNs(reader, ln, ns);
                }
            }
            if (flags & 64) {
                (void)xmlTextReaderMoveToAttributeNo(reader, (int)(iter % 8));
            }

            /* Lookup namespace for prefix. */
            if (flags & 128) {
                const xmlChar *pfx = xmlTextReaderConstPrefix(reader);
                free_xmlchar(xmlTextReaderLookupNamespace(reader, pfx));
            }

            iter++;
        } while (iter < 64 && xmlTextReaderMoveToNextAttribute(reader) == 1);

        (void)xmlTextReaderMoveToElement(reader);
    }
}

/* Exercise node-level accessors and skip/seek operations. */
static void exercise_node(xmlTextReaderPtr reader, unsigned flags) {
    (void)xmlTextReaderNodeType(reader);
    (void)xmlTextReaderDepth(reader);
    (void)xmlTextReaderIsEmptyElement(reader);
    (void)xmlTextReaderHasValue(reader);
    (void)xmlTextReaderReadState(reader);
    (void)xmlTextReaderIsValid(reader);
    (void)xmlTextReaderStandalone(reader);
    (void)xmlTextReaderGetParserLineNumber(reader);
    (void)xmlTextReaderGetParserColumnNumber(reader);
    (void)xmlTextReaderByteConsumed(reader);

    (void)xmlTextReaderConstName(reader);
    (void)xmlTextReaderConstLocalName(reader);
    (void)xmlTextReaderConstNamespaceUri(reader);
    (void)xmlTextReaderConstPrefix(reader);
    (void)xmlTextReaderConstValue(reader);
    (void)xmlTextReaderConstBaseUri(reader);
    (void)xmlTextReaderConstXmlLang(reader);
    (void)xmlTextReaderConstEncoding(reader);
    (void)xmlTextReaderConstXmlVersion(reader);

    if (flags & 1) {
        free_xmlchar(xmlTextReaderName(reader));
        free_xmlchar(xmlTextReaderLocalName(reader));
        free_xmlchar(xmlTextReaderNamespaceUri(reader));
        free_xmlchar(xmlTextReaderPrefix(reader));
        free_xmlchar(xmlTextReaderValue(reader));
        free_xmlchar(xmlTextReaderBaseUri(reader));
        free_xmlchar(xmlTextReaderXmlLang(reader));
    }

    if (flags & 2) {
        free_xmlchar(xmlTextReaderReadString(reader));
    }
    if (flags & 4) {
        free_xmlchar(xmlTextReaderReadInnerXml(reader));
    }
    if (flags & 8) {
        free_xmlchar(xmlTextReaderReadOuterXml(reader));
    }

    if (flags & 16) {
        /* Expand returns borrowed node owned by reader. */
        xmlNodePtr node = xmlTextReaderExpand(reader);
        if (node != NULL) {
            (void)node->type;
            (void)node->name;
        }
        xmlNodePtr cur = xmlTextReaderCurrentNode(reader);
        if (cur != NULL) {
            (void)cur->type;
        }
    }

    if (flags & 32) {
        /* Preserve returns borrowed node; do not free. */
        (void)xmlTextReaderPreserve(reader);
    }

    if (flags & 64) {
        /* Lookup namespace for a few prefixes. */
        free_xmlchar(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"xml"));
        free_xmlchar(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"x"));
        free_xmlchar(xmlTextReaderLookupNamespace(reader, NULL));
    }

    if (flags & 128) {
        /* Const string interning. */
        (void)xmlTextReaderConstString(reader, (const xmlChar *)"test");
    }
}

/* Locator-aware error callback. Signature must match xmlTextReaderErrorFunc:
 *   void (*)(void *arg, const char *msg, xmlParserSeverities severity,
 *            xmlTextReaderLocatorPtr locator)
 * xmlParserSeverities is an enum, so use the exact type. */
static void locator_error_cb(void *arg, const char *msg,
                             xmlParserSeverities severity,
                             xmlTextReaderLocatorPtr locator) {
    (void)arg;
    (void)msg;
    (void)severity;
    if (locator != NULL) {
        (void)xmlTextReaderLocatorLineNumber(locator);
        xmlChar *base = xmlTextReaderLocatorBaseURI(locator);
        free_xmlchar(base);
    }
}

/* Exercise schema-related APIs (RelaxNG / XSD). */
static void exercise_schema(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1) {
        /* RelaxNG schema from a tiny inline grammar. */
        static const char rng[] =
            "<element name=\"a\" xmlns=\"http://relaxng.org/ns/structure/1.0\">"
            "<empty/></element>";
        xmlRelaxNGParserCtxtPtr pctxt =
            xmlRelaxNGNewMemParserCtxt(rng, (int)(sizeof(rng) - 1));
        if (pctxt != NULL) {
            xmlRelaxNGSetParserErrors(pctxt, NULL, NULL, NULL);
            xmlRelaxNGPtr parsed = xmlRelaxNGParse(pctxt);
            if (parsed != NULL) {
                (void)xmlTextReaderRelaxNGSetSchema(reader, parsed);
                xmlRelaxNGFree(parsed);
            }
            xmlRelaxNGFreeParserCtxt(pctxt);
        }
    }
    if (flags & 2) {
        /* XSD schema from a tiny inline schema. */
        static const char xsd[] =
            "<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\">"
            "<xs:element name=\"a\" type=\"xs:string\"/></xs:schema>";
        xmlSchemaParserCtxtPtr pctxt =
            xmlSchemaNewMemParserCtxt(xsd, (int)(sizeof(xsd) - 1));
        if (pctxt != NULL) {
            xmlSchemaSetParserErrors(pctxt, NULL, NULL, NULL);
            xmlSchemaPtr schema = xmlSchemaParse(pctxt);
            if (schema != NULL) {
                (void)xmlTextReaderSetSchema(reader, schema);
                xmlSchemaFree(schema);
            }
            xmlSchemaFreeParserCtxt(pctxt);
        }
    }
}

/* Exercise preserve pattern API. */
static void exercise_preserve_pattern(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1) {
        (void)xmlTextReaderPreservePattern(reader, (const xmlChar *)"a", NULL);
    }
    if (flags & 2) {
        (void)xmlTextReaderPreservePattern(reader, (const xmlChar *)"*", NULL);
    }
    if (flags & 4) {
        (void)xmlTextReaderPreservePattern(reader, (const xmlChar *)"//x", NULL);
    }
}

/* Exercise error handler getter. */
static void exercise_error_handler(xmlTextReaderPtr reader) {
    xmlTextReaderErrorFunc f = NULL;
    void *arg = NULL;
    (void)xmlTextReaderGetErrorHandler(reader, &f, &arg);
}

/* Exercise resource loader setter. */
static void exercise_resource_loader(xmlTextReaderPtr reader) {
    (void)xmlTextReaderSetResourceLoader(reader, NULL, NULL);
}

/* Exercise CurrentDoc (borrowed doc; do not free). */
static void exercise_current_doc(xmlTextReaderPtr reader) {
    xmlDocPtr doc = xmlTextReaderCurrentDoc(reader);
    if (doc != NULL) {
        (void)doc->type;
        (void)doc->version;
    }
}

/* Exercise walker-based reader. */
static void exercise_walker(xmlDocPtr doc, unsigned flags) {
    if (doc == NULL) {
        return;
    }
    xmlTextReaderPtr w = xmlReaderWalker(doc);
    if (w == NULL) {
        return;
    }
    unsigned iter = 0;
    while (iter < 32) {
        int r = xmlTextReaderRead(w);
        if (r != 1) {
            break;
        }
        (void)xmlTextReaderNodeType(w);
        (void)xmlTextReaderConstName(w);
        if (flags & 1) {
            free_xmlchar(xmlTextReaderName(w));
        }
        iter++;
    }
    xmlFreeTextReader(w);
}

/* Exercise xmlReaderNewWalker on an existing reader. */
static void exercise_new_walker(xmlDocPtr doc, unsigned flags) {
    if (doc == NULL) {
        return;
    }
    xmlTextReaderPtr r = xmlNewTextReader(NULL, NULL);
    if (r == NULL) {
        return;
    }
    if (xmlReaderNewWalker(r, doc) == 0) {
        unsigned iter = 0;
        while (iter < 16) {
            int rr = xmlTextReaderRead(r);
            if (rr != 1) {
                break;
            }
            (void)xmlTextReaderNodeType(r);
            if (flags & 1) {
                free_xmlchar(xmlTextReaderName(r));
            }
            iter++;
        }
    }
    xmlFreeTextReader(r);
}

/* Exercise xmlReaderNewMemory on an existing reader. */
static void exercise_new_memory(const char *buf, int len, unsigned flags) {
    xmlTextReaderPtr r = xmlNewTextReader(NULL, NULL);
    if (r == NULL) {
        return;
    }
    int opts = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    if (flags & 1) opts |= XML_PARSE_RECOVER;
    if (xmlReaderNewMemory(r, buf, len, NULL, NULL, opts) == 0) {
        unsigned iter = 0;
        while (iter < 16) {
            int rr = xmlTextReaderRead(r);
            if (rr != 1) {
                break;
            }
            (void)xmlTextReaderNodeType(r);
            if (flags & 2) {
                free_xmlchar(xmlTextReaderName(r));
            }
            iter++;
        }
    }
    xmlFreeTextReader(r);
}

static void exercise_new_doc(xmlDocPtr doc, unsigned flags) {
    if (doc == NULL) {
        return;
    }
    xmlTextReaderPtr r = xmlNewTextReader(NULL, NULL);
    if (r == NULL) {
        return;
    }
    int opts = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    if (xmlReaderNewDoc(r, doc, NULL, NULL, opts) == 0) {
        unsigned iter = 0;
        while (iter < 16) {
            int rr = xmlTextReaderRead(r);
            if (rr != 1) {
                break;
            }
            (void)xmlTextReaderNodeType(r);
            if (flags & 1) {
                free_xmlchar(xmlTextReaderName(r));
            }
            iter++;
        }
    }
    xmlFreeTextReader(r);
}

/* Exercise xmlReaderForDoc. */
static void exercise_for_doc(xmlDocPtr doc, unsigned flags) {
    (void)doc;
    int opts = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    xmlTextReaderPtr r = xmlReaderForDoc((const xmlChar *)"<a/>", NULL, NULL, opts);
    if (r != NULL) {
        unsigned iter = 0;
        while (iter < 8) {
            int rr = xmlTextReaderRead(r);
            if (rr != 1) {
                break;
            }
            (void)xmlTextReaderNodeType(r);
            if (flags & 1) {
                free_xmlchar(xmlTextReaderName(r));
            }
            iter++;
        }
        xmlFreeTextReader(r);
    }
}

/* Custom IO read callback for xmlReaderForIO. */
static int io_read_cb(void *ctx, char *buffer, int len) {
    const char **src = (const char **)ctx;
    if (src == NULL || *src == NULL || len <= 0) {
        return 0;
    }
    size_t avail = strlen(*src);
    if (avail == 0) {
        return 0;
    }
    int n = (int)(avail < (size_t)len ? avail : (size_t)len);
    memcpy(buffer, *src, (size_t)n);
    *src += n;
    return n;
}

static int io_close_cb(void *ctx) {
    (void)ctx;
    return 0;
}

static void exercise_for_io(const char *buf, unsigned flags) {
    const char *src = buf;
    int opts = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    xmlTextReaderPtr r = xmlReaderForIO(io_read_cb, io_close_cb, (void *)&src,
                                        NULL, NULL, opts);
    if (r != NULL) {
        unsigned iter = 0;
        while (iter < 16) {
            int rr = xmlTextReaderRead(r);
            if (rr != 1) {
                break;
            }
            (void)xmlTextReaderNodeType(r);
            if (flags & 1) {
                free_xmlchar(xmlTextReaderName(r));
            }
            iter++;
        }
        xmlFreeTextReader(r);
    }
}

static void exercise_new_io(const char *buf, unsigned flags) {
    xmlTextReaderPtr r = xmlNewTextReader(NULL, NULL);
    if (r == NULL) {
        return;
    }
    const char *src = buf;
    int opts = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    if (xmlReaderNewIO(r, io_read_cb, io_close_cb, (void *)&src, NULL, NULL, opts) == 0) {
        unsigned iter = 0;
        while (iter < 16) {
            int rr = xmlTextReaderRead(r);
            if (rr != 1) {
                break;
            }
            (void)xmlTextReaderNodeType(r);
            if (flags & 1) {
                free_xmlchar(xmlTextReaderName(r));
            }
            iter++;
        }
    }
    xmlFreeTextReader(r);
}

/* Exercise xmlReaderForFd / xmlReaderNewFd using a temp file. */
static void exercise_fd(const char *buf, size_t len, unsigned flags) {
    FILE *f = tmpfile();
    if (f == NULL) {
        return;
    }
    if (len > 0) {
        (void)fwrite(buf, 1, len, f);
    }
    fflush(f);
    int fd = fileno(f);
    if (fd < 0) {
        fclose(f);
        return;
    }
    int opts = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    xmlTextReaderPtr r = xmlReaderForFd(fd, NULL, NULL, opts);
    if (r != NULL) {
        unsigned iter = 0;
        while (iter < 16) {
            int rr = xmlTextReaderRead(r);
            if (rr != 1) {
                break;
            }
            (void)xmlTextReaderNodeType(r);
            if (flags & 1) {
                free_xmlchar(xmlTextReaderName(r));
            }
            iter++;
        }
        xmlFreeTextReader(r);
    }
    /* Reset fd position for NewFd test. */
    if (fseek(f, 0, SEEK_SET) == 0) {
        xmlTextReaderPtr r2 = xmlNewTextReader(NULL, NULL);
        if (r2 != NULL) {
            if (xmlReaderNewFd(r2, fd, NULL, NULL, opts) == 0) {
                unsigned iter = 0;
                while (iter < 8) {
                    int rr = xmlTextReaderRead(r2);
                    if (rr != 1) {
                        break;
                    }
                    (void)xmlTextReaderNodeType(r2);
                    iter++;
                }
            }
            xmlFreeTextReader(r2);
        }
    }
    fclose(f);
}

/* Exercise xmlReaderForFile / xmlNewTextReaderFilename using a temp file. */
static void exercise_file(const char *buf, size_t len, unsigned flags) {
    char path[64];
    snprintf(path, sizeof(path), "/tmp/covfuzz_xr_%d.xml", (int)(len & 0xFFFF));
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return;
    }
    if (len > 0) {
        (void)fwrite(buf, 1, len, f);
    }
    fclose(f);

    int opts = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    xmlTextReaderPtr r = xmlReaderForFile(path, NULL, opts);
    if (r != NULL) {
        unsigned iter = 0;
        while (iter < 16) {
            int rr = xmlTextReaderRead(r);
            if (rr != 1) {
                break;
            }
            (void)xmlTextReaderNodeType(r);
            if (flags & 1) {
                free_xmlchar(xmlTextReaderName(r));
            }
            iter++;
        }
        xmlFreeTextReader(r);
    }

    xmlTextReaderPtr r2 = xmlNewTextReaderFilename(path);
    if (r2 != NULL) {
        unsigned iter = 0;
        while (iter < 8) {
            int rr = xmlTextReaderRead(r2);
            if (rr != 1) {
                break;
            }
            (void)xmlTextReaderNodeType(r2);
            iter++;
        }
        xmlFreeTextReader(r2);
    }

    remove(path);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    /* First 2 bytes: control flags. */
    unsigned ctrl = (unsigned)data[0] | ((unsigned)data[1] << 8);
    const uint8_t *payload = data + 2;
    size_t payload_size = size - 2;

    if (payload_size == 0) {
        return 0;
    }

    /* Build parser options from control bits. */
    int options = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    if (ctrl & 0x0001) options |= XML_PARSE_RECOVER;
    if (ctrl & 0x0002) options |= XML_PARSE_NOENT;
    if (ctrl & 0x0004) options |= XML_PARSE_DTDLOAD;
    if (ctrl & 0x0008) options |= XML_PARSE_DTDATTR;
    if (ctrl & 0x0010) options |= XML_PARSE_NOBLANKS;
    if (ctrl & 0x0020) options |= XML_PARSE_NSCLEAN;
    if (ctrl & 0x0040) options |= XML_PARSE_NOCDATA;
    if (ctrl & 0x0080) options |= XML_PARSE_COMPACT;
    if (ctrl & 0x0100) options |= XML_PARSE_OLD10;
    if (ctrl & 0x0200) options |= XML_PARSE_PEDANTIC;
    if (ctrl & 0x0400) options |= XML_PARSE_SAX1;
    if (ctrl & 0x0800) options |= XML_PARSE_NODICT;
    if (ctrl & 0x1000) options |= XML_PARSE_NOBASEFIX;
    if (ctrl & 0x2000) options |= XML_PARSE_HUGE;
    if (ctrl & 0x4000) options |= XML_PARSE_BIG_LINES;

    /* Silence global error handlers. */
    xmlSetGenericErrorFunc(NULL, silent_error);
    xmlSetStructuredErrorFunc(NULL, silent_structured);

    xmlTextReaderPtr reader = xmlReaderForMemory((const char *)payload,
                                                 (int)payload_size,
                                                 NULL, NULL, options);
    if (reader == NULL) {
        return 0;
    }

    /* Install per-reader error handlers. Use the locator-aware callback so
     * xmlTextReaderLocatorLineNumber / xmlTextReaderLocatorBaseURI get
     * exercised when the parser reports an error. */
    xmlTextReaderSetErrorHandler(reader, locator_error_cb, NULL);
    xmlTextReaderSetStructuredErrorHandler(reader, NULL, NULL);

    /* Optionally tweak parser properties. */
    if (ctrl & 0x8000) {
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_LOADDTD, 1);
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_DEFAULTATTRS, 1);
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_SUBST_ENTITIES, 1);
        (void)xmlTextReaderGetParserProp(reader, XML_PARSER_LOADDTD);
        (void)xmlTextReaderGetParserProp(reader, XML_PARSER_DEFAULTATTRS);
        (void)xmlTextReaderGetParserProp(reader, XML_PARSER_SUBST_ENTITIES);
    }

    /* Optional amplification limit. */
    if (ctrl & 0x0001) {
        xmlTextReaderSetMaxAmplification(reader, 100);
    }

    /* Exercise error handler getter and resource loader setter. */
    exercise_error_handler(reader);
    exercise_resource_loader(reader);

    /* Exercise schema APIs (RelaxNG / XSD). */
    exercise_schema(reader, (ctrl >> 12) & 0x3);

    /* Exercise preserve pattern. */
    exercise_preserve_pattern(reader, (ctrl >> 10) & 0x7);

    /* Main read loop. */
    unsigned iter = 0;
    while (iter < 128) {
        int r = xmlTextReaderRead(reader);
        if (r != 1) {
            break;
        }

        unsigned node_flags = (ctrl >> 4) & 0xFF;
        exercise_node(reader, node_flags);

        /* CurrentDoc (borrowed). */
        if ((ctrl & 0x0010) && (iter % 5 == 0)) {
            exercise_current_doc(reader);
        }

        int ntype = xmlTextReaderNodeType(reader);
        if (ntype == XML_READER_TYPE_ELEMENT) {
            unsigned attr_flags = (ctrl >> 8) & 0xFF;
            exercise_attributes(reader, attr_flags);

            /* Occasionally skip subtree or move to next sibling. */
            if ((ctrl & 0x0002) && (iter % 3 == 0)) {
                (void)xmlTextReaderNext(reader);
            } else if ((ctrl & 0x0004) && (iter % 5 == 0)) {
                (void)xmlTextReaderNextSibling(reader);
            }
        }

        /* Check last error occasionally. */
        if ((ctrl & 0x0008) && (iter % 7 == 0)) {
            (void)xmlTextReaderGetLastError(reader);
        }

        iter++;
    }

    /* Exercise remainder retrieval (avoid combining with Close per upstream note). */
    if ((ctrl & 0x0010) && iter < 128) {
        xmlParserInputBufferPtr rem = xmlTextReaderGetRemainder(reader);
        if (rem != NULL) {
            xmlFreeParserInputBuffer(rem);
        }
    }

    /* Close then free. */
    if (ctrl & 0x0020) {
        (void)xmlTextReaderClose(reader);
    }

    xmlFreeTextReader(reader);

    /* ---- Additional reader construction paths (each self-contained). ---- */

    /* Walker-based reader from a parsed doc. */
    if (ctrl & 0x0040) {
        xmlDocPtr doc = xmlReadMemory((const char *)payload, (int)payload_size,
                                      NULL, NULL, options);
        if (doc != NULL) {
            exercise_walker(doc, (ctrl >> 1) & 1);
            exercise_new_walker(doc, (ctrl >> 2) & 1);
            exercise_new_doc(doc, (ctrl >> 3) & 1);
            exercise_for_doc(doc, (ctrl >> 4) & 1);
            xmlFreeDoc(doc);
        }
    }

    /* xmlReaderNewMemory. */
    if (ctrl & 0x0080) {
        exercise_new_memory((const char *)payload, (int)payload_size, (ctrl >> 1) & 0x3);
    }

    /* xmlReaderForIO / xmlReaderNewIO. */
    if (ctrl & 0x0100) {
        char *buf = (char *)xmlMalloc(payload_size + 1);
        if (buf != NULL) {
            memcpy(buf, payload, payload_size);
            buf[payload_size] = '\0';
            exercise_for_io(buf, (ctrl >> 1) & 1);
            exercise_new_io(buf, (ctrl >> 2) & 1);
            xmlFree(buf);
        }
    }

    /* xmlReaderForFd / xmlReaderNewFd. */
    if (ctrl & 0x0200) {
        exercise_fd((const char *)payload, payload_size, (ctrl >> 1) & 1);
    }

    /* xmlReaderForFile / xmlNewTextReaderFilename. */
    if (ctrl & 0x0400) {
        exercise_file((const char *)payload, payload_size, (ctrl >> 1) & 1);
    }

    return 0;
}
```