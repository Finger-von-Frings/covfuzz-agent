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

    if (xmlTextReaderMoveToFirstAttribute(reader) == 1) {
        unsigned iter = 0;
        do {
            (void)xmlTextReaderNodeType(reader);
            (void)xmlTextReaderDepth(reader);
            (void)xmlTextReaderIsDefault(reader);
            (void)xmlTextReaderIsNamespaceDecl(reader);
            (void)xmlTextReaderQuoteChar(reader);
            (void)xmlTextReaderHasValue(reader);

            (void)xmlTextReaderConstName(reader);
            (void)xmlTextReaderConstLocalName(reader);
            (void)xmlTextReaderConstNamespaceUri(reader);
            (void)xmlTextReaderConstPrefix(reader);
            (void)xmlTextReaderConstValue(reader);
            (void)xmlTextReaderConstBaseUri(reader);
            (void)xmlTextReaderConstXmlLang(reader);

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
                if (xmlTextReaderReadAttributeValue(reader) == 1) {
                    (void)xmlTextReaderConstValue(reader);
                    free_xmlchar(xmlTextReaderValue(reader));
                    free_xmlchar(xmlTextReaderReadString(reader));
                }
            }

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
        (void)xmlTextReaderPreserve(reader);
    }

    if (flags & 64) {
        free_xmlchar(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"xml"));
        free_xmlchar(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"x"));
        free_xmlchar(xmlTextReaderLookupNamespace(reader, NULL));
    }

    if (flags & 128) {
        (void)xmlTextReaderConstString(reader, (const xmlChar *)"test");
    }
}

/* Exercise locator APIs on the current node. */
static void exercise_locator(xmlTextReaderPtr reader) {
    xmlTextReaderLocatorPtr loc = xmlTextReaderLocator(reader);
    if (loc != NULL) {
        (void)xmlTextReaderLocatorLineNumber(loc);
        xmlChar *base = xmlTextReaderLocatorBaseURI(loc);
        free_xmlchar(base);
    }
}

/* Exercise schema-related APIs (RelaxNG / XSD). */
static void exercise_schema(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1) {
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

/* Exercise preserve pattern. */
static void exercise_preserve_pattern(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1) {
        (void)xmlTextReaderPreservePattern(reader, (const xmlChar *)"a", NULL);
    }
    if (flags & 2) {
        const xmlChar *namespaces[2];
        namespaces[0] = (const xmlChar *)"http://example.com/ns";
        namespaces[1] = NULL;
        (void)xmlTextReaderPreservePattern(reader, (const xmlChar *)"*", namespaces);
    }
}

/* Exercise resource loader / error handler getters. */
static void exercise_misc(xmlTextReaderPtr reader, unsigned flags) {
    if (flags & 1) {
        (void)xmlTextReaderGetErrorHandler(reader, NULL, NULL);
    }
    if (flags & 2) {
        (void)xmlTextReaderSetResourceLoader(reader, NULL, NULL);
    }
    if (flags & 4) {
        /* CurrentDoc returns borrowed doc; do not free. */
        xmlDocPtr doc = xmlTextReaderCurrentDoc(reader);
        if (doc != NULL) {
            (void)doc->type;
        }
    }
}

/* Exercise the walker-based reader. */
static void exercise_walker(const uint8_t *payload, size_t payload_size, int options) {
    xmlDocPtr doc = xmlReadMemory((const char *)payload, (int)payload_size,
                                  NULL, NULL, options);
    if (doc == NULL) {
        return;
    }
    xmlTextReaderPtr reader = xmlReaderWalker(doc);
    if (reader != NULL) {
        unsigned iter = 0;
        while (iter < 64) {
            int r = xmlTextReaderRead(reader);
            if (r != 1) {
                break;
            }
            (void)xmlTextReaderNodeType(reader);
            (void)xmlTextReaderConstName(reader);
            (void)xmlTextReaderDepth(reader);
            iter++;
        }
        xmlFreeTextReader(reader);
    }
    xmlFreeDoc(doc);
}

/* IO read callback: ctx is a heap buffer [size_t remaining][payload bytes]. */
static int io_read_cb(void *ctx, char *buffer, int len) {
    uint8_t *p = (uint8_t *)ctx;
    size_t *rem = (size_t *)p;
    const uint8_t *src = p + sizeof(size_t);
    if (*rem == 0 || len <= 0) {
        return 0;
    }
    size_t n = (size_t)len;
    if (n > *rem) {
        n = *rem;
    }
    memcpy(buffer, src, n);
    *rem -= n;
    return (int)n;
}

static int io_close_cb(void *ctx) {
    (void)ctx;
    return 0;
}

static void exercise_io(const uint8_t *payload, size_t payload_size, int options) {
    size_t total = sizeof(size_t) + payload_size;
    uint8_t *ctx = (uint8_t *)xmlMalloc(total);
    if (ctx == NULL) {
        return;
    }
    size_t *rem = (size_t *)ctx;
    *rem = payload_size;
    memcpy(ctx + sizeof(size_t), payload, payload_size);

    xmlTextReaderPtr reader = xmlReaderForIO(io_read_cb, io_close_cb, ctx,
                                             NULL, NULL, options);
    if (reader != NULL) {
        unsigned iter = 0;
        while (iter < 64) {
            int r = xmlTextReaderRead(reader);
            if (r != 1) {
                break;
            }
            (void)xmlTextReaderNodeType(reader);
            (void)xmlTextReaderConstName(reader);
            iter++;
        }
        xmlFreeTextReader(reader);
    }
    xmlFree(ctx);
}

/* Exercise xmlReaderNewIO on a fresh reader. */
static void exercise_new_io(const uint8_t *payload, size_t payload_size, int options) {
    size_t total = sizeof(size_t) + payload_size;
    uint8_t *ctx = (uint8_t *)xmlMalloc(total);
    if (ctx == NULL) {
        return;
    }
    size_t *rem = (size_t *)ctx;
    *rem = payload_size;
    memcpy(ctx + sizeof(size_t), payload, payload_size);

    xmlTextReaderPtr reader = xmlReaderForMemory((const char *)payload,
                                                 (int)payload_size,
                                                 NULL, NULL, options);
    if (reader != NULL) {
        int rc = xmlReaderNewIO(reader, io_read_cb, io_close_cb, ctx,
                                NULL, NULL, options);
        if (rc == 0) {
            unsigned iter = 0;
            while (iter < 64) {
                int r = xmlTextReaderRead(reader);
                if (r != 1) {
                    break;
                }
                (void)xmlTextReaderNodeType(reader);
                (void)xmlTextReaderConstName(reader);
                iter++;
            }
        }
        xmlFreeTextReader(reader);
    }
    xmlFree(ctx);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    unsigned ctrl = (unsigned)data[0] | ((unsigned)data[1] << 8);
    const uint8_t *payload = data + 2;
    size_t payload_size = size - 2;

    if (payload_size == 0) {
        return 0;
    }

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

    xmlSetGenericErrorFunc(NULL, silent_error);
    xmlSetStructuredErrorFunc(NULL, silent_structured);

    /* Alternate reader construction paths based on control bits. */
    unsigned ctor = (ctrl >> 12) & 0x7;
    xmlTextReaderPtr reader = NULL;

    switch (ctor) {
        case 0:
            reader = xmlReaderForMemory((const char *)payload, (int)payload_size,
                                        NULL, NULL, options);
            break;
        case 1:
            reader = xmlReaderForMemory((const char *)payload, (int)payload_size,
                                        NULL, NULL, options);
            break;
        case 2: {
            /* xmlReaderForDoc: parse a doc first, then wrap. */
            xmlDocPtr doc = xmlReadMemory((const char *)payload, (int)payload_size,
                                          NULL, NULL, options);
            if (doc != NULL) {
                reader = xmlReaderForDoc(doc, NULL, NULL, options);
                if (reader != NULL) {
                    unsigned iter = 0;
                    while (iter < 64) {
                        int r = xmlTextReaderRead(reader);
                        if (r != 1) break;
                        (void)xmlTextReaderNodeType(reader);
                        (void)xmlTextReaderConstName(reader);
                        iter++;
                    }
                    xmlFreeTextReader(reader);
                }
                xmlFreeDoc(doc);
                return 0;
            }
            break;
        }
        case 3: {
            /* xmlReaderNewMemory on a fresh reader. */
            reader = xmlReaderForMemory((const char *)payload, (int)payload_size,
                                        NULL, NULL, options);
            if (reader != NULL) {
                (void)xmlReaderNewMemory(reader, (const char *)payload,
                                         (int)payload_size, NULL, NULL, options);
            }
            break;
        }
        case 4: {
            /* xmlReaderNewDoc. */
            xmlDocPtr doc = xmlReadMemory((const char *)payload, (int)payload_size,
                                          NULL, NULL, options);
            if (doc != NULL) {
                reader = xmlReaderForMemory((const char *)payload, (int)payload_size,
                                            NULL, NULL, options);
                if (reader != NULL) {
                    (void)xmlReaderNewDoc(reader, doc, NULL, NULL, options);
                    unsigned iter = 0;
                    while (iter < 64) {
                        int r = xmlTextReaderRead(reader);
                        if (r != 1) break;
                        (void)xmlTextReaderNodeType(reader);
                        iter++;
                    }
                    xmlFreeTextReader(reader);
                }
                xmlFreeDoc(doc);
                return 0;
            }
            break;
        }
        case 5:
            exercise_walker(payload, payload_size, options);
            return 0;
        case 6:
            exercise_io(payload, payload_size, options);
            return 0;
        case 7: {
            /* xmlReaderNewWalker. */
            xmlDocPtr doc = xmlReadMemory((const char *)payload, (int)payload_size,
                                          NULL, NULL, options);
            if (doc != NULL) {
                reader = xmlReaderForMemory((const char *)payload, (int)payload_size,
                                            NULL, NULL, options);
                if (reader != NULL) {
                    (void)xmlReaderNewWalker(reader, doc);
                    unsigned iter = 0;
                    while (iter < 64) {
                        int r = xmlTextReaderRead(reader);
                        if (r != 1) break;
                        (void)xmlTextReaderNodeType(reader);
                        iter++;
                    }
                    xmlFreeTextReader(reader);
                }
                xmlFreeDoc(doc);
                return 0;
            }
            break;
        }
    }

    if (reader == NULL) {
        return 0;
    }

    xmlTextReaderSetErrorHandler(reader, NULL, NULL);
    xmlTextReaderSetStructuredErrorHandler(reader, NULL, NULL);

    if (ctrl & 0x8000) {
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_LOADDTD, 1);
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_DEFAULTATTRS, 1);
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_SUBST_ENTITIES, 1);
        (void)xmlTextReaderGetParserProp(reader, XML_PARSER_LOADDTD);
        (void)xmlTextReaderGetParserProp(reader, XML_PARSER_DEFAULTATTRS);
        (void)xmlTextReaderGetParserProp(reader, XML_PARSER_SUBST_ENTITIES);
    }

    if (ctrl & 0x0001) {
        xmlTextReaderSetMaxAmplification(reader, 100);
    }

    /* Exercise schema / preserve / misc setup before reading. */
    exercise_schema(reader, (ctrl >> 4) & 0x3);
    exercise_preserve_pattern(reader, (ctrl >> 6) & 0x3);
    exercise_misc(reader, (ctrl >> 8) & 0x7);

    unsigned iter = 0;
    while (iter < 128) {
        int r = xmlTextReaderRead(reader);
        if (r != 1) {
            break;
        }

        unsigned node_flags = (ctrl >> 4) & 0xFF;
        exercise_node(reader, node_flags);

        int ntype = xmlTextReaderNodeType(reader);
        if (ntype == XML_READER_TYPE_ELEMENT) {
            unsigned attr_flags = (ctrl >> 8) & 0xFF;
            exercise_attributes(reader, attr_flags);

            if ((ctrl & 0x0002) && (iter % 3 == 0)) {
                (void)xmlTextReaderNext(reader);
            } else if ((ctrl & 0x0004) && (iter % 5 == 0)) {
                (void)xmlTextReaderNextSibling(reader);
            }
        }

        if ((ctrl & 0x0008) && (iter % 7 == 0)) {
            (void)xmlTextReaderGetLastError(reader);
        }

        if ((ctrl & 0x0040) && (iter % 4 == 0)) {
            exercise_locator(reader);
        }

        iter++;
    }

    /* Remainder retrieval (avoid combining with Close per upstream note). */
    if ((ctrl & 0x0010) && iter < 128) {
        xmlParserInputBufferPtr rem = xmlTextReaderGetRemainder(reader);
        if (rem != NULL) {
            xmlFreeParserInputBuffer(rem);
        }
    }

    if (ctrl & 0x0020) {
        (void)xmlTextReaderClose(reader);
    }

    xmlFreeTextReader(reader);

    /* Occasionally exercise xmlReaderNewIO path (separate reader). */
    if ((ctrl & 0x0080) && (ctor == 0)) {
        exercise_new_io(payload, payload_size, options);
    }

    return 0;
}
```