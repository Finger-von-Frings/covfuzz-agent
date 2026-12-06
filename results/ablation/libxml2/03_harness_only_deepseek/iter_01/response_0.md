```c
#include <libxml/xmlreader.h>
#include <libxml/parser.h>
#include <libxml/xmlmemory.h>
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

    /* Install per-reader error handlers. */
    xmlTextReaderSetErrorHandler(reader, NULL, NULL);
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

    /* Main read loop. */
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
    return 0;
}
```