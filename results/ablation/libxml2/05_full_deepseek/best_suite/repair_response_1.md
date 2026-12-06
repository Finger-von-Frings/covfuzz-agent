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
/* Structured error handler: signature must match xmlStructuredErrorFunc
 * which takes a `const xmlError *` in libxml2 2.15.x. */
static void silent_structured(void *ctx, const xmlError *err) {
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