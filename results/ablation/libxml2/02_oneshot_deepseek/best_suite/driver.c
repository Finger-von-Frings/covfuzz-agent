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
