#include <libxml/xmlreader.h>
#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 4096) {
        return 0;
    }

    int options = XML_PARSE_NONET | XML_PARSE_NO_XXE | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    xmlTextReaderPtr reader = xmlReaderForMemory((const unsigned char *)data, (int)size,
                                                NULL, NULL, options);
    if (reader == NULL) {
        return 0;
    }

    // Safe traversal with bounded loop
    for (unsigned i = 0; i < 128 && xmlTextReaderRead(reader) == 1; ++i) {
        (void)xmlTextReaderNodeType(reader);
        (void)xmlTextReaderConstLocalName(reader);
        (void)xmlTextReaderConstValue(reader);
        (void)xmlTextReaderConstNamespaceUri(reader);
        (void)xmlTextReaderConstPrefix(reader);
        (void)xmlTextReaderConstBaseUri(reader);
        (void)xmlTextReaderConstXmlLang(reader);
        (void)xmlTextReaderConstEncoding(reader);
        (void)xmlTextReaderConstXmlVersion(reader);
    }

    // Safe attribute and value access
    if (xmlTextReaderMoveToAttribute(reader) == 1) {
        const xmlChar *attr_val = xmlTextReaderGetAttribute(reader, "test");
        if (attr_val) {
            // No free: const pointer, borrowed
        }
        const xmlChar *attr_ns_val = xmlTextReaderGetAttributeNs(reader, NULL, "ns", "attr");
        if (attr_ns_val) {
            // No free: const pointer, borrowed
        }
        const xmlChar *attr_no_val = xmlTextReaderGetAttributeNo(reader, 0);
        if (attr_no_val) {
            // No free: const pointer, borrowed
        }
        const xmlChar *read_str = xmlTextReaderReadString(reader);
        if (read_str) {
            // No free: const pointer, borrowed
        }
        const xmlChar *attr_val_read = xmlTextReaderReadAttributeValue(reader);
        if (attr_val_read) {
            // No free: const pointer, borrowed
        }
        const xmlChar *name_val = xmlTextReaderName(reader);
        if (name_val) {
            // No free: const pointer, borrowed
        }
        const xmlChar *value_val = xmlTextReaderValue(reader);
        if (value_val) {
            // No free: const pointer, borrowed
        }
        const xmlChar *const_value = xmlTextReaderConstValue(reader);
        if (const_value) {
            // No free: const pointer, borrowed
        }
        if (xmlTextReaderMoveToAttributeNs(reader, NULL, "ns") == 1) {
            const xmlChar *ns_attr = xmlTextReaderGetAttributeNs(reader, NULL, "ns", "attr");
            if (ns_attr) {
                // No free: const pointer, borrowed
            }
        }
        if (xmlTextReaderMoveToAttributeNo(reader, 0) == 1) {
            const xmlChar *no_attr = xmlTextReaderGetAttributeNo(reader, 0);
            if (no_attr) {
                // No free: const pointer, borrowed
            }
        }
        int attr_count = xmlTextReaderAttributeCount(reader);
        (void)attr_count;
    }

    // Safe expansion and node inspection
    xmlNodePtr expanded_node = xmlTextReaderExpand(reader);
    if (expanded_node) {
        // Only inspect fields directly; do not call xmlFreeNode()
        // e.g., expanded_node->name, expanded_node->type, etc.
        // No free needed: node is borrowed from reader
    }

    // Safe cleanup: only free heap-allocated objects
    xmlFreeTextReader(reader);
    return 0;
}
