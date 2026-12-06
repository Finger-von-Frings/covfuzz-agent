#include <libxml/xmlreader.h>
#include <stddef.h>
#include <stdint.h>

/* Starter: advance an XML reader over a local, in-memory document. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 4096) {
        return 0;
    }

    int options = XML_PARSE_NONET | XML_PARSE_NO_XXE | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    xmlTextReaderPtr reader = xmlReaderForMemory((const char *)data, (int)size,
                                                NULL, NULL, options);
    if (reader == NULL) {
        return 0;
    }

    for (unsigned i = 0; i < 256 && xmlTextReaderRead(reader) == 1; ++i) {
        (void)xmlTextReaderNodeType(reader);
        (void)xmlTextReaderConstLocalName(reader);
    }
    xmlFreeTextReader(reader);
    return 0;
}
