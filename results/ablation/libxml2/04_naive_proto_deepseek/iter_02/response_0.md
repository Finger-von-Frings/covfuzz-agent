```c
#include <libxml/xmlreader.h>
#include <libxml/xmlschemas.h>
#include <libxml/relaxng.h>
#include <libxml/parser.h>
#include <libxml/xmlerror.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void structured_err(void *ctx, xmlErrorPtr err) {
    (void)ctx;
    (void)err;
}

static void generic_err(void *ctx, const char *msg, ...) {
    (void)ctx;
    (void)msg;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    /* Control byte selects option set and mode. */
    unsigned ctl = data[0];
    const char *buf = (const char *)(data + 1);
    int len = (int)(size - 1);

    int options = XML_PARSE_NONET | XML_PARSE_NO_XXE;
    if (ctl & 0x01) options |= XML_PARSE_NOERROR;
    if (ctl & 0x02) options |= XML_PARSE_NOWARNING;
    if (ctl & 0x04) options |= XML_PARSE_DTDLOAD;
    if (ctl & 0x08) options |= XML_PARSE_DTDATTR;
    if (ctl & 0x10) options |= XML_PARSE_RECOVER;
    if (ctl & 0x20) options |= XML_PARSE_HUGE;
    if (ctl & 0x40) options |= XML_PARSE_NOCDATA;
    if (ctl & 0x80) options |= XML_PARSE_COMPACT;

    /* Primary reader path (kept from previous driver). */
    xmlTextReaderPtr reader = xmlReaderForMemory(buf, len, NULL, NULL, options);
    if (reader != NULL) {
        /* Exercise parser property setters. */
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_LOADDTD, 1);
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_DEFAULTATTRS, 1);
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_VALIDATE, 0);
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_SUBST_ENTITIES, 1);

        /* Error handlers. */
        xmlTextReaderSetErrorHandler(reader, generic_err, NULL);
        xmlTextReaderSetStructuredErrorHandler(reader, structured_err, NULL);

        /* Schema setters (may fail gracefully). */
        xmlSchemaPtr schema = NULL;
        xmlSchemaParserCtxtPtr spc = xmlSchemaNewMemParserCtxt(
            "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema'/>", 60);
        if (spc) {
            schema = xmlSchemaParse(spc);
            xmlSchemaFreeParserCtxt(spc);
        }
        if (schema) {
            (void)xmlTextReaderSetSchema(reader, schema);
        }
        xmlRelaxNGPtr rng = NULL;
        xmlRelaxNGParserCtxtPtr rpc = xmlRelaxNGNewMemParserCtxt(
            "<element xmlns='http://relaxng.org/ns/structure/1.0'><empty/></element>", 76);
        if (rpc) {
            rng = xmlRelaxNGParse(rpc);
            xmlRelaxNGFreeParserCtxt(rpc);
        }
        if (rng) {
            (void)xmlTextReaderRelaxNGSetSchema(reader, rng);
        }

        /* Preserve pattern. */
        (void)xmlTextReaderPreservePattern(reader, (const xmlChar *)"//*", NULL);

        unsigned iter = 0;
        while (iter < 128 && xmlTextReaderRead(reader) == 1) {
            iter++;
            int nt = xmlTextReaderNodeType(reader);
            (void)nt;
            (void)xmlTextReaderConstLocalName(reader);
            (void)xmlTextReaderName(reader);
            (void)xmlTextReaderConstValue(reader);
            (void)xmlTextReaderValue(reader);
            (void)xmlTextReaderAttributeCount(reader);
            (void)xmlTextReaderReadString(reader);

            int ac = xmlTextReaderAttributeCount(reader);
            if (ac > 0 && ac < 64) {
                (void)xmlTextReaderMoveToAttributeNo(reader, 0);
                (void)xmlTextReaderGetAttributeNo(reader, 0);
                (void)xmlTextReaderMoveToAttribute(reader, (const xmlChar *)"id");
                (void)xmlTextReaderGetAttribute(reader, (const xmlChar *)"id");
                (void)xmlTextReaderMoveToAttributeNs(reader, (const xmlChar *)"id",
                                                     (const xmlChar *)"http://www.w3.org/XML/1998/namespace");
                (void)xmlTextReaderGetAttributeNs(reader, (const xmlChar *)"id",
                                                  (const xmlChar *)"http://www.w3.org/XML/1998/namespace");
                /* Read attribute values. */
                unsigned ai = 0;
                while (ai < 16 && xmlTextReaderMoveToNextAttribute(reader) == 1) {
                    ai++;
                    (void)xmlTextReaderReadAttributeValue(reader);
                    (void)xmlTextReaderConstValue(reader);
                }
            }
        }

        /* Remainder. */
        xmlChar *rem = xmlTextReaderGetRemainder(reader);
        if (rem) xmlFree(rem);

        xmlFreeTextReader(reader);
        if (schema) xmlSchemaFree(schema);
        if (rng) xmlRelaxNGFree(rng);
    }

    /* Alternate constructor: filename-based reader. */
    if (ctl & 0x01) {
        xmlTextReaderPtr r2 = xmlNewTextReaderFilename("/dev/null");
        if (r2) xmlFreeTextReader(r2);
    }

    /* Alternate constructor: fd-based reader. */
    if (ctl & 0x02) {
        xmlTextReaderPtr r3 = xmlReaderForFd(0, NULL, NULL, options);
        if (r3) {
            unsigned i = 0;
            while (i < 16 && xmlTextReaderRead(r3) == 1) i++;
            xmlFreeTextReader(r3);
        }
    }

    /* Alternate constructor: xmlReaderNewFile. */
    if (ctl & 0x04) {
        xmlTextReaderPtr r4 = xmlReaderForMemory(buf, len, NULL, NULL, options);
        if (r4) {
            (void)xmlReaderNewFile(r4, "/dev/null", NULL, NULL, options);
            xmlFreeTextReader(r4);
        }
    }

    return 0;
}
```

```json
["<?xml version=\"1.0\"?><root id=\"1\" a=\"b\"><child x=\"y\">text</child></root>", "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE r [<!ENTITY e \"v\">]><r>&e;</r>", "<a xmlns:x=\"urn:x\" x:id=\"1\" id=\"2\"><b/></a>", "<?xml version=\"1.0\"?><r><![CDATA[cdata]]></r>", "<r a=\"1\" b=\"2\" c=\"3\"/>"]
```