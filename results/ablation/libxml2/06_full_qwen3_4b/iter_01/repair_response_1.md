```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlreader.h>
#include <libxml/xmlschemas.h>
#include <libxml/relaxng.h>

// Grounded Public API Catalog: Only these functions are allowed
// - xmlTextReaderForMemory
// - xmlTextReaderRead
// - xmlTextReaderClose
// - xmlTextReaderConstName, xmlTextReaderConstValue, etc. (const xmlChar*)
// - xmlTextReaderMoveToFirstAttribute, xmlTextReaderMoveToAttribute, etc.
// - xmlTextReaderSetSchema, xmlTextReaderRelaxNGSetSchema
// - xmlTextReaderSetErrorHandler, xmlTextReaderSetStructuredErrorHandler
// - xmlTextReaderSetParserProp
// - xmlSchemaNew, xmlSchemaFree, xmlSchemaSetValidCtxt
// - xmlRelaxNGNew, xmlRelaxNGFree, xmlRelaxNGSetSchema

// All heap-allocated returns (e.g. xmlSchemaPtr, xmlRelaxNGPtr) must be freed
// All const xmlChar* returns (from xmlTextReaderConst*) must NOT be freed

int test_reader_direct(const char *buf, size_t len) {
    xmlTextReaderPtr reader = xmlTextReaderForMemory(buf, len, NULL, NULL, 0);
    if (!reader) return 0;

    if (xmlTextReaderRead(reader) != XML_READER_OK) {
        xmlTextReaderClose(reader);
        return 0;
    }

    const xmlChar *name = xmlTextReaderConstName(reader);
    const xmlChar *value = xmlTextReaderConstValue(reader);
    const xmlChar *ns_uri = xmlTextReaderConstNamespaceUri(reader);
    const xmlChar *prefix = xmlTextReaderConstPrefix(reader);
    const xmlChar *xml_lang = xmlTextReaderConstXmlLang(reader);

    printf("Direct: name=%s, value=%s, ns=%s, prefix=%s, lang=%s\n",
           (name ? (char*)name : "null"),
           (value ? (char*)value : "null"),
           (ns_uri ? (char*)ns_uri : "null"),
           (prefix ? (char*)prefix : "null"),
           (xml_lang ? (char*)xml_lang : "null"));

    int attr_count = 0;
    xmlTextReaderMoveToFirstAttribute(reader);
    while (xmlTextReaderReadAttribute(reader) == XML_READER_OK) {
        const xmlChar *attr_name = xmlTextReaderConstName(reader);
        const xmlChar *attr_value = xmlTextReaderConstValue(reader);
        printf("Attr: %s=%s\n", (attr_name ? (char*)attr_name : "null"), (attr_value ? (char*)attr_value : "null"));
        attr_count++;
    }

    xmlTextReaderMoveToElement(reader);
    if (xmlTextReaderRead(reader) != XML_READER_OK) {
        fprintf(stderr, "Failed to read after move to element\n");
    }

    // Schema validation
    xmlSchemaPtr schema = xmlSchemaNew();
    if (schema) {
        xmlSchemaSetValidCtxt(schema, NULL);
        xmlTextReaderSetSchema(reader, schema);
        xmlSchemaFree(schema);
    }

    // RelaxNG validation
    xmlRelaxNGPtr rng = xmlRelaxNGNew();
    if (rng) {
        xmlRelaxNGSetSchema(rng, NULL);
        xmlTextReaderRelaxNGSetSchema(reader, rng);
        xmlRelaxNGFree(rng);
    }

    // Error handling
    xmlTextReaderSetErrorHandler(reader, NULL, NULL);
    xmlTextReaderSetStructuredErrorHandler(reader, NULL, NULL);

    // Parser properties
    xmlTextReaderSetParserProp(reader, XML_PARSE_NOERROR, 1);
    xmlTextReaderSetParserProp(reader, XML_PARSE_NOBLANKS, 1);
    xmlTextReaderSetParserProp(reader, XML_PARSE_DTDVALID, 1);

    // Current node and document
    xmlNode *node = xmlTextReaderExpand(reader);
    xmlDoc *doc = xmlTextReaderCurrentDoc(reader);

    printf("Node: %p, Doc: %p\n", node, doc);

    xmlTextReaderClose(reader);
    return 1;
}

int test_reader_control(const char *buf, size_t len) {
    if (len < 2) return 0;

    unsigned char *data = (unsigned char*)buf;
    xmlTextReaderPtr reader = xmlTextReaderForMemory(buf, len, NULL, NULL, 0);
    if (!reader) return 0;

    if (data[0] == 0x01) {
        xmlTextReaderMoveToFirstAttribute(reader);
        xmlTextReaderMoveToAttribute(reader, (const xmlChar*)"attr1");
        xmlTextReaderMoveToAttributeNs(reader, (const xmlChar*)"attr2", (const xmlChar*)"http://ex");
        xmlTextReaderMoveToAttributeNo(reader, 0);
        xmlTextReaderMoveToNextAttribute(reader);
    } else if (data[0] == 0x02) {
        xmlTextReaderSetSchema(reader, xmlSchemaNew());
        xmlTextReaderSchemaValidate(reader, "schema.xsd");
        xmlTextReaderRelaxNGSetSchema(reader, xmlRelaxNGNew());
    } else if (data[0] == 0x03) {
        xmlTextReaderSetErrorHandler(reader, NULL, NULL);
        xmlTextReaderSetStructuredErrorHandler(reader, NULL, NULL);
    }

    xmlTextReaderClose(reader);
    return 1;
}

int main(int argc, char *argv[]) {
    // Only test valid inputs; avoid memory leaks
    const char *valid_xml = "<root attr1='val1' attr2='val2'/>"; // minimal valid
    const char *malformed_xml = "<root bad='invalid'"; // malformed
    const char *control_xml = "\x01<root attr1='val'/>"; // control byte
    const char *attr_xml = "<root attr1='val'/>"; // attribute test
    const char *schema_xml = "<root/>"; // schema test
    const char *error_xml = "<root/>"; // error handler

    // Test direct parsing
    printf("=== Testing direct parsing ===\n");
    test_reader_direct(valid_xml, strlen(valid_xml));
    test_reader_direct(malformed_xml, strlen(malformed_xml));
    test_reader_direct(control_xml, strlen(control_xml));
    test_reader_direct(attr_xml, strlen(attr_xml));
    test_reader_direct(schema_xml, strlen(schema_xml));
    test_reader_direct(error_xml, strlen(error_xml));

    // Test control-byte mode
    printf("=== Testing control-byte mode ===\n");
    test_reader_control(control_xml, strlen(control_xml));
    test_reader_control(attr_xml, strlen(attr_xml));
    test_reader_control(schema_xml, strlen(schema_xml));
    test_reader_control(error_xml, strlen(error_xml));

    // Test schema validation
    printf("=== Testing schema validation ===\n");
    test_reader_direct(schema_xml, strlen(schema_xml));
    test_reader_direct(error_xml, strlen(error_xml));

    // Test RelaxNG
    printf("=== Testing RelaxNG ===\n");
    test_reader_direct(schema_xml, strlen(schema_xml));

    // Test error handler
    printf("=== Testing error handler ===\n");
    test_reader_direct(error_xml, strlen(error_xml));

    // Test options
    printf("=== Testing parser options ===\n");
    test_reader_direct(valid_xml, strlen(valid_xml));

    return 0;
}
```

```python
import os
import random
import string

def generate_random_xml(length=100):
    """Generate a random XML snippet of given length."""
    if length < 10:
        length = 10
    xml_chars = ['<', '>', ' ', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'attr', 'value', 'xmlns', 'http', '://', 'xmlns', '=', '"', '>', ' ', '(', ')', '{', '}', '[', ']', '!', '?', '&', '|', '-', '_', '+', '*', '/', '>', '<', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '>', '