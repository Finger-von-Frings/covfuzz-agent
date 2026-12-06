```c
#include <libxml/xmlreader.h>
#include <stddef.h>
#include <stdint.h>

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

    // Basic traversal to ensure reader is valid
    for (unsigned i = 0; i < 128 && xmlTextReaderRead(reader) == 1; ++i) {
        (void)xmlTextReaderNodeType(reader);
        (void)xmlTextReaderConstLocalName(reader);
    }

    // Trigger xmlTextReaderMoveToAttribute
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderMoveToAttribute(reader, (const char *)"test_attr");
    }

    // Trigger xmlTextReaderGetAttribute
    if (xmlTextReaderRead(reader) == 1) {
        const char *attr = xmlTextReaderGetAttribute(reader, (const char *)"test_attr");
        if (attr) {
            (void)attr;
        }
    }

    // Trigger xmlTextReaderReadString
    if (xmlTextReaderRead(reader) == 1) {
        const char *str = xmlTextReaderReadString(reader);
        if (str) {
            (void)str;
            xmlFree((void *)str);
        }
    }

    // Trigger xmlTextReaderSetSchema (with valid schema string)
    if (xmlTextReaderRead(reader) == 1) {
        const char *schema = "schema:example";
        xmlTextReaderSetSchema(reader, schema);
    }

    // Trigger xmlTextReaderName
    if (xmlTextReaderRead(reader) == 1) {
        const char *name = xmlTextReaderName(reader);
        if (name) {
            (void)name;
        }
    }

    // Trigger xmlTextReaderSetParserProp
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderSetParserProp(reader, XML_PARSE_DTDLOAD, 0);
    }

    // Trigger xmlTextReaderConstValue
    if (xmlTextReaderRead(reader) == 1) {
        const char *val = xmlTextReaderConstValue(reader);
        if (val) {
            (void)val;
        }
    }

    // Trigger xmlTextReaderMoveToAttributeNs
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderMoveToAttributeNs(reader, (const char *)"ns", (const char *)"attr");
    }

    // Trigger xmlTextReaderReadAttributeValue
    if (xmlTextReaderRead(reader) == 1) {
        const char *attr_val = xmlTextReaderReadAttributeValue(reader);
        if (attr_val) {
            (void)attr_val;
            xmlFree((void *)attr_val);
        }
    }

    // Trigger xmlTextReaderSetErrorHandler
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderSetErrorHandler(reader, NULL);
    }

    // Trigger xmlTextReaderSetStructuredErrorHandler
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderSetStructuredErrorHandler(reader, NULL);
    }

    // Trigger xmlTextReaderGetAttributeNo
    if (xmlTextReaderRead(reader) == 1) {
        const char *attr_no = xmlTextReaderGetAttributeNo(reader, 0);
        if (attr_no) {
            (void)attr_no;
        }
    }

    // Trigger xmlReaderNewFile (with valid filename)
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderPtr file_reader = xmlReaderNewFile((const char *)"test.xml", NULL);
        if (file_reader) {
            xmlFreeTextReader(file_reader);
        }
    }

    // Trigger xmlTextReaderRelaxNGSetSchema
    if (xmlTextReaderRead(reader) == 1) {
        const char *relaxng = "relaxng:example";
        xmlTextReaderRelaxNGSetSchema(reader, relaxng);
    }

    // Trigger xmlTextReaderGetAttributeNs
    if (xmlTextReaderRead(reader) == 1) {
        const char *attr_ns = xmlTextReaderGetAttributeNs(reader, (const char *)"ns", (const char *)"attr");
        if (attr_ns) {
            (void)attr_ns;
        }
    }

    // Trigger xmlTextReaderValue
    if (xmlTextReaderRead(reader) == 1) {
        const char *val = xmlTextReaderValue(reader);
        if (val) {
            (void)val;
        }
    }

    // Trigger xmlTextReaderMoveToAttributeNo
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderMoveToAttributeNo(reader, 0);
    }

    // Trigger xmlReaderForFd (with valid fd)
    if (xmlTextReaderRead(reader) == 1) {
        int fd = 0; // Simulate valid fd
        xmlTextReaderPtr fd_reader = xmlReaderForFd(fd, NULL, NULL, options);
        if (fd_reader) {
            xmlFreeTextReader(fd_reader);
        }
    }

    // Trigger xmlNewTextReaderFilename
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderPtr file_reader = xmlNewTextReaderFilename((const char *)"test.xml", options);
        if (file_reader) {
            xmlFreeTextReader(file_reader);
        }
    }

    // Trigger xmlTextReaderGetRemainder (only if not used with close)
    if (xmlTextReaderRead(reader) == 1) {
        const char *remainder = xmlTextReaderGetRemainder(reader);
        if (remainder) {
            (void)remainder;
        }
    }

    // Trigger xmlTextReaderAttributeCount
    if (xmlTextReaderRead(reader) == 1) {
        int count = xmlTextReaderAttributeCount(reader);
        (void)count;
    }

    // Trigger xmlTextReaderPreservePattern
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderPreservePattern(reader, 1);
    }

    // Safety: avoid xmlTextReaderGetRemainder + close combo (known heap-use-after-free)
    // So we do not call xmlTextReaderClose() here — it's not needed in this path

    xmlFreeTextReader(reader);
    return 0;
}
```

```python
import os
import sys
import struct
import io
import random
from pathlib import Path

def generate_xml_with_dtd():
    # DTD with entity and namespace to trigger parser internals
    dtd_xml = b"""<?xml version="1.0"?>
<!DOCTYPE root [
  <!ENTITY ent1 "value">
  <!ENTITY ent2 "value2">
  <!ENTITY % x "ent1">
  %x;
]>
<root xmlns:ns="http://example.com">
  <element ns:attr="value" />
  <element>text</element>
  <element>&ent1;</element>
</root>"""
    return dtd_xml

def generate_xml_with_entities():
    # XML with internal entities and processing instructions
    xml = b"""<?xml version="1.0"?>
<?xml-stylesheet type="text/xsl" href="style.xsl"?>
<?processing-instruction test?>
<!DOCTYPE root [
  <!ENTITY x "value">
]>
<root>&x;</root>"""
    return xml

def generate_xml_with_cdata():
    # XML with CDATA to trigger parser state
    xml = b"""<?xml version="1.0"?>
<root>
  <![CDATA[<inner>text</inner>]]>
  <element>text</element>
</root>"""
    return xml

def generate_xml_with_comment():
    # XML with comment to trigger comment parsing
    xml = b"""<?xml version="1.0"?>
<!-- comment -->
<root>
  <element>text</element>
</root>"""
    return xml

def generate_xml_with_namespace():
    # XML with deep namespace nesting
    xml = b"""<?xml version="1.0"?>
<root xmlns:ns1="http://ns1.com" xmlns:ns2="http://ns2.com">
  <ns1:element ns2:attr="value" />
  <ns1:element>text</ns1:element>
</root>"""
    return xml

def generate_tar_with_gnu_headers():
    # GNU TAR headers with extended fields (x, g, L, K, etc.)
    header = b"ustar\x00"  # ustar prefix
    header += b"test\x00"  # name
    header += b"test\x00"  # linkname
    header += b"0000000000000000000000000000000