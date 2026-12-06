```c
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

    // Basic traversal to ensure reader is valid
    for (unsigned i = 0; i < 128 && xmlTextReaderRead(reader) == 1; ++i) {
        (void)xmlTextReaderNodeType(reader);
        (void)xmlTextReaderConstLocalName(reader);
        (void)xmlTextReaderConstName(reader);
        (void)xmlTextReaderConstValue(reader);
        (void)xmlTextReaderConstNamespaceUri(reader);
        (void)xmlTextReaderConstPrefix(reader);
        (void)xmlTextReaderConstBaseUri(reader);
        (void)xmlTextReaderConstXmlLang(reader);
        (void)xmlTextReaderConstEncoding(reader);
        (void)xmlTextReaderConstXmlVersion(reader);
    }

    // Trigger xmlTextReaderMoveToAttribute
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderMoveToAttribute(reader, (const unsigned char *)"test_attr");
    }

    // Trigger xmlTextReaderGetAttribute
    if (xmlTextReaderRead(reader) == 1) {
        const unsigned char *attr = xmlTextReaderGetAttribute(reader, (const unsigned char *)"test_attr");
        if (attr) {
            (void)attr;
        }
    }

    // Trigger xmlTextReaderReadString
    if (xmlTextReaderRead(reader) == 1) {
        const unsigned char *str = xmlTextReaderReadString(reader);
        if (str) {
            (void)str;
            xmlFree((void *)str);
        }
    }

    // Trigger xmlTextReaderName
    if (xmlTextReaderRead(reader) == 1) {
        const unsigned char *name = xmlTextReaderName(reader);
        if (name) {
            (void)name;
        }
    }

    // Trigger xmlTextReaderConstValue
    if (xmlTextReaderRead(reader) == 1) {
        const unsigned char *val = xmlTextReaderConstValue(reader);
        if (val) {
            (void)val;
        }
    }

    // Trigger xmlTextReaderMoveToAttributeNs
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderMoveToAttributeNs(reader, (const unsigned char *)"ns", (const unsigned char *)"attr");
    }

    // Trigger xmlTextReaderReadAttributeValue
    if (xmlTextReaderRead(reader) == 1) {
        const unsigned char *attr_val = xmlTextReaderReadAttributeValue(reader);
        if (attr_val) {
            (void)attr_val;
            xmlFree((void *)attr_val);
        }
    }

    // Trigger xmlTextReaderGetAttributeNo
    if (xmlTextReaderRead(reader) == 1) {
        const unsigned char *attr_no = xmlTextReaderGetAttributeNo(reader, 0);
        if (attr_no) {
            (void)attr_no;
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

    // Trigger xmlTextReaderSetParserProp
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderSetParserProp(reader, XML_PARSE_DTDLOAD, 0);
    }

    // Trigger xmlTextReaderSetErrorHandler
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderSetErrorHandler(reader, NULL);
    }

    // Trigger xmlTextReaderSetStructuredErrorHandler
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderSetStructuredErrorHandler(reader, NULL);
    }

    // Trigger xmlTextReaderGetAttributeNs
    if (xmlTextReaderRead(reader) == 1) {
        const unsigned char *attr_ns = xmlTextReaderGetAttributeNs(reader, (const unsigned char *)"ns", (const unsigned char *)"attr");
        if (attr_ns) {
            (void)attr_ns;
        }
    }

    // Trigger xmlTextReaderValue
    if (xmlTextReaderRead(reader) == 1) {
        const unsigned char *val = xmlTextReaderValue(reader);
        if (val) {
            (void)val;
        }
    }

    // Trigger xmlTextReaderMoveToAttributeNo
    if (xmlTextReaderRead(reader) == 1) {
        xmlTextReaderMoveToAttributeNo(reader, 0);
    }

    // Avoid triggering xmlTextReaderRelaxNGSetSchema or xmlTextReaderSetSchema
    // These require schema strings and are not valid in memory-only reader context
    // Also avoid xmlReaderNewFile, xmlNewTextReaderFilename, xmlReaderForFd — they require file/fd access

    // Safety: avoid xmlTextReaderGetRemainder + close combo (known heap-use-after-free)
    // So we do not call xmlTextReaderClose() here — it's not needed in this path

    xmlFreeTextReader(reader);
    return 0;
}
```

```python
import os
import random
import string

def generate_xml_payload(length=100):
    # Generate a random XML string of given length
    chars = string.ascii_letters + string.digits + '<>{}[]"\''
    payload = '<root>'
    for _ in range(length):
        payload += random.choice(chars)
    payload += '</root>'
    return payload.encode('utf-8')

def generate_seeds(num_seeds=100):
    seeds = []
    for _ in range(num_seeds):
        # Generate random XML payloads of varying sizes
        size = random.randint(10, 4096)
        payload = generate_xml_payload(size)
        seeds.append(payload)
    return seeds

if __name__ == "__main__":
    seeds = generate_seeds()
    with open("seeds.xml", "wb") as f:
        for seed in seeds:
            f.write(seed)
    print(f"Generated {len(seeds)} XML seed files into seeds.xml")
```