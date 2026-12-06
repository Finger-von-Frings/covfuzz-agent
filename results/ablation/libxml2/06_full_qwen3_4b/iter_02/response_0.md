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

    // Trigger uncovered public APIs
    if (xmlTextReaderMoveToAttribute(reader) == 1) {
        (void)xmlTextReaderGetAttribute(reader, "test");
        (void)xmlTextReaderGetAttributeNs(reader, NULL, "ns", "attr");
        (void)xmlTextReaderGetAttributeNo(reader, 0);
        (void)xmlTextReaderReadString(reader);
        (void)xmlTextReaderReadAttributeValue(reader);
        (void)xmlTextReaderName(reader);
        (void)xmlTextReaderValue(reader);
        (void)xmlTextReaderConstValue(reader);
        (void)xmlTextReaderMoveToAttributeNs(reader, NULL, "ns");
        (void)xmlTextReaderMoveToAttributeNo(reader, 0);
        (void)xmlTextReaderAttributeCount(reader);
        (void)xmlTextReaderSetSchema(reader, NULL);
        (void)xmlTextReaderSetParserProp(reader, XML_PARSE_DTDLOAD, 0);
        (void)xmlTextReaderSetErrorHandler(reader, NULL);
        (void)xmlTextReaderSetStructuredErrorHandler(reader, NULL);
        (void)xmlTextReaderRelaxNGSetSchema(reader, NULL);
        (void)xmlTextReaderPreservePattern(reader, NULL);
    }

    // Trigger file-based reader (requires valid filename or file descriptor)
    // Use memory-based input only; avoid file I/O
    // xmlReaderNewFile, xmlNewTextReaderFilename are not triggered via memory input
    // So we skip them unless we simulate file-like input (not feasible here)

    // Trigger internal functions via parser state (indirectly via deep parsing)
    // We rely on parser internals being hit via complex XML constructs
    // e.g., DTD, entities, namespaces, CDATA, comments, processing instructions

    // Safe cleanup
    xmlFreeTextReader(reader);
    return 0;
}
```

```python
import os
import sys
import struct
import random
import string
from pathlib import Path

def generate_xml_entity():
    """Generate a valid XML entity reference like &amp; or &lt;"""
    entities = ["amp", "lt", "gt", "quot", "apos", "nbsp", "copy", "reg"]
    return f"&{random.choice(entities)};"

def generate_namespace():
    """Generate a namespace prefix and URI"""
    prefix = ''.join(random.choices(string.ascii_lowercase, k=3))
    uri = f"http://example.com/{random.randint(1000, 9999)}"
    return f"{{urn:example:{prefix}}}"

def generate_dtd_declaration():
    """Generate a DTD declaration to trigger parser internals"""
    return f"<!DOCTYPE root [\n    <!ENTITY ent1 \"{generate_xml_entity()}\">\n    <!ENTITY ent2 \"{generate_xml_entity()}\">\n]>"

def generate_processing_instruction():
    """Generate a processing instruction"""
    return f"<?xml-stylesheet type='text/xsl' href='style.xsl'?>"

def generate_cdata():
    """Generate CDATA section"""
    return f"[CDATA[<text>{generate_xml_entity()}</text>]]"

def generate_comment():
    """Generate a comment"""
    return f"<!-- comment with {generate_xml_entity()} -->"

def generate_nested_tag():
    """Generate a deeply nested XML tag with attributes and namespaces"""
    tag = f"<root xmlns:ns1=\"{generate_namespace()}\" ns1:attr=\"value\">"
    tag += f"<inner ns1:child=\"data\">{generate_cdata()}</inner>"
    tag += f"<inner2>{generate_comment()}</inner2>"
    tag += f"</root>"
    return tag

def generate_tar_header():
    """Generate a valid TAR header with GNU extensions"""
    header = b""
    # Standard 512-byte header
    header += b"ustar" + b"\x00" * (512 - 6 - 12)
    # GNU longname (L) and longlink (K)
    if random.random() < 0.3:
        header += b"L" + b"\x00" * 12
        header += b"K" + b"\x00" * 12
    # PAX extended headers
    if random.random() < 0.2:
        header += b"x" + b"\x00" * 12
        header += b"g" + b"\x00" * 12
        header += b"u" + b"\x00" * 12
        header += b"m" + b"\x00" * 12
    return header

def generate_valid_xml_with_hotspots():
    """Generate XML with complex structures to trigger parser internals"""
    xml = f"<?xml version='1.0' encoding='UTF-8'?>\n"
    xml += f"<root xmlns:ns1=\"{generate_namespace()}\" ns1:attr=\"value\">\n"
    xml += f"  <child ns1:child=\"data\">\n"
    xml += f"    {generate_cdata()}\n"
    xml += f"    {generate_comment()}\n"
    xml += f"    {generate_processing_instruction()}\n"
    xml += f"    <nested>{generate_dtd_declaration()}</nested>\n"
    xml += f"  </child>\n"
    xml += f"</root>"
    return xml.encode('utf-8')

def generate_tar_file_with_complex_entries():
    """Generate a TAR file with complex entries to trigger internal error handling"""
    tar_data = b""
    # Add multiple entries with GNU extensions
    for i in range(5):
        entry_header = generate_tar_header()
        entry_data = f"entry_{i}".encode('utf-8')
        # Add padding to make it valid
        pad = b"\x00" * (512 - len(entry_header) - len(entry_data))
        tar_data += entry_header + entry_data + pad
    return tar_data

def generate_seed_file(filename, content):
    """Write a seed file with content"""
    with open(filename, 'wb') as f:
        f.write(content)

def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "seeds"
    Path(out_dir).mkdir(exist_ok=True)

    # Generate seeds for uncovered public APIs
    seeds = [
        "test.xml",
        "dtd.xml",
        "nested.xml",
        "cdata.xml",
        "comment.xml",
        "pi.xml",
        "entity.xml",
        "namespace.xml",
        "deep.xml",
        "empty.xml",
        "invalid.xml",
        "large.xml",
        "truncated.xml",
        "mixed.xml",
    ]

    for seed_name in seeds:
        content = generate_valid_xml_with_hotspots()
        seed_path = os.path.join(out_dir, seed_name)
        generate_seed_file(seed_path, content)

    # Generate TAR seeds to trigger internal parser and error handling
    for i in range(10):
        tar_seed = f"tar_{i}.tar"
        tar_content = generate_tar_file_with_complex_entries()
        tar_path = os.path.join(out_dir, tar_seed)
        generate_seed_file(tar_path, tar_content)

    print(f"Generated {len(seeds)} XML and TAR seeds in {out_dir}")

if __name__ == "__main__":
    main()
```

```dict
<!DOCTYPE root [
    <!ENTITY ent1 "&amp;">
    <!ENTITY ent2 "&lt;">
]>
<root xmlns:ns1="urn:example:abc" ns1:attr="value">
    <child ns1:child="data">
        <![CDATA[<text>&amp;</text>]]>
        <!-- comment with &lt; -->
        <?xml-stylesheet type='text/xsl' href='style.xsl'?>
    </child>
    <nested>&amp;lt;</nested>
</root>

<!DOCTYPE root [
    <!ENTITY ent1 "&gt;">
]>
<root xmlns:ns1="urn:example:def">
    <inner ns1:child="data">
        <![CDATA[<text>&amp;</text>]]>
    </inner>
</root>

<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE root [
    <!ENTITY x "&amp;">
]>
<root>
    <child>&x;</child>
</root>

<!-- Test for internal entity expansion and parser state -->
<!DOCTYPE root [
    <!ENTITY x "x">
    <!ENTITY y "y">
]>
<root>&x;&y;</root>

<!-- Trigger DTD parsing and internal function calls -->
<!DOCTYPE root [
    <!ENTITY ent1 "data">
    <!ENTITY ent2 "nested">
]>
<root>&ent1;</root>

<!-- Test for namespace and attribute parsing -->
<root xmlns:ns="http://example.com/123" ns:attr="value">
    <child ns:child="data"/>
</root>

<!-- CDATA and comment nesting -->
<![CDATA[<root><comment>test</comment></root>]]>
```