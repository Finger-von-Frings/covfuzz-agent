```c
#include <libxml/xmlreader.h>
#include <libxml/parser.h>
#include <libxml/xmlmemory.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Error handler callbacks: must not free anything, just count. */
static void reader_err(void *arg, const char *msg, int severity,
                       xmlTextReaderLocatorPtr locator) {
    (void)arg; (void)msg; (void)severity;
    if (locator) {
        (void)xmlTextReaderLocatorLineNumber(locator);
        xmlChar *b = xmlTextReaderLocatorBaseURI(locator);
        if (b) xmlFree(b);
    }
}

static void reader_serr(void *arg, const xmlError *err) {
    (void)arg; (void)err;
}

/* Free a heap xmlChar* if non-NULL. */
static void freez(xmlChar *s) { if (s) xmlFree(s); }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    /* First bytes are control flags. */
    uint8_t flags = data[0];
    uint8_t mode  = data[1];
    uint8_t sel   = data[2];
    uint8_t sel2  = data[3];
    const char *buf = (const char *)(data + 4);
    int bufsize = (int)(size - 4);
    if (bufsize <= 0) {
        return 0;
    }

    int options = XML_PARSE_NONET | XML_PARSE_NO_XXE | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    if (flags & 0x01) options |= XML_PARSE_RECOVER;
    if (flags & 0x02) options |= XML_PARSE_NOENT;
    if (flags & 0x04) options |= XML_PARSE_DTDLOAD;
    if (flags & 0x08) options |= XML_PARSE_DTDATTR;
    if (flags & 0x10) options |= XML_PARSE_NOBLANKS;
    if (flags & 0x20) options |= XML_PARSE_NSCLEAN;
    if (flags & 0x40) options |= XML_PARSE_NOCDATA;
    if (flags & 0x80) options |= XML_PARSE_COMPACT;

    xmlTextReaderPtr reader = NULL;

    switch (mode & 0x03) {
    case 0:
        reader = xmlReaderForMemory(buf, bufsize, NULL, NULL, options);
        break;
    case 1:
        reader = xmlReaderForDoc((const xmlChar *)buf, NULL, NULL, options);
        break;
    case 2: {
        /* Build a reader then re-setup with memory. */
        reader = xmlNewTextReader(NULL, NULL);
        if (reader) {
            xmlParserInputBufferPtr ib =
                xmlParserInputBufferCreateMem(buf, bufsize, XML_CHAR_ENCODING_NONE);
            if (ib) {
                if (xmlTextReaderSetup(reader, ib, NULL, NULL, options) != 0) {
                    xmlFreeTextReader(reader);
                    reader = NULL;
                }
            } else {
                xmlFreeTextReader(reader);
                reader = NULL;
            }
        }
        break;
    }
    default:
        reader = xmlReaderForMemory(buf, bufsize, NULL, NULL, options);
        break;
    }

    if (reader == NULL) {
        return 0;
    }

    /* Optionally install error handlers. */
    if (flags & 0x01) {
        xmlTextReaderSetErrorHandler(reader, reader_err, NULL);
    }
    if (flags & 0x02) {
        xmlTextReaderSetStructuredErrorHandler(reader, reader_serr, NULL);
    }
    if (flags & 0x04) {
        xmlTextReaderSetMaxAmplification(reader, 1000);
    }

    /* Tweak parser properties. */
    if (flags & 0x08) {
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_SUBST_ENTITIES, 1);
    }
    if (flags & 0x10) {
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_LOADDTD, 1);
    }
    if (flags & 0x20) {
        (void)xmlTextReaderSetParserProp(reader, XML_PARSER_DEFAULTATTRS, 1);
    }
    (void)xmlTextReaderGetParserProp(reader, XML_PARSER_VALIDATE);

    unsigned iter = 0;
    while (iter < 128 && xmlTextReaderRead(reader) == 1) {
        iter++;

        int ntype = xmlTextReaderNodeType(reader);
        (void)ntype;
        (void)xmlTextReaderDepth(reader);
        (void)xmlTextReaderReadState(reader);
        (void)xmlTextReaderHasAttributes(reader);
        (void)xmlTextReaderHasValue(reader);
        (void)xmlTextReaderIsDefault(reader);
        (void)xmlTextReaderIsEmptyElement(reader);
        (void)xmlTextReaderIsNamespaceDecl(reader);
        (void)xmlTextReaderQuoteChar(reader);
        (void)xmlTextReaderAttributeCount(reader);
        (void)xmlTextReaderGetParserLineNumber(reader);
        (void)xmlTextReaderGetParserColumnNumber(reader);
        (void)xmlTextReaderByteConsumed(reader);
        (void)xmlTextReaderNormalization(reader);
        (void)xmlTextReaderIsValid(reader);
        (void)xmlTextReaderStandalone(reader);

        /* Const accessors (borrowed, never free). */
        (void)xmlTextReaderConstLocalName(reader);
        (void)xmlTextReaderConstName(reader);
        (void)xmlTextReaderConstNamespaceUri(reader);
        (void)xmlTextReaderConstPrefix(reader);
        (void)xmlTextReaderConstBaseUri(reader);
        (void)xmlTextReaderConstXmlLang(reader);
        (void)xmlTextReaderConstValue(reader);
        (void)xmlTextReaderConstEncoding(reader);
        (void)xmlTextReaderConstXmlVersion(reader);
        (void)xmlTextReaderConstString(reader, (const xmlChar *)"x");

        /* Owned accessors (must free). */
        freez(xmlTextReaderLocalName(reader));
        freez(xmlTextReaderName(reader));
        freez(xmlTextReaderNamespaceUri(reader));
        freez(xmlTextReaderPrefix(reader));
        freez(xmlTextReaderBaseUri(reader));
        freez(xmlTextReaderXmlLang(reader));
        freez(xmlTextReaderValue(reader));

        /* Attribute navigation. */
        if (xmlTextReaderHasAttributes(reader) == 1) {
            int acount = xmlTextReaderAttributeCount(reader);
            if (acount > 0) {
                int idx = (int)(sel % (unsigned)acount);
                freez(xmlTextReaderGetAttributeNo(reader, idx));
                freez(xmlTextReaderGetAttribute(reader, (const xmlChar *)"id"));
                freez(xmlTextReaderGetAttributeNs(reader, (const xmlChar *)"id",
                                                  (const xmlChar *)"http://www.w3.org/XML/1998/namespace"));
                (void)xmlTextReaderMoveToAttributeNo(reader, idx);
                (void)xmlTextReaderMoveToAttribute(reader, (const xmlChar *)"id");
                (void)xmlTextReaderMoveToAttributeNs(reader, (const xmlChar *)"id", NULL);
                if (xmlTextReaderMoveToFirstAttribute(reader) == 1) {
                    unsigned guard = 0;
                    while (guard < 16 && xmlTextReaderMoveToNextAttribute(reader) == 1) {
                        guard++;
                        freez(xmlTextReaderValue(reader));
                        (void)xmlTextReaderReadAttributeValue(reader);
                    }
                }
                (void)xmlTextReaderMoveToElement(reader);
            }
        }

        /* Namespace lookup. */
        freez(xmlTextReaderLookupNamespace(reader, (const xmlChar *)"xml"));
        freez(xmlTextReaderLookupNamespace(reader, NULL));

        /* Read string / inner / outer XML. */
        if (sel & 0x01) freez(xmlTextReaderReadString(reader));
        if (sel & 0x02) freez(xmlTextReaderReadInnerXml(reader));
        if (sel & 0x04) freez(xmlTextReaderReadOuterXml(reader));

        /* Preserve / expand / current node. */
        if (sel & 0x08) (void)xmlTextReaderPreserve(reader);
        if (sel & 0x10) (void)xmlTextReaderExpand(reader);
        if (sel & 0x20) (void)xmlTextReaderCurrentNode(reader);
        if (sel & 0x40) (void)xmlTextReaderCurrentDoc(reader);

        /* Preserve pattern. */
        if (sel2 & 0x01) {
            (void)xmlTextReaderPreservePattern(reader, (const xmlChar *)"//*", NULL);
        }

        /* Skip / next navigation. */
        if (sel2 & 0x02) {
            if (xmlTextReaderNext(reader) != 1) break;
        }
        if (sel2 & 0x04) {
            if (xmlTextReaderNextSibling(reader) != 1) break;
        }

        /* Last error. */
        (void)xmlTextReaderGetLastError(reader);
    }

    /* Remainder (owned buffer). */
    if (sel2 & 0x08) {
        xmlParserInputBufferPtr rem = xmlTextReaderGetRemainder(reader);
        if (rem) xmlFreeParserInputBuffer(rem);
    }

    /* Close then free. */
    if (sel2 & 0x10) {
        (void)xmlTextReaderClose(reader);
    }

    xmlFreeTextReader(reader);
    return 0;
}
```

```json
[
  "<root><a id=\"1\">text</a><b/></root>",
  "<?xml version=\"1.0\"?><doc xmlns:x=\"urn:x\"><x:e x:a=\"v\">hi</x:e></doc>",
  "<!DOCTYPE r [<!ENTITY e \"val\">]><r>&e;</r>",
  "<r><![CDATA[some cdata]]><c>t</c></r>",
  "<r a=\"1\" b=\"2\" c=\"3\"><s d=\"4\"/></r>",
  "<r xmlns=\"urn:default\"><child xmlns:p=\"urn:p\"><p:leaf/></child></r>",
  "<r><!-- comment --><?pi data?><t>text</t></r>",
  "<r><a><b><c>deep</c></b></a></r>",
  "<r xml:lang=\"en\"><t>hello</t></r>",
  "<r><unclosed>"
]
```