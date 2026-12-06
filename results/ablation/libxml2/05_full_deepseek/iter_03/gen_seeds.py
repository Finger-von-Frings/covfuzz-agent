#!/usr/bin/env python3
"""Generate diverse XML reader seeds for libxml2 xmlreader fuzzing."""
import os
import sys
import struct

MAGIC = 0xF7

def ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF,
         entry=0, opts=0x00):
    return bytes([MAGIC, mode & 0xFF, attr & 0xFF, extra & 0xFF,
                  prop & 0xFF, nav & 0xFF, entry & 0xFF, opts & 0xFF])

def write(out_dir, name, data):
    if len(data) > 4096:
        data = data[:4096]
    with open(os.path.join(out_dir, name), "wb") as f:
        f.write(data)

def main():
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    seeds = []

    # 1. Simple element with attributes.
    seeds.append(("s01_simple.xml", b'<root a="1" b="2"><child x="y">text</child></root>'))

    # 2. Namespaced document.
    seeds.append(("s02_ns.xml",
        b'<root xmlns="urn:a" xmlns:p="urn:b"><p:child p:attr="v">t</p:child></root>'))

    # 3. Multiple attributes for cursor walking.
    seeds.append(("s03_manyattrs.xml",
        b'<e a="1" b="2" c="3" d="4" e="5" f="6" g="7" h="8">x</e>'))

    # 4. Nested elements for depth.
    seeds.append(("s04_nested.xml",
        b'<a><b><c><d><e>deep</e></d></c></b></a>'))

    # 5. CDATA section.
    seeds.append(("s05_cdata.xml",
        b'<r><![CDATA[<not> & markup]]></r>'))

    # 6. Comment and PI.
    seeds.append(("s06_comment_pi.xml",
        b'<?xml version="1.0"?><!-- c --><r><?pi data?></r>'))

    # 7. DOCTYPE with internal subset.
    seeds.append(("s07_doctype.xml",
        b'<!DOCTYPE r [<!ENTITY e "val">]><r>&e;</r>'))

    # 8. Entity reference.
    seeds.append(("s08_entity.xml",
        b'<!DOCTYPE r [<!ENTITY x "hello">]><r>pre&x;post</r>'))

    # 9. Whitespace / significant whitespace.
    seeds.append(("s09_ws.xml",
        b'<r>  <a>  </a>  <b>text</b>  </r>'))

    # 10. Empty elements.
    seeds.append(("s10_empty.xml",
        b'<r><a/><b></b><c x="1"/></r>'))

    # 11. Mixed content.
    seeds.append(("s11_mixed.xml",
        b'<r>text<a>inner</a>more<b/>tail</r>'))

    # 12. Malformed: unclosed tag.
    seeds.append(("s12_malformed1.xml", b'<r><a>text'))

    # 13. Malformed: bad attribute.
    seeds.append(("s13_malformed2.xml", b'<r a= b="2">x</r>'))

    # 14. Malformed: mismatched close.
    seeds.append(("s14_malformed3.xml", b'<r><a></b></r>'))

    # 15. XML declaration with encoding.
    seeds.append(("s15_decl.xml",
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><r/>'))

    # 16. Namespace declarations on multiple levels.
    seeds.append(("s16_nsdeep.xml",
        b'<a xmlns="urn:1"><b xmlns="urn:2"><c xmlns:p="urn:3" p:x="1"/></b></a>'))

    # 17. Attribute with entity.
    seeds.append(("s17_attrent.xml",
        b'<!DOCTYPE r [<!ENTITY v "V">]><r a="&v;"/>'))

    # 18. Large-ish text content.
    seeds.append(("s18_bigtext.xml",
        b'<r>' + b'x' * 500 + b'</r>'))

    # 19. Many siblings.
    seeds.append(("s19_siblings.xml",
        b'<r>' + b''.join(b'<i>%d</i>' % i for i in range(20)) + b'</r>'))

    # 20. Processing instruction with pseudo-attrs.
    seeds.append(("s20_pi.xml",
        b'<r><?target key="value" other="x"?></r>'))

    # 21. Control-mode: full exploration on simple doc.
    seeds.append(("s21_ctrl_simple.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<root a="1" b="2"><child x="y">text</child></root>'))

    # 22. Control-mode: attribute-heavy.
    seeds.append(("s22_ctrl_attrs.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<e a="1" b="2" c="3" d="4" e="5" f="6" g="7" h="8">x</e>'))

    # 23. Control-mode: namespaced with lookup.
    seeds.append(("s23_ctrl_ns.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<root xmlns="urn:a" xmlns:p="urn:b"><p:child p:attr="v">t</p:child></root>'))

    # 24. Control-mode: entry=1 (xmlReaderForDoc path).
    seeds.append(("s24_ctrl_doc.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=1)
        + b'<r><a>1</a><b>2</b></r>'))

    # 25. Control-mode: entry=2 (URL path).
    seeds.append(("s25_ctrl_url.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=2)
        + b'<r><a x="1"/></r>'))

    # 26. Control-mode: reuse path (mode bit 0x80).
    seeds.append(("s26_ctrl_reuse.bin",
        ctrl(mode=0xFF, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<r><a>1</a><b>2</b></r>'))

    # 27. Control-mode: options with NOENT.
    seeds.append(("s27_ctrl_noent.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x02)
        + b'<!DOCTYPE r [<!ENTITY e "val">]><r>&e;</r>'))

    # 28. Control-mode: options with DTDATTR.
    seeds.append(("s28_ctrl_dtdattr.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x08)
        + b'<!DOCTYPE r [<!ATTLIST r a CDATA "def">]><r/>'))

    # 29. Control-mode: options with NOBLANKS.
    seeds.append(("s29_ctrl_noblanks.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x100 & 0xFF)
        + b'<r>  <a>  </a>  <b>text</b>  </r>'))

    # 30. Control-mode: options with RECOVER on malformed.
    seeds.append(("s30_ctrl_recover.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x01)
        + b'<r><a>text'))

    # 31. Control-mode: options with NOCDATA.
    seeds.append(("s31_ctrl_nocdata.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x4000 & 0xFF)
        + b'<r><![CDATA[data]]></r>'))

    # 32. Control-mode: options with NSCLEAN.
    seeds.append(("s32_ctrl_nsclean.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0,
             opts=0x2000 & 0xFF)
        + b'<a xmlns="urn:1"><b xmlns="urn:1"><c/></b></a>'))

    # 33. Control-mode: minimal flags (fewer API calls).
    seeds.append(("s33_ctrl_minimal.bin",
        ctrl(mode=0x01, attr=0x01, extra=0x00, prop=0x00, nav=0x00, entry=0)
        + b'<r><a x="1">t</a></r>'))

    # 34. Control-mode: max flags.
    seeds.append(("s34_ctrl_max.bin",
        ctrl(mode=0xFF, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<r xmlns:p="urn:x"><a p:q="1" r="2">t</a><b/></r>'))

    # 35. Control-mode: deep nesting with attributes.
    seeds.append(("s35_ctrl_deep.bin",
        ctrl(mode=0x7F, attr=0xFF, extra=0xFF, prop=0x0F, nav=0xFF, entry=0)
        + b'<a x="1"><b y="2"><c z="3"><d w="4">deep</d></c></b></a>'))

    for name, data in seeds:
        write(out_dir, name, data)

    print("Wrote %d seeds to %s" % (len(seeds), out_dir))

if __name__ == "__main__":
    main()
