#!/usr/bin/env python3
import os
import sys
import io
import struct
import tarfile
from pathlib import Path


def make_tar(entries, fmt=tarfile.PAX_FORMAT, pax_headers=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tf:
        for e in entries:
            ti = tarfile.TarInfo(name=e.get("name", "file"))
            ti.type = e.get("type", tarfile.REGTYPE)
            ti.mode = e.get("mode", 0o644)
            ti.uid = e.get("uid", 1000)
            ti.gid = e.get("gid", 1000)
            ti.uname = e.get("uname", "user")
            ti.gname = e.get("gname", "group")
            ti.mtime = e.get("mtime", 1000000)
            ti.linkname = e.get("linkname", "")
            ti.size = 0
            data = e.get("data", b"")
            if ti.type == tarfile.REGTYPE and data:
                ti.size = len(data)
            if pax_headers and e.get("pax"):
                ti.pax_headers = e["pax"]
            tf.addfile(ti, io.BytesIO(data) if data else None)
    return buf.getvalue()


def ctl(mode, flags=0):
    return bytes([mode | flags, 0, 0, 0])


def write_seed(out_dir, name, content):
    if len(content) > 4096:
        content = content[:4096]
    p = Path(out_dir) / name
    p.write_bytes(content)


def main():
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    seeds = []

    # 1. Simple ustar with one file
    t = make_tar([{"name": "hello.txt", "data": b"hello world\n"}], tarfile.USTAR_FORMAT)
    seeds.append(("s01_ustar_simple.tar", t))

    # 2. PAX with long filename
    longname = "a/" * 60 + "file.txt"
    t = make_tar([{"name": longname, "data": b"x" * 100}], tarfile.PAX_FORMAT)
    seeds.append(("s02_pax_longname.tar", t))

    # 3. GNU long name
    t = make_tar([{"name": "b/" * 60 + "gnu.txt", "data": b"y" * 50}], tarfile.GNU_FORMAT)
    seeds.append(("s03_gnu_longname.tar", t))

    # 4. Symlink
    t = make_tar([{"name": "link", "type": tarfile.SYMTYPE, "linkname": "target"}],
                 tarfile.USTAR_FORMAT)
    seeds.append(("s04_symlink.tar", t))

    # 5. Hardlink
    t = make_tar([
        {"name": "orig", "data": b"data"},
        {"name": "hard", "type": tarfile.LNKTYPE, "linkname": "orig"},
    ], tarfile.USTAR_FORMAT)
    seeds.append(("s05_hardlink.tar", t))

    # 6. Directory
    t = make_tar([{"name": "dir/", "type": tarfile.DIRTYPE, "mode": 0o755}],
                 tarfile.USTAR_FORMAT)
    seeds.append(("s06_dir.tar", t))

    # 7. FIFO
    t = make_tar([{"name": "fifo", "type": tarfile.FIFOTYPE}], tarfile.USTAR_FORMAT)
    seeds.append(("s07_fifo.tar", t))

    # 8. PAX with xattrs
    t = make_tar([{"name": "xfile", "data": b"z" * 20,
                   "pax": {"SCHILY.xattr.user.foo": "bar",
                           "SCHILY.xattr.user.baz": "qux"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s08_pax_xattr.tar", t))

    # 9. PAX with sparse
    t = make_tar([{"name": "sparse", "data": b"\x00" * 100 + b"data" + b"\x00" * 100,
                   "pax": {"GNU.sparse.major": "1", "GNU.sparse.minor": "0",
                           "GNU.sparse.name": "sparse",
                           "GNU.sparse.realsize": "204"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s09_pax_sparse.tar", t))

    # 10. Multiple entries
    t = make_tar([
        {"name": "a.txt", "data": b"aaa"},
        {"name": "b.txt", "data": b"bbb"},
        {"name": "c.txt", "data": b"ccc"},
    ], tarfile.USTAR_FORMAT)
    seeds.append(("s10_multi.tar", t))

    # 11. PAX with ACL
    t = make_tar([{"name": "aclfile", "data": b"acl",
                   "pax": {"SCHILY.acl.access": "user::rwx,group::r-x,other::r-x"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s11_pax_acl.tar", t))

    # 12. PAX with mtime fractional
    t = make_tar([{"name": "mtime", "data": b"m",
                   "pax": {"mtime": "1000000.123456789"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s12_pax_mtime.tar", t))

    # 13. PAX with uid/gid large
    t = make_tar([{"name": "bigid", "data": b"i",
                   "pax": {"uid": "999999999", "gid": "888888888"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s13_pax_bigid.tar", t))

    # 14. PAX with size
    t = make_tar([{"name": "bigsize", "data": b"s" * 200,
                   "pax": {"size": "200"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s14_pax_size.tar", t))

    # 15. PAX with path
    t = make_tar([{"name": "p" * 200, "data": b"p",
                   "pax": {"path": "p" * 200}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s15_pax_path.tar", t))

    # 16. PAX with linkpath
    t = make_tar([{"name": "lp", "type": tarfile.SYMTYPE,
                   "linkname": "l" * 200,
                   "pax": {"linkpath": "l" * 200}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s16_pax_linkpath.tar", t))

    # 17. PAX with uname/gname
    t = make_tar([{"name": "un", "data": b"u",
                   "pax": {"uname": "u" * 100, "gname": "g" * 100}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s17_pax_uname.tar", t))

    # 18. PAX with atime/ctime
    t = make_tar([{"name": "times", "data": b"t",
                   "pax": {"atime": "1000000", "ctime": "1000001"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s18_pax_times.tar", t))

    # 19. PAX with comment
    t = make_tar([{"name": "cmt", "data": b"c",
                   "pax": {"comment": "hello comment"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s19_pax_comment.tar", t))

    # 20. PAX with hdrcharset
    t = make_tar([{"name": "hc", "data": b"h",
                   "pax": {"hdrcharset": "BINARY"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s20_pax_hdrcharset.tar", t))

    # 21. Empty tar
    t = make_tar([], tarfile.USTAR_FORMAT)
    seeds.append(("s21_empty.tar", t))

    # 22. GNU sparse
    t = make_tar([{"name": "gnusparse", "data": b"\x00" * 50 + b"x" + b"\x00" * 50}],
                 tarfile.GNU_FORMAT)
    seeds.append(("s22_gnu_sparse.tar", t))

    # 23. PAX with multiple xattrs
    t = make_tar([{"name": "mx", "data": b"m",
                   "pax": {"SCHILY.xattr.user.a": "1",
                           "SCHILY.xattr.user.b": "2",
                           "SCHILY.xattr.user.c": "3"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s23_pax_multi_xattr.tar", t))

    # 24. PAX with default ACL
    t = make_tar([{"name": "dacl", "type": tarfile.DIRTYPE,
                   "pax": {"SCHILY.acl.default": "user::rwx,group::r-x,other::r-x"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s24_pax_dacl.tar", t))

    # 25. PAX with fflags
    t = make_tar([{"name": "ff", "data": b"f",
                   "pax": {"SCHILY.fflags": "uchg,nodump"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s25_pax_fflags.tar", t))

    # 26. PAX with digest
    t = make_tar([{"name": "dg", "data": b"d",
                   "pax": {"LIBARCHIVE.xattr.user.digest": "abc"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s26_pax_digest.tar", t))

    # 27. PAX with SCHILY.dev/ino/nlink
    t = make_tar([{"name": "dev", "data": b"d",
                   "pax": {"SCHILY.dev": "1", "SCHILY.ino": "42",
                           "SCHILY.nlink": "2"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s27_pax_dev.tar", t))

    # 28. PAX with SCHILY.realsize
    t = make_tar([{"name": "rs", "data": b"r" * 100,
                   "pax": {"SCHILY.realsize": "100"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s28_pax_realsize.tar", t))

    # 29. PAX with SCHILY.dev for char device
    t = make_tar([{"name": "chr", "type": tarfile.CHRTYPE,
                   "pax": {"SCHILY.devmajor": "1", "SCHILY.devminor": "3"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s29_pax_chrdev.tar", t))

    # 30. PAX with SCHILY.dev for block device
    t = make_tar([{"name": "blk", "type": tarfile.BLKTYPE,
                   "pax": {"SCHILY.devmajor": "8", "SCHILY.devminor": "0"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s30_pax_blkdev.tar", t))

    # 31. PAX with unknown keyword
    t = make_tar([{"name": "unk", "data": b"u",
                   "pax": {"UNKNOWN.keyword": "value"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s31_pax_unknown.tar", t))

    # 32. PAX with empty value
    t = make_tar([{"name": "ev", "data": b"e",
                   "pax": {"comment": ""}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s32_pax_emptyval.tar", t))

    # 33. PAX with very long value
    t = make_tar([{"name": "lv", "data": b"l",
                   "pax": {"comment": "x" * 500}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s33_pax_longval.tar", t))

    # 34. PAX with multiple keywords
    t = make_tar([{"name": "mk", "data": b"m" * 50,
                   "pax": {"path": "mk", "size": "50", "mtime": "1000000",
                           "uid": "1000", "gid": "1000",
                           "uname": "user", "gname": "group",
                           "comment": "multi"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s34_pax_multi.tar", t))

    # 35. PAX with SCHILY.xattr on directory
    t = make_tar([{"name": "xdir/", "type": tarfile.DIRTYPE,
                   "pax": {"SCHILY.xattr.user.dir": "val"}}],
                 tarfile.PAX_FORMAT)
    seeds.append(("s35_pax_xattr_dir.tar", t))

    # Write raw seeds (no control prefix) and control-prefixed variants.
    for i, (name, content) in enumerate(seeds):
        write_seed(out_dir, name, content)
        # Control-prefixed variant: mode 0 (tar), flags 0x80 (use control)
        write_seed(out_dir, "c_" + name, ctl(0, 0x80) + content)
        # Control-prefixed variant: mode 3 (all formats), flags 0x80|0x08|0x10
        write_seed(out_dir, "c2_" + name, ctl(3, 0x80 | 0x08 | 0x10) + content)

    # Additional malformed seeds
    write_seed(out_dir, "m01_truncated.tar", make_tar([{"name": "t", "data": b"x" * 100}])[:300])
    write_seed(out_dir, "m02_bad_checksum.tar", b"\x00" * 512)
    write_seed(out_dir, "m03_short.tar", b"ustar")
    write_seed(out_dir, "m04_control_only.bin", ctl(0, 0x80))
    write_seed(out_dir, "m05_control_fresh.bin", ctl(0, 0x80 | 0x08))
    write_seed(out_dir, "m06_control_opts.bin", ctl(0, 0x80 | 0x10))
    write_seed(out_dir, "m07_control_all.bin", ctl(7, 0x80 | 0x08 | 0x10 | 0x40))


if __name__ == "__main__":
    main()
