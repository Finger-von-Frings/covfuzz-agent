```c
#include <archive.h>
#include <archive_entry.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

/* Helper: drain remaining data of current entry in bounded chunks. */
static void drain_entry(struct archive *a, int max_chunks) {
    char buf[1024];
    int i;
    for (i = 0; i < max_chunks; ++i) {
        la_ssize_t n = archive_read_data(a, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
    }
}

/* Helper: exercise entry attribute accessors (all borrowed, no free). */
static void poke_entry(struct archive_entry *e) {
    if (e == NULL) {
        return;
    }
    (void)archive_entry_pathname(e);
    (void)archive_entry_pathname_utf8(e);
    (void)archive_entry_pathname_w(e);
    (void)archive_entry_filetype(e);
    (void)archive_entry_mode(e);
    (void)archive_entry_size(e);
    (void)archive_entry_size_is_set(e);
    (void)archive_entry_mtime(e);
    (void)archive_entry_mtime_is_set(e);
    (void)archive_entry_atime(e);
    (void)archive_entry_ctime(e);
    (void)archive_entry_uid(e);
    (void)archive_entry_gid(e);
    (void)archive_entry_uname(e);
    (void)archive_entry_gname(e);
    (void)archive_entry_symlink(e);
    (void)archive_entry_symlink_utf8(e);
    (void)archive_entry_hardlink(e);
    (void)archive_entry_hardlink_utf8(e);
    (void)archive_entry_linkresolver_get_hardlink(e);
    (void)archive_entry_nlink(e);
    (void)archive_entry_ino(e);
    (void)archive_entry_dev(e);
    (void)archive_entry_rdev(e);
    (void)archive_entry_fflags(e, NULL, NULL);
    (void)archive_entry_fflags_text(e);
    (void)archive_entry_strmode(e);
    (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_MD5);
    (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA1);
    (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA256);
    (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA384);
    (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA512);
    (void)archive_entry_is_data_encrypted(e);
    (void)archive_entry_is_metadata_encrypted(e);
    (void)archive_entry_is_encrypted(e);

    /* Sparse map iteration (bounded). */
    {
        int i;
        la_int64_t off, len;
        for (i = 0; i < 16; ++i) {
            if (archive_entry_sparse_next(e, &off, &len) != ARCHIVE_OK) {
                break;
            }
        }
        (void)archive_entry_sparse_count(e);
    }

    /* Xattr iteration (bounded). */
    {
        int i;
        const char *name;
        const void *val;
        size_t sz;
        for (i = 0; i < 16; ++i) {
            if (archive_entry_xattr_next(e, &name, &val, &sz) != ARCHIVE_OK) {
                break;
            }
        }
        (void)archive_entry_xattr_count(e);
        (void)archive_entry_xattr_reset(e);
    }

    /* ACL text accessors (borrowed). */
    (void)archive_entry_acl_text(e, ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
    (void)archive_entry_acl_text(e, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT);
    {
        int i;
        struct archive_acl_entry ae;
        for (i = 0; i < 16; ++i) {
            if (archive_entry_acl_next(e, ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                                       ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
                                       &ae) != ARCHIVE_OK) {
                break;
            }
        }
    }
}

/* Helper: exercise a cloned entry (must be freed). */
static void poke_clone(struct archive_entry *e) {
    struct archive_entry *c;
    if (e == NULL) {
        return;
    }
    c = archive_entry_clone(e);
    if (c != NULL) {
        poke_entry(c);
        archive_entry_free(c);
    }
}

/* Helper: exercise a fresh entry with setters (must be freed). */
static void poke_fresh_entry(void) {
    struct archive_entry *e = archive_entry_new();
    if (e == NULL) {
        return;
    }
    archive_entry_set_pathname(e, "a/b/c");
    archive_entry_set_filetype(e, AE_IFREG);
    archive_entry_set_perm(e, 0644);
    archive_entry_set_size(e, 1234);
    archive_entry_set_mtime(e, 1000000, 0);
    archive_entry_set_uid(e, 1000);
    archive_entry_set_gid(e, 1000);
    archive_entry_set_uname(e, "user");
    archive_entry_set_gname(e, "group");
    archive_entry_set_symlink(e, "target");
    archive_entry_set_hardlink(e, "hl");
    archive_entry_set_nlink(e, 2);
    archive_entry_set_ino(e, 42);
    archive_entry_set_dev(e, 1);
    archive_entry_set_rdev(e, 2);
    archive_entry_set_fflags(e, 0, "uchg");
    archive_entry_set_digest(e, ARCHIVE_ENTRY_DIGEST_MD5, "0123456789abcdef0123456789abcdef");
    archive_entry_sparse_add_entry(e, 0, 100);
    archive_entry_sparse_add_entry(e, 200, 50);
    archive_entry_xattr_add_entry(e, "user.foo", "bar", 3);
    archive_entry_acl_add_entry(e, ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                                ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_EXECUTE,
                                ARCHIVE_ENTRY_ACL_USER, 1000, "user");
    (void)archive_entry_update_pathname_utf8(e, "a/b/c");
    (void)archive_entry_update_symlink_utf8(e, "target");
    (void)archive_entry_update_hardlink_utf8(e, "hl");
    (void)archive_entry_update_link_utf8(e, "link");
    poke_entry(e);
    archive_entry_free(e);
}

/* Helper: run a full read pass over a buffer with a given format setup. */
static void run_pass(const uint8_t *buf, size_t len, int mode, int max_entries) {
    struct archive *a = archive_read_new();
    struct archive_entry *entry = NULL;
    int i;

    if (a == NULL) {
        return;
    }

    switch (mode) {
    case 0:
        archive_read_support_format_tar(a);
        break;
    case 1:
        archive_read_support_format_gnutar(a);
        break;
    case 2:
        archive_read_support_format_tar(a);
        archive_read_support_format_gnutar(a);
        break;
    case 3:
        archive_read_support_format_all(a);
        break;
    case 4:
        archive_read_support_format_empty(a);
        archive_read_support_format_tar(a);
        break;
    case 5:
        archive_read_support_format_raw(a);
        break;
    default:
        archive_read_support_format_tar(a);
        break;
    }
    archive_read_support_filter_none(a);

    if (archive_read_open_memory(a, buf, len) != ARCHIVE_OK) {
        archive_read_free(a);
        return;
    }

    for (i = 0; i < max_entries; ++i) {
        int r = archive_read_next_header(a, &entry);
        if (r == ARCHIVE_EOF) {
            break;
        }
        if (r < ARCHIVE_WARN) {
            break;
        }
        if (r == ARCHIVE_OK || r == ARCHIVE_WARN) {
            poke_entry(entry);
            if ((i & 3) == 0) {
                poke_clone(entry);
            }
            /* Alternate between data drain and skip. */
            if ((i & 1) == 0) {
                drain_entry(a, 8);
            } else {
                archive_read_data_skip(a);
            }
        }
    }

    archive_read_free(a);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    /* Control byte 0: mode selector. */
    uint8_t ctl = data[0];
    int mode = ctl & 0x07;
    int use_control = (ctl & 0x80) != 0;

    /* Dual path: if the buffer looks like a raw TAR (ustar magic at 257),
     * parse it directly regardless of control byte. */
    int looks_tar = 0;
    if (size >= 512) {
        if (memcmp(data + 257, "ustar", 5) == 0) {
            looks_tar = 1;
        }
    }

    if (looks_tar && !use_control) {
        /* Raw TAR path: try multiple format setups. */
        run_pass(data, size, 0, 64);
        run_pass(data, size, 2, 32);
        run_pass(data, size, 3, 16);
        return 0;
    }

    /* Control-prefixed path: skip first 4 bytes as control header. */
    {
        const uint8_t *body = data + 4;
        size_t blen = size - 4;
        if (blen == 0) {
            return 0;
        }
        run_pass(body, blen, mode, 64);
        /* Also try full buffer (in case control bytes are part of data). */
        if ((ctl & 0x40) != 0) {
            run_pass(data, size, mode, 32);
        }
    }

    /* Exercise fresh entry setters occasionally. */
    if ((ctl & 0x08) != 0) {
        poke_fresh_entry();
    }

    /* Exercise options API. */
    if ((ctl & 0x10) != 0) {
        struct archive *a = archive_read_new();
        if (a != NULL) {
            archive_read_support_format_tar(a);
            archive_read_set_format_option(a, "tar", "hdrcharset", "UTF-8");
            archive_read_set_option(a, "read", "bytes-in-advance", "1024");
            archive_read_set_options(a, "tar:compat-2x");
            archive_read_free(a);
        }
    }

    return 0;
}
```

```python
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
```

```dict
"ustar\x00"
"ustar  \x00"
"ustar\x0000"
"\x00\x00\x00\x00\x00\x00\x00\x00"
"PaxHeader"
"pax_global_header"
"GNU.sparse.major"
"GNU.sparse.minor"
"GNU.sparse.name"
"GNU.sparse.realsize"
"GNU.sparse.size"
"GNU.sparse.numblocks"
"GNU.sparse.offset"
"GNU.sparse.numbytes"
"SCHILY.xattr."
"SCHILY.acl.access"
"SCHILY.acl.default"
"SCHILY.fflags"
"SCHILY.dev"
"SCHILY.ino"
"SCHILY.nlink"
"SCHILY.devmajor"
"SCHILY.devminor"
"SCHILY.realsize"
"LIBARCHIVE.xattr."
"LIBARCHIVE.creationtime"
"hdrcharset"
"BINARY"
"UTF-8"
"path="
"linkpath="
"size="
"uid="
"gid="
"uname="
"gname="
"mtime="
"atime="
"ctime="
"comment="
"charset="
"tar"
"gnutar"
"compat-2x"
"hdrcharset"
"bytes-in-advance"
"read"
"format"
"filter"
"none"
"empty"
"raw"
"0123456789abcdef"
"user::rwx"
"group::r-x"
"other::r-x"
"uchg"
"nodump"
"user.foo"
"user.bar"
"user.baz"
"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
"0000644\x00"
"0000000\x00"
"00000000000\x00"
"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
```