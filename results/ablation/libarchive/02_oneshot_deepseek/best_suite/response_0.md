```c
#include <archive.h>
#include <archive_entry.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

static int looks_like_tar(const uint8_t *data, size_t size) {
    /* ustar magic at offset 257 */
    if (size >= 265 && memcmp(data + 257, "ustar", 5) == 0)
        return 1;
    /* GNU tar magic "ustar  \0" */
    if (size >= 265 && memcmp(data + 257, "ustar  ", 7) == 0)
        return 1;
    /* A plausible 512-byte header block: check checksum field is octal */
    if (size >= 512) {
        int i;
        int ok = 1;
        for (i = 148; i < 156; ++i) {
            uint8_t c = data[i];
            if (!((c >= '0' && c <= '7') || c == ' ' || c == '\0')) {
                ok = 0;
                break;
            }
        }
        if (ok)
            return 1;
    }
    return 0;
}

/* Drain remaining data of the current entry in bounded chunks. */
static void drain_entry(struct archive *a) {
    char buf[256];
    int iter = 0;
    while (iter < 64) {
        la_ssize_t n = archive_read_data(a, buf, sizeof(buf));
        if (n <= 0)
            break;
        ++iter;
    }
}

/* Exercise entry metadata accessors (all borrowed, no free). */
static void poke_entry(struct archive_entry *e) {
    if (e == NULL)
        return;
    (void)archive_entry_filetype(e);
    (void)archive_entry_mode(e);
    (void)archive_entry_size(e);
    (void)archive_entry_size_is_set(e);
    (void)archive_entry_pathname(e);
    (void)archive_entry_pathname_utf8(e);
    (void)archive_entry_hardlink(e);
    (void)archive_entry_symlink(e);
    (void)archive_entry_uid(e);
    (void)archive_entry_gid(e);
    (void)archive_entry_uname(e);
    (void)archive_entry_gname(e);
    (void)archive_entry_mtime(e);
    (void)archive_entry_mtime_is_set(e);
    (void)archive_entry_nlink(e);
    (void)archive_entry_dev(e);
    (void)archive_entry_ino(e);
    (void)archive_entry_rdev(e);
    (void)archive_entry_strmode(e);
    (void)archive_entry_xattr_count(e);
    (void)archive_entry_xattr_reset(e);
    {
        const char *name = NULL;
        const void *val = NULL;
        size_t vsz = 0;
        int i;
        for (i = 0; i < 8; ++i) {
            if (archive_entry_xattr_next(e, &name, &val, &vsz) != ARCHIVE_OK)
                break;
        }
    }
    (void)archive_entry_acl_count(e, ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
    (void)archive_entry_acl_reset(e, ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
    {
        int type = 0, permset = 0, tag = 0, id = 0;
        const char *name = NULL;
        int i;
        for (i = 0; i < 8; ++i) {
            if (archive_entry_acl_next(e, ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                                       &type, &permset, &tag, &id, &name) != ARCHIVE_OK)
                break;
        }
    }
    (void)archive_entry_is_encrypted(e);
    (void)archive_entry_is_data_encrypted(e);
    (void)archive_entry_is_metadata_encrypted(e);
}

/* ------------------------------------------------------------------ */
/* Core reader exercise                                               */
/* ------------------------------------------------------------------ */

static void run_reader(const uint8_t *data, size_t size,
                       int use_tar, int use_gnutar, int use_empty,
                       int use_raw, int use_all,
                       int use_memory2, size_t read_size,
                       int do_skip, int do_block, int do_drain,
                       int max_entries) {
    struct archive *a = archive_read_new();
    if (a == NULL)
        return;

    if (use_all)
        archive_read_support_format_all(a);
    if (use_tar)
        archive_read_support_format_tar(a);
    if (use_gnutar)
        archive_read_support_format_gnutar(a);
    if (use_empty)
        archive_read_support_format_empty(a);
    if (use_raw)
        archive_read_support_format_raw(a);

    /* No external compression libs compiled in; only "none" filter. */
    archive_read_support_filter_none(a);

    int opened;
    if (use_memory2 && read_size > 0)
        opened = archive_read_open_memory2(a, data, size, read_size);
    else
        opened = archive_read_open_memory(a, data, size);

    if (opened == ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int i;
        for (i = 0; i < max_entries; ++i) {
            int r = archive_read_next_header(a, &entry);
            if (r == ARCHIVE_EOF)
                break;
            if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
                break;

            poke_entry(entry);

            if (do_block) {
                const void *buff = NULL;
                size_t bsz = 0;
                la_int64_t off = 0;
                int biter = 0;
                while (biter < 32) {
                    int br = archive_read_data_block(a, &buff, &bsz, &off);
                    if (br != ARCHIVE_OK)
                        break;
                    ++biter;
                }
            }

            if (do_drain)
                drain_entry(a);

            if (do_skip) {
                if (archive_read_data_skip(a) != ARCHIVE_OK)
                    break;
            }
        }
        (void)archive_read_header_position(a);
        (void)archive_read_format_capabilities(a);
        (void)archive_read_has_encrypted_entries(a);
    }

    archive_read_free(a);
}

/* ------------------------------------------------------------------ */
/* Fuzz entry point                                                   */
/* ------------------------------------------------------------------ */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096)
        return 0;

    /* Dual path: if the buffer already looks like a TAR archive, parse it
     * directly with a rich set of reader options. Otherwise treat the first
     * bytes as control flags and parse the remainder. */
    if (looks_like_tar(data, size)) {
        run_reader(data, size,
                   /*tar*/1, /*gnutar*/1, /*empty*/1, /*raw*/1, /*all*/0,
                   /*memory2*/0, 0,
                   /*skip*/1, /*block*/1, /*drain*/1,
                   /*max_entries*/64);
        /* Second pass: format_all + memory2 with a small read size. */
        run_reader(data, size,
                   /*tar*/0, /*gnutar*/0, /*empty*/0, /*raw*/0, /*all*/1,
                   /*memory2*/1, 64,
                   /*skip*/0, /*block*/1, /*drain*/1,
                   /*max_entries*/32);
        return 0;
    }

    /* Control-byte driven mode. */
    uint8_t flags = data[0];
    uint8_t flags2 = data[1];
    uint8_t read_size_sel = data[2];
    uint8_t max_entries_sel = data[3];
    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    int use_tar = (flags & 0x01) != 0;
    int use_gnutar = (flags & 0x02) != 0;
    int use_empty = (flags & 0x04) != 0;
    int use_raw = (flags & 0x08) != 0;
    int use_all = (flags & 0x10) != 0;
    int use_memory2 = (flags & 0x20) != 0;
    int do_skip = (flags2 & 0x01) != 0;
    int do_block = (flags2 & 0x02) != 0;
    int do_drain = (flags2 & 0x04) != 0;

    /* Ensure at least one format is enabled. */
    if (!use_tar && !use_gnutar && !use_empty && !use_raw && !use_all)
        use_tar = 1;

    size_t read_size = 0;
    if (use_memory2) {
        read_size = (size_t)(read_size_sel % 128) + 1;
    }

    int max_entries = (int)(max_entries_sel % 64) + 1;

    run_reader(payload, payload_size,
               use_tar, use_gnutar, use_empty, use_raw, use_all,
               use_memory2, read_size,
               do_skip, do_block, do_drain,
               max_entries);

    /* Also try parsing the full buffer (including control bytes) as a
     * raw/tar stream to explore header-detection edge cases. */
    if (payload_size > 0) {
        run_reader(data, size,
                   /*tar*/1, /*gnutar*/0, /*empty*/0, /*raw*/0, /*all*/0,
                   /*memory2*/0, 0,
                   /*skip*/0, /*block*/0, /*drain*/1,
                   /*max_entries*/16);
    }

    return 0;
}
```

```python
#!/usr/bin/env python3
"""Generate diverse, structurally valid TAR seed files for libarchive fuzzing."""
import os
import sys
import io
import struct
import tarfile
from pathlib import Path


def write_seed(out_dir, name, data):
    if len(data) > 4096:
        data = data[:4096]
    path = os.path.join(out_dir, name)
    with open(path, "wb") as f:
        f.write(data)


def make_tar(build_fn, fmt=tarfile.PAX_FORMAT):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tf:
        build_fn(tf)
    return buf.getvalue()


def add_file(tf, name, content=b"hello world\n", mode=0o644):
    ti = tarfile.TarInfo(name=name)
    ti.size = len(content)
    ti.mode = mode
    ti.mtime = 1700000000
    tf.addfile(ti, io.BytesIO(content))


def add_dir(tf, name):
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.DIRTYPE
    ti.mode = 0o755
    ti.mtime = 1700000000
    tf.addfile(ti)


def add_symlink(tf, name, target):
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.SYMTYPE
    ti.linkname = target
    ti.mode = 0o777
    ti.mtime = 1700000000
    tf.addfile(ti)


def add_hardlink(tf, name, target):
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.LNKTYPE
    ti.linkname = target
    ti.mode = 0o644
    ti.mtime = 1700000000
    tf.addfile(ti)


def add_fifo(tf, name):
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.FIFOTYPE
    ti.mode = 0o644
    ti.mtime = 1700000000
    tf.addfile(ti)


def add_chr(tf, name):
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.CHRTYPE
    ti.mode = 0o644
    ti.devmajor = 1
    ti.devminor = 3
    ti.mtime = 1700000000
    tf.addfile(ti)


def add_blk(tf, name):
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.BLKTYPE
    ti.mode = 0o644
    ti.devmajor = 8
    ti.devminor = 0
    ti.mtime = 1700000000
    tf.addfile(ti)


def add_pax(tf, name, content, pax_headers):
    ti = tarfile.TarInfo(name=name)
    ti.size = len(content)
    ti.mode = 0o644
    ti.mtime = 1700000000
    ti.pax_headers = pax_headers
    tf.addfile(ti, io.BytesIO(content))


def build_basic(tf):
    add_file(tf, "hello.txt", b"hello world\n")
    add_file(tf, "dir/file.txt", b"nested content\n")
    add_dir(tf, "dir/")


def build_symlinks(tf):
    add_file(tf, "target.txt", b"target data\n")
    add_symlink(tf, "link.txt", "target.txt")
    add_hardlink(tf, "hard.txt", "target.txt")
    add_symlink(tf, "abs_link", "/etc/passwd")


def build_special(tf):
    add_fifo(tf, "myfifo")
    add_chr(tf, "mychr")
    add_blk(tf, "myblk")
    add_dir(tf, "subdir/")


def build_longname(tf):
    long_name = "a" * 200 + "/" + "b" * 200 + ".txt"
    add_file(tf, long_name, b"long name content\n")


def build_pax(tf):
    add_pax(tf, "paxfile.txt", b"pax content\n", {
        "path": "paxfile.txt",
        "mtime": "1700000000.123456789",
        "atime": "1700000001.5",
        "ctime": "1700000002.25",
        "SCHILY.xattr.user.test": "xattrvalue",
        "SCHILY.xattr.security.selinux": "system_u:object_r:etc_t:s0",
        "comment": "a pax comment",
        "uname": "testuser",
        "gname": "testgroup",
    })


def build_pax_long(tf):
    add_pax(tf, "x" * 300, b"pax long path\n", {
        "path": "x" * 300,
        "size": "14",
    })


def build_multi(tf):
    for i in range(5):
        add_file(tf, "file%d.txt" % i, ("content %d\n" % i).encode())


def build_empty_file(tf):
    add_file(tf, "empty.txt", b"")


def build_bigfile(tf):
    add_file(tf, "big.bin", b"A" * 2000)


def build_gnu_longname(tf):
    long_name = "g" * 250 + ".txt"
    add_file(tf, long_name, b"gnu long name\n")


def build_gnu_longlink(tf):
    add_file(tf, "t.txt", b"t\n")
    ti = tarfile.TarInfo(name="glink")
    ti.type = tarfile.SYMTYPE
    ti.linkname = "l" * 250
    ti.mode = 0o777
    ti.mtime = 1700000000
    tf.addfile(ti)


def build_ustar(tf):
    add_file(tf, "ustar_file.txt", b"ustar content\n")
    add_dir(tf, "ustar_dir/")


def build_nested_dirs(tf):
    add_dir(tf, "a/")
    add_dir(tf, "a/b/")
    add_dir(tf, "a/b/c/")
    add_file(tf, "a/b/c/deep.txt", b"deep\n")


def build_unicode(tf):
    add_file(tf, "unicode_\u00e9\u00e8.txt", b"unicode\n")
    add_file(tf, "\u65e5\u672c\u8a9e.txt", b"japanese\n")


def build_sparse_like(tf):
    # A file with a large size but mostly zeros (not true sparse, but exercises size handling)
    add_file(tf, "sparse.bin", b"\x00" * 1024 + b"end")


def build_many_entries(tf):
    for i in range(20):
        add_file(tf, "e%02d.txt" % i, ("entry %d\n" % i).encode())


def build_weird_modes(tf):
    add_file(tf, "setuid.txt", b"suid\n", mode=0o4755)
    add_file(tf, "setgid.txt", b"sgid\n", mode=0o2755)
    add_file(tf, "sticky.txt", b"sticky\n", mode=0o1755)
    add_file(tf, "exec.sh", b"#!/bin/sh\necho hi\n", mode=0o755)


def build_pax_xattr(tf):
    add_pax(tf, "xattr.txt", b"xattr\n", {
        "SCHILY.xattr.user.one": "1",
        "SCHILY.xattr.user.two": "2",
        "SCHILY.xattr.user.three": "3",
    })


def build_pax_acl(tf):
    add_pax(tf, "acl.txt", b"acl\n", {
        "SCHILY.acl.access": "user::rwx,group::r-x,other::r-x",
        "SCHILY.acl.default": "user::rwx,group::r-x,other::r-x",
    })


def build_pax_sparse(tf):
    add_pax(tf, "sparse_pax.bin", b"\x00" * 512 + b"data", {
        "GNU.sparse.major": "1",
        "GNU.sparse.minor": "0",
        "GNU.sparse.name": "sparse_pax.bin",
        "GNU.sparse.realsize": "1024",
    })


def build_pax_size(tf):
    add_pax(tf, "sized.txt", b"x" * 100, {
        "size": "100",
        "path": "sized.txt",
    })


def build_pax_uid_gid(tf):
    add_pax(tf, "ids.txt", b"ids\n", {
        "uid": "12345",
        "gid": "54321",
        "uname": "user12345",
        "gname": "group54321",
    })


def build_pax_mtime(tf):
    add_pax(tf, "time.txt", b"time\n", {
        "mtime": "1234567890.987654321",
        "atime": "1234567891.111111111",
        "ctime": "1234567892.222222222",
    })


def build_pax_linkpath(tf):
    add_pax(tf, "linkpath.txt", b"linkpath\n", {
        "linkpath": "some/target/path",
    })


def build_pax_comment(tf):
    add_pax(tf, "comment.txt", b"comment\n", {
        "comment": "This is a long comment " * 5,
    })


def build_gnu_sparse(tf):
    # GNU sparse via tarfile is tricky; use a regular file with GNU format
    add_file(tf, "gnu_sparse.bin", b"\x00" * 256 + b"tail")


def build_gnu_multi(tf):
    for i in range(3):
        add_file(tf, "gnu%d.txt" % i, ("gnu %d\n" % i).encode())


def build_ustar_multi(tf):
    for i in range(3):
        add_file(tf, "ustar%d.txt" % i, ("ustar %d\n" % i).encode())


def build_control_prefixed(flags, flags2, read_size, max_entries, payload):
    return bytes([flags, flags2, read_size, max_entries]) + payload


def main():
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    seeds = []

    # PAX format seeds
    seeds.append(("pax_basic.tar", make_tar(build_basic, tarfile.PAX_FORMAT)))
    seeds.append(("pax_symlinks.tar", make_tar(build_symlinks, tarfile.PAX_FORMAT)))
    seeds.append(("pax_special.tar", make_tar(build_special, tarfile.PAX_FORMAT)))
    seeds.append(("pax_longname.tar", make_tar(build_longname, tarfile.PAX_FORMAT)))
    seeds.append(("pax_headers.tar", make_tar(build_pax, tarfile.PAX_FORMAT)))
    seeds.append(("pax_longpath.tar", make_tar(build_pax_long, tarfile.PAX_FORMAT)))
    seeds.append(("pax_multi.tar", make_tar(build_multi, tarfile.PAX_FORMAT)))
    seeds.append(("pax_empty_file.tar", make_tar(build_empty_file, tarfile.PAX_FORMAT)))
    seeds.append(("pax_bigfile.tar", make_tar(build_bigfile, tarfile.PAX_FORMAT)))
    seeds.append(("pax_nested.tar", make_tar(build_nested_dirs, tarfile.PAX_FORMAT)))
    seeds.append(("pax_unicode.tar", make_tar(build_unicode, tarfile.PAX_FORMAT)))
    seeds.append(("pax_sparse_like.tar", make_tar(build_sparse_like, tarfile.PAX_FORMAT)))
    seeds.append(("pax_many.tar", make_tar(build_many_entries, tarfile.PAX_FORMAT)))
    seeds.append(("pax_modes.tar", make_tar(build_weird_modes, tarfile.PAX_FORMAT)))
    seeds.append(("pax_xattr.tar", make_tar(build_pax_xattr, tarfile.PAX_FORMAT)))
    seeds.append(("pax_acl.tar", make_tar(build_pax_acl, tarfile.PAX_FORMAT)))
    seeds.append(("pax_sparse.tar", make_tar(build_pax_sparse, tarfile.PAX_FORMAT)))
    seeds.append(("pax_size.tar", make_tar(build_pax_size, tarfile.PAX_FORMAT)))
    seeds.append(("pax_ids.tar", make_tar(build_pax_uid_gid, tarfile.PAX_FORMAT)))
    seeds.append(("pax_mtime.tar", make_tar(build_pax_mtime, tarfile.PAX_FORMAT)))
    seeds.append(("pax_linkpath.tar", make_tar(build_pax_linkpath, tarfile.PAX_FORMAT)))
    seeds.append(("pax_comment.tar", make_tar(build_pax_comment, tarfile.PAX_FORMAT)))

    # GNU format seeds
    seeds.append(("gnu_basic.tar", make_tar(build_basic, tarfile.GNU_FORMAT)))
    seeds.append(("gnu_longname.tar", make_tar(build_gnu_longname, tarfile.GNU_FORMAT)))
    seeds.append(("gnu_longlink.tar", make_tar(build_gnu_longlink, tarfile.GNU_FORMAT)))
    seeds.append(("gnu_sparse.tar", make_tar(build_gnu_sparse, tarfile.GNU_FORMAT)))
    seeds.append(("gnu_multi.tar", make_tar(build_gnu_multi, tarfile.GNU_FORMAT)))

    # USTAR format seeds
    seeds.append(("ustar_basic.tar", make_tar(build_ustar, tarfile.USTAR_FORMAT)))
    seeds.append(("ustar_multi.tar", make_tar(build_ustar_multi, tarfile.USTAR_FORMAT)))

    # Control-prefixed seeds (flags, flags2, read_size, max_entries, payload)
    # flags: bit0=tar, bit1=gnutar, bit2=empty, bit3=raw, bit4=all, bit5=memory2
    # flags2: bit0=skip, bit1=block, bit2=drain
    pax_payload = make_tar(build_basic, tarfile.PAX_FORMAT)
    seeds.append(("ctrl_tar_skip.tar",
                  build_control_prefixed(0x01, 0x01, 0, 10, pax_payload)))
    seeds.append(("ctrl_all_block.tar",
                  build_control_prefixed(0x10, 0x02, 0, 20, pax_payload)))
    seeds.append(("ctrl_mem2.tar",
                  build_control_prefixed(0x21, 0x04, 64, 15, pax_payload)))
    seeds.append(("ctrl_gnutar.tar",
                  build_control_prefixed(0x02, 0x07, 0, 30, pax_payload)))
    seeds.append(("ctrl_raw.tar",
                  build_control_prefixed(0x08, 0x04, 0, 5, b"raw data here\n")))
    seeds.append(("ctrl_empty.tar",
                  build_control_prefixed(0x04, 0x00, 0, 1, b"")))

    # Write all seeds
    for name, data in seeds:
        write_seed(out_dir, name, data)

    print("Wrote %d seeds to %s" % (len(seeds), out_dir))


if __name__ == "__main__":
    main()
```

```dict
"ustar"
"ustar\x00"
"ustar  \x00"
"ustar\x0000"
"\x00\x00\x00\x00\x00\x00\x00\x00"
"0000644\x00"
"0000755\x00"
"0000000\x00"
"00000000000\x00"
"0000000000000000000000\x00"
"PaxHeaders"
"PaxHeaders.0"
"pax_global_header"
"GNU.sparse"
"GNU.sparse.major"
"GNU.sparse.minor"
"GNU.sparse.name"
"GNU.sparse.realsize"
"GNU.sparse.size"
"GNU.sparse.numblocks"
"GNU.sparse.offset"
"GNU.sparse.numbytes"
"SCHILY.xattr"
"SCHILY.xattr.user."
"SCHILY.acl.access"
"SCHILY.acl.default"
"SCHILY.devmajor"
"SCHILY.devminor"
"comment="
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
"hdrcharset="
"LIBARCHIVE.xattr"
"LIBARCHIVE.creationtime"
"../"
"./"
"/etc/passwd"
"etc/passwd"
"file.txt"
"dir/"
"link"
"target"
"ustar\x0000root\x00root\x00"
"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
"0000000\x000000000\x00"
"00000000000\x00"
"0000000000000000000000\x00"
"0000000000000000000000000000000000000000000000000000000000000000"
"0000000000000000000000000000000000000000000000000000000000000000\x00"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x00"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x00"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x00"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x00"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x00"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x00"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000"
"0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x0000000000000000000000000000000000000000000000000000000000000000\x00"
"000000000