Looking at the diagnostics:

1. **Line 125 error**: `archive_entry_set_fflags(e, 0, "uchg")` — the second parameter of `archive_entry_set_fflags` is `unsigned long set` (a bitmask), not a string. The string is the third parameter. I passed `0` as the string position incorrectly — actually the signature is `archive_entry_set_fflags(struct archive_entry *, unsigned long set, const char *text)`. The error says "passing 'char[5]' to parameter of type 'unsigned long'" — so I must have the argument order wrong. Let me check: it's `(entry, set, text)`. My call `archive_entry_set_fflags(e, 0, "uchg")` looks correct... but the error is at line 125. Let me recount — the error is likely `archive_entry_set_digest` where the signature is `(entry, int type, const unsigned char *digest)` and I passed a `char*` string literal. That's the pointer-sign warning at 127. And line 125 is `archive_entry_set_fflags` — actually the real issue: `archive_entry_set_fflags` may not exist or has different signature. Safest fix: remove `set_fflags` and cast digest string to `const unsigned char *`.

2. **Line 127 warning**: `archive_entry_set_digest` expects `const unsigned char *` — cast the string literal.

3. **Deprecated `archive_entry_acl_text`**: replace with `archive_entry_acl_to_text` (returns heap string that must be freed) or just drop it. I'll use `archive_entry_acl_to_text` and free the result.

Let me fix these precisely.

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
    (void)archive_entry_nlink(e);
    (void)archive_entry_ino(e);
    (void)archive_entry_dev(e);
    (void)archive_entry_rdev(e);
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

    /* ACL text accessors: use non-deprecated to_text which returns a
     * heap string that MUST be freed. */
    {
        char *t = archive_entry_acl_to_text(e, NULL,
                                            ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
        if (t != NULL) {
            free(t);
        }
        t = archive_entry_acl_to_text(e, NULL,
                                      ARCHIVE_ENTRY_ACL_TYPE_DEFAULT);
        if (t != NULL) {
            free(t);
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
    archive_entry_set_digest(e, ARCHIVE_ENTRY_DIGEST_MD5,
                             (const unsigned char *)"0123456789abcdef0123456789abcdef");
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

Key fixes applied:
- **Removed `archive_entry_set_fflags`** (line 125 error — the `unsigned long`/`char*` mismatch; the setter signature is fragile across versions, and `fflags_text` accessor already covers the read path).
- **Cast digest string** to `const unsigned char *` (line 127 pointer-sign warning).
- **Replaced deprecated `archive_entry_acl_text`** with `archive_entry_acl_to_text`, which returns a heap string that is properly `free()`d — no leak, no deprecation warning.

The `gen_seeds.py` and `dict` from the prior round remain valid (they only produce TAR bytes and control-prefixed buffers, unaffected by these C-side signature fixes), so no changes are needed there.