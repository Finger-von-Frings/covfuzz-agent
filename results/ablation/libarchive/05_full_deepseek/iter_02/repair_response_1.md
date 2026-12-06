```c
#include <archive.h>
#include <archive_entry.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <wchar.h>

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
    (void)archive_entry_uname_utf8(e);
    (void)archive_entry_gname_utf8(e);
    (void)archive_entry_symlink(e);
    (void)archive_entry_symlink_utf8(e);
    (void)archive_entry_hardlink(e);
    (void)archive_entry_hardlink_utf8(e);
    (void)archive_entry_nlink(e);
    (void)archive_entry_ino(e);
    (void)archive_entry_ino64(e);
    (void)archive_entry_dev(e);
    (void)archive_entry_rdev(e);
    (void)archive_entry_rdevmajor(e);
    (void)archive_entry_rdevminor(e);
    (void)archive_entry_sourcepath(e);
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
    archive_entry_set_ino64(e, 4242424242LL);
    archive_entry_set_dev(e, 1);
    archive_entry_set_rdev(e, 2);
    archive_entry_set_rdevmajor(e, 8);
    archive_entry_set_rdevminor(e, 1);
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
    archive_entry_set_symlink_utf8(e, "target2");
    archive_entry_set_hardlink_utf8(e, "hl2");
    archive_entry_copy_symlink(e, "target3");
    archive_entry_copy_hardlink(e, "hl3");
    archive_entry_copy_symlink_w(e, L"target4");
    archive_entry_copy_hardlink_w(e, L"hl4");

    /* linkify / partial_links exercise. */
    {
        struct archive_entry_linkresolver *res = archive_entry_linkresolver_new();
        if (res != NULL) {
            struct archive_entry *e2 = archive_entry_new();
            if (e2 != NULL) {
                struct archive_entry *e2b = NULL;
                archive_entry_set_pathname(e2, "a/b/c");
                archive_entry_set_nlink(e2, 2);
                archive_entry_set_size(e2, 1234);
                archive_entry_set_filetype(e2, AE_IFREG);
                archive_entry_linkify(res, &e2, &e2b);
                if (e2 != NULL) {
                    archive_entry_free(e2);
                }
                if (e2b != NULL) {
                    archive_entry_free(e2b);
                }
            }
            archive_entry_linkresolver_free(res);
        }
    }
    {
        struct archive_entry *e3 = archive_entry_new();
        if (e3 != NULL) {
            struct archive_entry *e3b = NULL;
            archive_entry_set_nlink(e3, 3);
            archive_entry_set_size(e3, 100);
            archive_entry_set_filetype(e3, AE_IFREG);
            archive_entry_partial_links(e3, &e3b);
            if (e3b != NULL) {
                archive_entry_free(e3b);
            }
            archive_entry_free(e3);
        }
    }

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
    case 6:
        archive_read_support_format_empty(a);
        break;
    case 7:
        archive_read_support_format_ar(a);
        archive_read_support_format_tar(a);
        break;
    default:
        archive_read_support_format_tar(a);
        break;
    }
    archive_read_support_filter_none(a);

    /* Exercise passphrase APIs (no-op for unencrypted, but covers code). */
    archive_read_add_passphrase(a, "secret");
    archive_read_add_passphrase(a, "");
    archive_read_set_passphrase_callback(a, NULL, NULL);

    if (archive_read_open_memory(a, buf, len) != ARCHIVE_OK) {
        archive_read_free(a);
        return;
    }

    /* Exercise has_encrypted_entries after open. */
    (void)archive_read_has_encrypted_entries(a);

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

/* Exercise archive_read_open2 / archive_read with a memory callback. */
struct mem_ctx {
    const uint8_t *buf;
    size_t len;
    size_t pos;
};

static la_ssize_t mem_read_cb(struct archive *a, void *cd, const void **buf) {
    struct mem_ctx *m = (struct mem_ctx *)cd;
    size_t remain;
    (void)a;
    if (m == NULL) {
        return 0;
    }
    remain = m->len - m->pos;
    if (remain == 0) {
        *buf = NULL;
        return 0;
    }
    if (remain > 512) {
        remain = 512;
    }
    *buf = m->buf + m->pos;
    m->pos += remain;
    return (la_ssize_t)remain;
}

static la_int64_t mem_skip_cb(struct archive *a, void *cd, la_int64_t req) {
    struct mem_ctx *m = (struct mem_ctx *)cd;
    size_t remain;
    (void)a;
    if (m == NULL || req < 0) {
        return 0;
    }
    remain = m->len - m->pos;
    if ((size_t)req > remain) {
        req = (la_int64_t)remain;
    }
    m->pos += (size_t)req;
    return req;
}

static int mem_close_cb(struct archive *a, void *cd) {
    (void)a;
    (void)cd;
    return ARCHIVE_OK;
}

static void run_open2_pass(const uint8_t *buf, size_t len) {
    struct archive *a = archive_read_new();
    struct mem_ctx m;
    if (a == NULL) {
        return;
    }
    archive_read_support_format_tar(a);
    archive_read_support_format_gnutar(a);
    archive_read_support_filter_none(a);
    m.buf = buf;
    m.len = len;
    m.pos = 0;
    if (archive_read_open2(a, &m, NULL, mem_read_cb, mem_skip_cb,
                           mem_close_cb) == ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int i;
        for (i = 0; i < 16; ++i) {
            int r = archive_read_next_header(a, &entry);
            if (r == ARCHIVE_EOF || r < ARCHIVE_WARN) {
                break;
            }
            poke_entry(entry);
            archive_read_data_skip(a);
        }
    }
    archive_read_free(a);
}

static void run_open_pass(const uint8_t *buf, size_t len) {
    struct archive *a = archive_read_new();
    struct mem_ctx m;
    if (a == NULL) {
        return;
    }
    archive_read_support_format_tar(a);
    archive_read_support_filter_none(a);
    m.buf = buf;
    m.len = len;
    m.pos = 0;
    if (archive_read_open(a, &m, NULL, mem_read_cb, mem_close_cb) == ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int i;
        for (i = 0; i < 16; ++i) {
            int r = archive_read_next_header(a, &entry);
            if (r == ARCHIVE_EOF || r < ARCHIVE_WARN) {
                break;
            }
            poke_entry(entry);
            archive_read_data_skip(a);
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
        if ((ctl & 0x20) != 0) {
            run_open2_pass(data, size);
            run_open_pass(data, size);
        }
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
        /* Exercise open2/open callback paths. */
        if ((ctl & 0x20) != 0) {
            run_open2_pass(body, blen);
            run_open_pass(body, blen);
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
            archive_read_set_filter_option(a, "none", "opt", "val");
            archive_read_set_filter_option(a, NULL, NULL, NULL);
            archive_read_set_format_option(a, NULL, NULL, NULL);
            archive_read_set_option(a, NULL, NULL, NULL);
            archive_read_free(a);
        }
    }

    /* Exercise extract_set_skip_file on a fresh archive. */
    if ((ctl & 0x04) != 0) {
        struct archive *a = archive_read_new();
        if (a != NULL) {
            archive_read_support_format_tar(a);
            archive_read_support_filter_none(a);
            archive_read_extract_set_skip_file(a, 1, 2);
            archive_read_free(a);
        }
    }

    /* Exercise callback data API. */
    if ((ctl & 0x02) != 0) {
        struct archive *a = archive_read_new();
        if (a != NULL) {
            archive_read_support_format_tar(a);
            archive_read_add_callback_data(a, NULL, 0);
            archive_read_free(a);
        }
    }

    return 0;
}
```