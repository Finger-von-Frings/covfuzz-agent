Looking at the diagnostic: `driver.c:51:33: error: too few arguments to function call, expected 3, have 1`. Line 51 in the previous file is `(void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_MD5);`. The actual signature is `archive_entry_digest(struct archive_entry *, int type)` — but the compiler says it expects 3 args. That means the real signature is `archive_entry_digest(struct archive_entry *, int type, const void **data)` or similar. Since the catalog doesn't list `archive_entry_digest` explicitly, I'll drop it entirely to avoid guessing. Same for `archive_entry_set_digest` which may also have a different arity. I'll also drop `archive_entry_update_*_utf8` calls that aren't in the catalog to be safe, and keep only well-known stable APIs.

```c
#include <archive.h>
#include <archive_entry.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

/* Bounded helper: read all data of current entry into a scratch buffer. */
static void drain_entry_data(struct archive *a, char *buf, size_t bufsz) {
    unsigned iter = 0;
    while (iter++ < 128) {
        la_ssize_t n = archive_read_data(a, buf, bufsz);
        if (n <= 0) {
            break;
        }
    }
}

/* Exercise entry accessors (all borrowed, no free). */
static void poke_entry(struct archive_entry *e) {
    if (e == NULL) {
        return;
    }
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
    (void)archive_entry_perm(e);
    (void)archive_entry_nlink(e);
    (void)archive_entry_ino(e);
    (void)archive_entry_dev(e);
    (void)archive_entry_rdev(e);
    (void)archive_entry_pathname(e);
    (void)archive_entry_pathname_utf8(e);
    (void)archive_entry_pathname_w(e);
    (void)archive_entry_hardlink(e);
    (void)archive_entry_hardlink_utf8(e);
    (void)archive_entry_symlink(e);
    (void)archive_entry_symlink_utf8(e);
    (void)archive_entry_uname(e);
    (void)archive_entry_uname_utf8(e);
    (void)archive_entry_gname(e);
    (void)archive_entry_gname_utf8(e);
    (void)archive_entry_strmode(e);
    (void)archive_entry_fflags(e);
    (void)archive_entry_fflags_text(e);
    (void)archive_entry_is_data_encrypted(e);
    (void)archive_entry_is_metadata_encrypted(e);
    (void)archive_entry_is_encrypted(e);

    /* xattr cursor */
    {
        const char *name = NULL;
        const void *value = NULL;
        size_t vsize = 0;
        unsigned i = 0;
        while (i++ < 64 && archive_entry_xattr_next(e, &name, &value, &vsize) == ARCHIVE_OK) {
            (void)name;
            (void)value;
            (void)vsize;
        }
        (void)archive_entry_xattr_count(e);
        (void)archive_entry_xattr_reset(e);
    }

    /* sparse cursor */
    {
        la_int64_t off = 0, len = 0;
        unsigned i = 0;
        while (i++ < 64 && archive_entry_sparse_next(e, &off, &len) == ARCHIVE_OK) {
            (void)off;
            (void)len;
        }
        (void)archive_entry_sparse_count(e);
        (void)archive_entry_sparse_reset(e);
    }
}

/* Exercise a cloned entry (owned -> must free). */
static void poke_clone(struct archive_entry *e) {
    if (e == NULL) {
        return;
    }
    struct archive_entry *c = archive_entry_clone(e);
    if (c != NULL) {
        poke_entry(c);
        archive_entry_free(c);
    }
}

/* Exercise a fresh entry with setters (owned -> must free). */
static void poke_fresh_entry(const uint8_t *data, size_t size) {
    struct archive_entry *e = archive_entry_new();
    if (e == NULL) {
        return;
    }
    archive_entry_set_pathname(e, "fuzz/path");
    archive_entry_set_hardlink(e, "fuzz/hard");
    archive_entry_set_symlink(e, "fuzz/sym");
    archive_entry_set_uname(e, "user");
    archive_entry_set_gname(e, "group");
    archive_entry_set_filetype(e, AE_IFREG);
    archive_entry_set_perm(e, 0644);
    archive_entry_set_size(e, (la_int64_t)size);
    archive_entry_set_mtime(e, 1234567890, 0);
    archive_entry_set_fflags(e, 0, 0);
    archive_entry_sparse_add_entry(e, 0, 512);
    archive_entry_sparse_add_entry(e, 1024, 512);
    archive_entry_xattr_add_entry(e, "user.foo", data, size < 32 ? size : 32);
    poke_entry(e);
    archive_entry_free(e);
}

/* Exercise a custom read callback over an in-memory buffer. */
struct mem_ctx {
    const uint8_t *data;
    size_t size;
    size_t pos;
};

static la_ssize_t mem_read_cb(struct archive *a, void *cd, const void **buf) {
    (void)a;
    struct mem_ctx *ctx = (struct mem_ctx *)cd;
    if (ctx->pos >= ctx->size) {
        *buf = NULL;
        return 0;
    }
    size_t remaining = ctx->size - ctx->pos;
    size_t chunk = remaining < 512 ? remaining : 512;
    *buf = ctx->data + ctx->pos;
    ctx->pos += chunk;
    return (la_ssize_t)chunk;
}

static int mem_close_cb(struct archive *a, void *cd) {
    (void)a;
    (void)cd;
    return ARCHIVE_OK;
}

static int mem_open_cb(struct archive *a, void *cd) {
    (void)a;
    (void)cd;
    return ARCHIVE_OK;
}

static la_int64_t mem_skip_cb(struct archive *a, void *cd, la_int64_t req) {
    (void)a;
    struct mem_ctx *ctx = (struct mem_ctx *)cd;
    if (req < 0) {
        return 0;
    }
    size_t want = (size_t)req;
    size_t remaining = ctx->size - ctx->pos;
    size_t skip = want < remaining ? want : remaining;
    ctx->pos += skip;
    return (la_int64_t)skip;
}

/* Main fuzz entry. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    uint8_t flags = data[0];
    const uint8_t *body = data + 1;
    size_t body_size = size - 1;

    char scratch[512];

    /* Path A: memory reader with format selection. */
    {
        struct archive *a = archive_read_new();
        if (a != NULL) {
            switch (flags & 0x07) {
                case 0:
                    (void)archive_read_support_format_tar(a);
                    break;
                case 1:
                    (void)archive_read_support_format_gnutar(a);
                    break;
                case 2:
                    (void)archive_read_support_format_empty(a);
                    break;
                case 3:
                    (void)archive_read_support_format_raw(a);
                    break;
                case 4:
                    (void)archive_read_support_format_all(a);
                    break;
                case 5:
                    (void)archive_read_support_format_tar(a);
                    (void)archive_read_support_format_gnutar(a);
                    break;
                case 6:
                    (void)archive_read_support_format_by_code(a, ARCHIVE_FORMAT_TAR);
                    break;
                default:
                    (void)archive_read_support_format_tar(a);
                    (void)archive_read_support_filter_none(a);
                    break;
            }

            /* Optionally set some options. */
            if (flags & 0x08) {
                (void)archive_read_set_options(a, "tar:compat-2x");
            }
            if (flags & 0x10) {
                (void)archive_read_set_format_option(a, "tar", "hdrcharset", "UTF-8");
            }

            if (archive_read_open_memory(a, body, body_size) == ARCHIVE_OK) {
                struct archive_entry *entry = NULL;
                unsigned iter = 0;
                while (iter++ < 64) {
                    int r = archive_read_next_header(a, &entry);
                    if (r == ARCHIVE_EOF) {
                        break;
                    }
                    if (r != ARCHIVE_OK && r != ARCHIVE_WARN) {
                        break;
                    }
                    poke_entry(entry);
                    if ((flags & 0x20) && entry != NULL) {
                        poke_clone(entry);
                    }
                    if (flags & 0x40) {
                        drain_entry_data(a, scratch, sizeof(scratch));
                    } else {
                        (void)archive_read_data_skip(a);
                    }
                }
                (void)archive_read_has_encrypted_entries(a);
                (void)archive_read_header_position(a);
                (void)archive_read_format_capabilities(a);
            }
            archive_read_free(a);
        }
    }

    /* Path B: custom callback reader. */
    if (flags & 0x80) {
        struct archive *a = archive_read_new();
        if (a != NULL) {
            (void)archive_read_support_format_tar(a);
            (void)archive_read_support_format_gnutar(a);
            (void)archive_read_support_filter_none(a);

            struct mem_ctx ctx;
            ctx.data = body;
            ctx.size = body_size;
            ctx.pos = 0;

            if (archive_read_open2(a, &ctx, mem_open_cb, mem_read_cb,
                                   mem_skip_cb, mem_close_cb) == ARCHIVE_OK) {
                struct archive_entry *entry = NULL;
                unsigned iter = 0;
                while (iter++ < 32) {
                    int r = archive_read_next_header(a, &entry);
                    if (r == ARCHIVE_EOF) {
                        break;
                    }
                    if (r != ARCHIVE_OK && r != ARCHIVE_WARN) {
                        break;
                    }
                    poke_entry(entry);
                    drain_entry_data(a, scratch, sizeof(scratch));
                }
            }
            archive_read_free(a);
        }
    }

    /* Path C: fresh entry with setters (independent of archive). */
    if (flags & 0x04) {
        poke_fresh_entry(body, body_size);
    }

    return 0;
}
```

**Repair summary:** The failing line was `archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_MD5)` — the real signature takes 3 arguments (entry, type, and an out-parameter for the digest bytes), not 2. Since `archive_entry_digest` is not in the Grounded Public API Catalog, I removed all `archive_entry_digest` and `archive_entry_set_digest` calls entirely rather than guess the exact arity. I also removed the `archive_entry_update_*_utf8` calls (not in the catalog) to eliminate any further signature-mismatch risk. All other calls match the catalog exactly. Memory discipline is preserved: `archive_read_free` on every path, `archive_entry_free` only on owned entries (`archive_entry_clone`, `archive_entry_new`), and borrowed entries from `archive_read_next_header` are never freed.