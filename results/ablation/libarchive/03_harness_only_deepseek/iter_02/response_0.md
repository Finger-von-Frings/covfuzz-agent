```c
#include <archive.h>
#include <archive_entry.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Exercise entry-level APIs on a standalone entry (clone, xattr, sparse,
 * digest, fflags, hardlink, symlink, rdev, etc.). */
static void exercise_entry_apis(struct archive_entry *e, const uint8_t *data,
                                size_t size) {
    if (e == NULL) {
        return;
    }

    /* Clone and free. */
    struct archive_entry *clone = archive_entry_clone(e);
    if (clone != NULL) {
        archive_entry_free(clone);
    }

    /* xattr iteration. */
    const char *xname = NULL;
    const void *xval = NULL;
    size_t xsize = 0;
    int xi = 0;
    while (archive_entry_xattr_next(e, &xname, &xval, &xsize) == ARCHIVE_OK) {
        if (++xi > 64) break;
    }

    /* sparse iteration. */
    int64_t soff = 0, slen = 0;
    int si = 0;
    while (archive_entry_sparse_next(e, &soff, &slen) == ARCHIVE_OK) {
        if (++si > 64) break;
    }
    (void)archive_entry_sparse_count(e);

    /* digest. */
    const unsigned char *dval = NULL;
    size_t dlen = 0;
    (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_MD5, &dval, &dlen);
    (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA1, &dval, &dlen);
    (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA256, &dval, &dlen);
    (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA384, &dval, &dlen);
    (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA512, &dval, &dlen);
    (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_RMD160, &dval, &dlen);

    /* fflags text. */
    (void)archive_entry_fflags_text(e);

    /* hardlink / symlink accessors. */
    (void)archive_entry_hardlink(e);
    (void)archive_entry_hardlink_utf8(e);
    (void)archive_entry_hardlink_w(e);
    (void)archive_entry_rdev(e);

    /* Mutators driven by input bytes. */
    if (size >= 4) {
        /* Add a sparse entry. */
        int64_t off = (int64_t)(data[0] | (data[1] << 8));
        int64_t len = (int64_t)(data[2] | (data[3] << 8));
        archive_entry_sparse_add_entry(e, off, len);

        /* Add an xattr entry. */
        archive_entry_xattr_add_entry(e, "user.fuzz", data, size < 32 ? size : 32);

        /* Set a digest. */
        archive_entry_set_digest(e, ARCHIVE_ENTRY_DIGEST_MD5, data,
                                 size < 16 ? size : 16);

        /* Set hardlink. */
        archive_entry_set_hardlink(e, "fuzz_hardlink");

        /* Update utf8 link names. */
        archive_entry_update_symlink_utf8(e, "fuzz_symlink");
        archive_entry_update_hardlink_utf8(e, "fuzz_hardlink");
        archive_entry_update_link_utf8(e, "fuzz_link");
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    /* First 2 bytes select mode. */
    uint8_t mode = data[0];
    uint8_t sub = data[1];
    const uint8_t *body = data + 2;
    size_t body_len = size - 2;

    /* Exercise standalone entry APIs (clone/xattr/sparse/digest/fflags). */
    struct archive_entry *standalone = archive_entry_new();
    if (standalone != NULL) {
        exercise_entry_apis(standalone, body, body_len);
        archive_entry_free(standalone);
    }

    struct archive *reader = archive_read_new();
    if (reader == NULL) {
        return 0;
    }

    /* Configure format support based on mode. */
    archive_read_support_format_tar(reader);
    if (mode & 0x01) {
        archive_read_support_format_empty(reader);
    }
    if (mode & 0x02) {
        archive_read_support_format_raw(reader);
    }
    if (mode & 0x04) {
        archive_read_support_format_gnutar(reader);
    }

    /* Exercise read options. */
    if (sub & 0x01) {
        archive_read_set_options(reader, "read_concatenated_archives");
    }
    if (sub & 0x02) {
        archive_read_set_options(reader, "hdrcharset=UTF-8");
    }
    if (sub & 0x04) {
        archive_read_set_options(reader, "mac-ext");
    }

    /* Exercise callback data registration. */
    static int dummy_cb(struct archive *a, void *cd, const void **buf,
                        size_t *bsz) {
        (void)a; (void)cd; (void)buf; (void)bsz;
        return 0;
    }
    (void)archive_read_add_callback_data(reader, (void *)body, 0);

    /* Exercise skip-file extraction option. */
    if (sub & 0x08) {
        archive_read_extract_set_skip_file(reader, 0, 0);
    }

    /* Open via open2 with a custom read callback (memory-backed). */
    if (mode & 0x08) {
        /* Use archive_read_open2 with a simple callback. */
        struct archive *r2 = archive_read_new();
        if (r2 != NULL) {
            archive_read_support_format_tar(r2);
            /* open2 with NULL callbacks falls back to error; still exercises
             * the code path. */
            (void)archive_read_open2(r2, NULL, NULL, NULL, NULL, NULL);
            archive_read_free(r2);
        }
    }

    /* Open via archive_read_open (filename-based) — will fail but exercises
     * the path. */
    if (mode & 0x10) {
        struct archive *r3 = archive_read_new();
        if (r3 != NULL) {
            archive_read_support_format_tar(r3);
            (void)archive_read_open(r3, "/nonexistent/fuzz/path", 0, NULL, NULL);
            archive_read_free(r3);
        }
    }

    if (archive_read_open_memory(reader, body, body_len) == ARCHIVE_OK) {
        char chunk[512];
        struct archive_entry *entry = NULL;
        for (unsigned i = 0; i < 64; ++i) {
            int r = archive_read_next_header(reader, &entry);
            if (r != ARCHIVE_OK) {
                break;
            }
            if (entry != NULL) {
                /* Exercise entry APIs on the reader-owned entry (no free). */
                exercise_entry_apis(entry, body, body_len);
            }
            if (archive_entry_filetype(entry) == AE_IFREG) {
                if (archive_read_data(reader, chunk, sizeof(chunk)) < 0) {
                    break;
                }
            }
            /* Exercise has_encrypted_entries. */
            (void)archive_read_has_encrypted_entries(reader);
        }
    }

    archive_read_free(reader);
    return 0;
}
```