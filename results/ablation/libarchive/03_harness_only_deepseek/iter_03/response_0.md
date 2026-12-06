```c
#include <archive.h>
#include <archive_entry.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Helper: exercise entry-level APIs that are currently uncovered. */
static void exercise_entry_apis(struct archive_entry *entry) {
    if (entry == NULL) {
        return;
    }

    /* xattr iteration */
    const char *xname = NULL;
    const void *xval = NULL;
    size_t xsize = 0;
    int xi = 0;
    while (archive_entry_xattr_next(entry, &xname, &xval, &xsize) == ARCHIVE_OK) {
        if (++xi > 64) break;
    }
    /* add an xattr entry */
    archive_entry_xattr_add_entry(entry, "user.test", "val", 3);
    archive_entry_xattr_add_entry(entry, "user.test2", "v2", 2);

    /* sparse iteration */
    int64_t soff = 0, slen = 0;
    int si = 0;
    while (archive_entry_sparse_next(entry, &soff, &slen) == ARCHIVE_OK) {
        if (++si > 64) break;
    }
    archive_entry_sparse_add_entry(entry, 0, 512);
    archive_entry_sparse_add_entry(entry, 1024, 256);
    (void)archive_entry_sparse_count(entry);

    /* digest */
    archive_entry_set_digest(entry, ARCHIVE_ENTRY_DIGEST_MD5,
                             "0123456789abcdef0123456789abcdef");
    (void)archive_entry_digest(entry, ARCHIVE_ENTRY_DIGEST_MD5);
    (void)archive_entry_digest(entry, ARCHIVE_ENTRY_DIGEST_SHA1);
    (void)archive_entry_digest(entry, ARCHIVE_ENTRY_DIGEST_SHA256);
    (void)archive_entry_digest(entry, ARCHIVE_ENTRY_DIGEST_SHA384);
    (void)archive_entry_digest(entry, ARCHIVE_ENTRY_DIGEST_SHA512);

    /* fflags text */
    (void)archive_entry_fflags_text(entry);

    /* hardlink / symlink / link utf8 updates */
    archive_entry_set_hardlink(entry, "hl_target");
    (void)archive_entry_hardlink(entry);
    (void)archive_entry_hardlink_utf8(entry);
    (void)archive_entry_hardlink_w(entry);
    archive_entry_update_hardlink_utf8(entry, "hl_target2");
    archive_entry_update_symlink_utf8(entry, "sl_target");
    archive_entry_update_link_utf8(entry, "ln_target");

    /* rdev */
    (void)archive_entry_rdev(entry);

    /* clone + free */
    struct archive_entry *clone = archive_entry_clone(entry);
    if (clone != NULL) {
        archive_entry_free(clone);
    }
}

/* Helper: read all data from current entry. */
static void drain_data(struct archive *reader) {
    char chunk[512];
    int i = 0;
    while (i++ < 128) {
        ssize_t n = archive_read_data(reader, chunk, sizeof(chunk));
        if (n <= 0) {
            break;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    /* First 2 bytes: control flags */
    uint8_t flags = data[0];
    uint8_t mode = data[1];
    const uint8_t *payload = data + 2;
    size_t payload_size = size - 2;

    struct archive *reader = archive_read_new();
    if (reader == NULL) {
        return 0;
    }

    /* Support formats */
    archive_read_support_format_tar(reader);
    if (flags & 0x01) {
        archive_read_support_format_empty(reader);
    }
    if (flags & 0x02) {
        archive_read_support_format_raw(reader);
    }
    if (flags & 0x04) {
        archive_read_support_format_gnutar(reader);
    }
    if (flags & 0x08) {
        archive_read_support_format_ustar(reader);
    }
    if (flags & 0x10) {
        archive_read_support_format_7zip(reader);
    }
    if (flags & 0x20) {
        archive_read_support_format_zip(reader);
    }
    if (flags & 0x40) {
        archive_read_support_format_cpio(reader);
    }
    if (flags & 0x80) {
        archive_read_support_format_mtree(reader);
    }

    /* Support filters (all off in this build, but harmless) */
    archive_read_support_filter_all(reader);

    /* Open with different modes */
    int open_ok = 0;
    if (mode & 0x01) {
        /* archive_read_open2 with NULL callbacks - will fail gracefully */
        open_ok = (archive_read_open2(reader, NULL, NULL, NULL, NULL, NULL) == ARCHIVE_OK);
    } else if (mode & 0x02) {
        /* archive_read_open with NULL callbacks */
        open_ok = (archive_read_open(reader, NULL, NULL, NULL, NULL) == ARCHIVE_OK);
    } else {
        open_ok = (archive_read_open_memory(reader, payload, payload_size) == ARCHIVE_OK);
    }

    if (open_ok) {
        /* Add callback data */
        if (mode & 0x04) {
            archive_read_add_callback_data(reader, NULL, 0);
        }

        /* Set skip file */
        if (mode & 0x08) {
            archive_read_extract_set_skip_file(reader, 0, 0);
        }

        /* Check encrypted entries */
        (void)archive_read_has_encrypted_entries(reader);

        struct archive_entry *entry = NULL;
        int iter = 0;
        while (iter++ < 64) {
            int r = archive_read_next_header(reader, &entry);
            if (r != ARCHIVE_OK) {
                break;
            }

            /* Exercise entry APIs on the borrowed entry */
            exercise_entry_apis(entry);

            /* Read data in various ways */
            if (mode & 0x10) {
                /* read_data_block */
                const void *block = NULL;
                size_t bsize = 0;
                int64_t offset = 0;
                int bi = 0;
                while (bi++ < 64) {
                    int br = archive_read_data_block(reader, &block, &bsize, &offset);
                    if (br != ARCHIVE_OK) break;
                }
            } else if (mode & 0x20) {
                /* read_data_skip */
                archive_read_data_skip(reader);
            } else {
                drain_data(reader);
            }

            /* Exercise entry APIs again after data read */
            if (mode & 0x40) {
                exercise_entry_apis(entry);
            }
        }

        /* Try seek */
        if (mode & 0x80) {
            (void)archive_read_seek(reader, 0, SEEK_SET);
        }
    }

    archive_read_free(reader);
    return 0;
}
```