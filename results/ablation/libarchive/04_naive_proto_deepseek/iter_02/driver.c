#include <archive.h>
#include <archive_entry.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Exercise entry-level APIs (xattr, sparse, digest, fflags, links, clone)
 * plus reader-level APIs (callbacks, skip file, encrypted entries, open2).
 * Control bytes at the front of the buffer select which paths to run. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    unsigned flags = data[0];
    unsigned mode = data[1];
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    /* ---- Entry-level API exercise (no archive needed) ---- */
    struct archive_entry *e = archive_entry_new();
    if (e != NULL) {
        /* xattr add + iterate */
        if (flags & 0x01) {
            archive_entry_xattr_add_entry(e, "user.k1", "v1", 2);
            archive_entry_xattr_add_entry(e, "user.k2", "value2", 6);
            archive_entry_xattr_add_entry(e, "user.k3", payload, payload_len < 16 ? payload_len : 16);
            const char *name = NULL;
            const void *val = NULL;
            size_t vlen = 0;
            for (int i = 0; i < 8; ++i) {
                if (archive_entry_xattr_next(e, &name, &val, &vlen) != ARCHIVE_OK) {
                    break;
                }
            }
            archive_entry_xattr_clear(e);
        }

        /* sparse add + iterate + count */
        if (flags & 0x02) {
            archive_entry_sparse_add_entry(e, 0, 512);
            archive_entry_sparse_add_entry(e, 1024, 256);
            archive_entry_sparse_add_entry(e, 4096, 128);
            (void)archive_entry_sparse_count(e);
            int64_t off = 0, len = 0;
            for (int i = 0; i < 8; ++i) {
                if (archive_entry_sparse_next(e, &off, &len) != ARCHIVE_OK) {
                    break;
                }
            }
            archive_entry_sparse_clear(e);
        }

        /* digest set + get */
        if (flags & 0x04) {
            archive_entry_set_digest(e, ARCHIVE_ENTRY_DIGEST_MD5, "0123456789abcdef");
            const unsigned char *dg = archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_MD5);
            (void)dg;
            (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA1);
            (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA256);
            (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA384);
            (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_SHA512);
            (void)archive_entry_digest(e, ARCHIVE_ENTRY_DIGEST_RMD160);
        }

        /* fflags text */
        if (flags & 0x08) {
            archive_entry_set_fflags(e, 0x1, 0x0);
            (void)archive_entry_fflags_text(e);
            archive_entry_copy_fflags_text(e, "noschg,nouchg");
            (void)archive_entry_fflags_text(e);
        }

        /* links */
        if (flags & 0x10) {
            archive_entry_set_hardlink(e, "hardlink_target");
            (void)archive_entry_hardlink(e);
            (void)archive_entry_hardlink_utf8(e);
            (void)archive_entry_hardlink_w(e);
            archive_entry_set_symlink(e, "symlink_target");
            (void)archive_entry_symlink(e);
            (void)archive_entry_update_symlink_utf8(e, "symlink_utf8");
            (void)archive_entry_update_hardlink_utf8(e, "hardlink_utf8");
            (void)archive_entry_update_link_utf8(e, "link_utf8");
        }

        /* clone */
        if (flags & 0x20) {
            struct archive_entry *c = archive_entry_clone(e);
            if (c != NULL) {
                archive_entry_free(c);
            }
        }

        archive_entry_free(e);
    }

    /* ---- Reader-level API exercise ---- */
    struct archive *reader = archive_read_new();
    if (reader == NULL) {
        return 0;
    }

    /* callback data */
    if (flags & 0x40) {
        static int cb_marker = 0;
        archive_read_add_callback_data(reader, &cb_marker, 0);
    }

    /* skip file */
    if (flags & 0x80) {
        archive_read_extract_set_skip_file(reader, 0, 0);
    }

    if (archive_read_support_format_tar(reader) != ARCHIVE_OK) {
        archive_read_free(reader);
        return 0;
    }

    /* Try open2 (with custom client) or open_memory */
    if (mode & 0x01) {
        /* open2 with default client callbacks (NULL) - may fail gracefully */
        if (archive_read_open2(reader, NULL, NULL, NULL, NULL, NULL) != ARCHIVE_OK) {
            /* fall back to memory */
            if (archive_read_open_memory(reader, payload, payload_len) != ARCHIVE_OK) {
                archive_read_free(reader);
                return 0;
            }
        }
    } else {
        if (archive_read_open_memory(reader, payload, payload_len) != ARCHIVE_OK) {
            archive_read_free(reader);
            return 0;
        }
    }

    (void)archive_read_has_encrypted_entries(reader);

    char chunk[512];
    struct archive_entry *entry = NULL;
    for (unsigned i = 0; i < 64; ++i) {
        int r = archive_read_next_header(reader, &entry);
        if (r != ARCHIVE_OK) {
            break;
        }
        if (entry == NULL) {
            continue;
        }

        /* Exercise entry APIs on real parsed entries too */
        (void)archive_entry_filetype(entry);
        (void)archive_entry_hardlink(entry);
        (void)archive_entry_hardlink_utf8(entry);
        (void)archive_entry_hardlink_w(entry);
        (void)archive_entry_fflags_text(entry);
        (void)archive_entry_digest(entry, ARCHIVE_ENTRY_DIGEST_MD5);
        (void)archive_entry_sparse_count(entry);
        {
            int64_t off = 0, len = 0;
            for (int k = 0; k < 8; ++k) {
                if (archive_entry_sparse_next(entry, &off, &len) != ARCHIVE_OK) {
                    break;
                }
            }
        }
        {
            const char *xn = NULL;
            const void *xv = NULL;
            size_t xl = 0;
            for (int k = 0; k < 8; ++k) {
                if (archive_entry_xattr_next(entry, &xn, &xv, &xl) != ARCHIVE_OK) {
                    break;
                }
            }
        }

        if (archive_entry_filetype(entry) == AE_IFREG) {
            for (int k = 0; k < 8; ++k) {
                ssize_t n = archive_read_data(reader, chunk, sizeof(chunk));
                if (n <= 0) {
                    break;
                }
            }
        }
    }

    archive_read_free(reader);
    return 0;
}
