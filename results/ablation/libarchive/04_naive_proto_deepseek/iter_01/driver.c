#include <archive.h>
#include <archive_entry.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* C11 fuzz harness for libarchive TAR reader.
 * Slices first bytes as control flags, passes remaining buffer to the reader.
 * Exercises many reader/entry/attribute/cursor/skip/options APIs.
 * Strictly frees everything allocated; never frees borrowed Const pointers.
 */

static void exercise_entry(struct archive_entry *entry, unsigned flags) {
    if (entry == NULL) {
        return;
    }

    /* Basic metadata accessors (borrowed pointers, never freed). */
    (void)archive_entry_pathname(entry);
    (void)archive_entry_pathname_utf8(entry);
    (void)archive_entry_pathname_w(entry);
    (void)archive_entry_hardlink(entry);
    (void)archive_entry_hardlink_utf8(entry);
    (void)archive_entry_symlink(entry);
    (void)archive_entry_symlink_utf8(entry);
    (void)archive_entry_uname(entry);
    (void)archive_entry_uname_utf8(entry);
    (void)archive_entry_gname(entry);
    (void)archive_entry_gname_utf8(entry);
    (void)archive_entry_fflags_text(entry);
    (void)archive_entry_digest(entry, ARCHIVE_ENTRY_DIGEST_MD5);
    (void)archive_entry_digest(entry, ARCHIVE_ENTRY_DIGEST_SHA1);
    (void)archive_entry_digest(entry, ARCHIVE_ENTRY_DIGEST_SHA256);
    (void)archive_entry_digest(entry, ARCHIVE_ENTRY_DIGEST_SHA384);
    (void)archive_entry_digest(entry, ARCHIVE_ENTRY_DIGEST_SHA512);

    (void)archive_entry_filetype(entry);
    (void)archive_entry_mode(entry);
    (void)archive_entry_size(entry);
    (void)archive_entry_size_is_set(entry);
    (void)archive_entry_mtime(entry);
    (void)archive_entry_mtime_is_set(entry);
    (void)archive_entry_atime(entry);
    (void)archive_entry_ctime(entry);
    (void)archive_entry_uid(entry);
    (void)archive_entry_gid(entry);
    (void)archive_entry_nlink(entry);
    (void)archive_entry_ino(entry);
    (void)archive_entry_dev(entry);
    (void)archive_entry_rdev(entry);
    (void)archive_entry_perm(entry);
    (void)archive_entry_is_data_encrypted(entry);
    (void)archive_entry_is_metadata_encrypted(entry);
    (void)archive_entry_is_encrypted(entry);

    /* Sparse map cursor. */
    if (flags & 1u) {
        int sc = archive_entry_sparse_count(entry);
        if (sc > 0 && sc < 64) {
            for (int i = 0; i < sc; ++i) {
                la_int64_t off = 0, len = 0;
                if (archive_entry_sparse_next(entry, &off, &len) != ARCHIVE_OK) {
                    break;
                }
            }
        }
    }

    /* xattr cursor. */
    if (flags & 2u) {
        const char *name = NULL;
        const void *val = NULL;
        size_t vlen = 0;
        int guard = 0;
        while (archive_entry_xattr_next(entry, &name, &val, &vlen) == ARCHIVE_OK) {
            if (++guard > 64) {
                break;
            }
        }
    }

    /* ACL text accessors (borrowed). */
    if (flags & 4u) {
        (void)archive_entry_acl_text(entry, ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
        (void)archive_entry_acl_text(entry, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT);
        (void)archive_entry_acl_types(entry);
        (void)archive_entry_acl_count(entry, ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
        (void)archive_entry_acl_count(entry, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT);
    }

    /* Clone + mutate + free (exercises clone path). */
    if (flags & 8u) {
        struct archive_entry *clone = archive_entry_clone(entry);
        if (clone != NULL) {
            archive_entry_set_hardlink(clone, "hl");
            archive_entry_set_symlink(clone, "sl");
            archive_entry_update_symlink_utf8(clone, "sl2");
            archive_entry_update_hardlink_utf8(clone, "hl2");
            archive_entry_update_link_utf8(clone, "ln");
            archive_entry_set_size(clone, 1234);
            archive_entry_set_mode(clone, AE_IFREG | 0644);
            archive_entry_set_uid(clone, 1000);
            archive_entry_set_gid(clone, 1000);
            archive_entry_set_mtime(clone, 1234567, 0);
            archive_entry_set_nlink(clone, 2);
            archive_entry_set_ino(clone, 42);
            archive_entry_set_dev(clone, 1);
            archive_entry_set_rdev(clone, 2);
            archive_entry_set_perm(clone, 0600);
            archive_entry_set_digest(clone, ARCHIVE_ENTRY_DIGEST_MD5,
                                     "0123456789abcdef");
            archive_entry_sparse_add_entry(clone, 0, 512);
            archive_entry_sparse_add_entry(clone, 1024, 512);
            archive_entry_xattr_add_entry(clone, "user.k", "v", 1);
            archive_entry_free(clone);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 4096) {
        return 0;
    }

    /* Control byte 0: flags for entry exercising. */
    unsigned flags = data[0];
    /* Control byte 1: reader configuration selector. */
    unsigned cfg = data[1];
    /* Control byte 2: read strategy selector. */
    unsigned strat = data[2];
    /* Control byte 3: option selector. */
    unsigned optsel = data[3];

    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    struct archive *reader = archive_read_new();
    if (reader == NULL) {
        return 0;
    }

    /* Configure format support. */
    switch (cfg & 3u) {
    case 0:
        (void)archive_read_support_format_tar(reader);
        break;
    case 1:
        (void)archive_read_support_format_gnutar(reader);
        break;
    case 2:
        (void)archive_read_support_format_tar(reader);
        (void)archive_read_support_format_gnutar(reader);
        break;
    default:
        (void)archive_read_support_format_all(reader);
        break;
    }

    /* Filter support (none is safe; others may reject). */
    if (cfg & 4u) {
        (void)archive_read_support_filter_none(reader);
    }
    if (cfg & 8u) {
        (void)archive_read_support_filter_all(reader);
    }

    /* Options. */
    switch (optsel & 3u) {
    case 0:
        break;
    case 1:
        (void)archive_read_set_options(reader, "tar:ignorecrc32");
        break;
    case 2:
        (void)archive_read_set_format_option(reader, "tar", "hdrcharset", "UTF-8");
        break;
    default:
        (void)archive_read_set_option(reader, "tar", "read_concatenated_archives", "1");
        break;
    }

    if (archive_read_open_memory(reader, payload, payload_size) != ARCHIVE_OK) {
        archive_read_free(reader);
        return 0;
    }

    struct archive_entry *entry = NULL;
    for (unsigned i = 0; i < 64; ++i) {
        int r = archive_read_next_header(reader, &entry);
        if (r == ARCHIVE_EOF) {
            break;
        }
        if (r != ARCHIVE_OK && r != ARCHIVE_WARN) {
            break;
        }

        exercise_entry(entry, flags);

        /* Data reading strategies. */
        switch (strat & 3u) {
        case 0: {
            char chunk[512];
            int guard = 0;
            while (archive_read_data(reader, chunk, sizeof(chunk)) > 0) {
                if (++guard > 64) {
                    break;
                }
            }
            break;
        }
        case 1: {
            const void *buff = NULL;
            size_t bsize = 0;
            la_int64_t offset = 0;
            int guard = 0;
            while (archive_read_data_block(reader, &buff, &bsize, &offset) == ARCHIVE_OK) {
                if (++guard > 64) {
                    break;
                }
            }
            break;
        }
        case 2:
            (void)archive_read_data_skip(reader);
            break;
        default: {
            char chunk[256];
            (void)archive_read_data(reader, chunk, sizeof(chunk));
            (void)archive_read_data_skip(reader);
            break;
        }
        }

        (void)archive_read_header_position(reader);
        (void)archive_read_has_encrypted_entries(reader);
        (void)archive_read_format_capabilities(reader);
    }

    archive_read_free(reader);
    return 0;
}
