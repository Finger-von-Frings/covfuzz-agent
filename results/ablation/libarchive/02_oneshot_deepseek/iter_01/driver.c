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
