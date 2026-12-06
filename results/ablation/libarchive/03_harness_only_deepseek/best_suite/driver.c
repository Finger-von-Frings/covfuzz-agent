#include <archive.h>
#include <archive_entry.h>
#include <stddef.h>
#include <stdint.h>

/* Starter: read entries from an in-memory TAR stream. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct archive *reader = archive_read_new();
    if (reader == NULL) {
        return 0;
    }

    if (archive_read_support_format_tar(reader) == ARCHIVE_OK &&
        archive_read_open_memory(reader, data, size) == ARCHIVE_OK) {
        char chunk[512];
        struct archive_entry *entry = NULL;
        for (unsigned i = 0; i < 32; ++i) {
            if (archive_read_next_header(reader, &entry) != ARCHIVE_OK) {
                break;
            }
            if (archive_entry_filetype(entry) == AE_IFREG) {
                if (archive_read_data(reader, chunk, sizeof(chunk)) < 0) {
                    break;
                }
            }
        }
    }
    archive_read_free(reader);
    return 0;
}
