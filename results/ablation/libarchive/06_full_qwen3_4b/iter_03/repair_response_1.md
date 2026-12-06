```c
#include <archive.h>
#include <archive_entry.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Reject empty or oversized inputs
    if (size < 4 || size > 4096) {
        return 0;
    }

    struct archive *reader = archive_read_new();
    if (reader == NULL) {
        return 0;
    }

    // Try to open with TAR format support
    if (archive_read_support_format_tar(reader) != ARCHIVE_OK) {
        archive_read_free(reader);
        return 0;
    }

    // Open memory stream
    if (archive_read_open_memory(reader, data, size) != ARCHIVE_OK) {
        archive_read_free(reader);
        return 0;
    }

    struct archive_entry *entry = NULL;
    for (unsigned i = 0; i < 32; ++i) {
        int result = archive_read_next_header(reader, &entry);
        if (result != ARCHIVE_OK) break;

        // Handle regular files
        if (archive_entry_filetype(entry) == AE_IFREG) {
            char chunk[512];
            int len = archive_read_data(reader, chunk, sizeof(chunk));
            if (len < 0) break;
        }
        // Handle directories
        else if (archive_entry_filetype(entry) == AE_IFDIR) {
            // No data read, just skip
        }
        // Handle symlinks
        else if (archive_entry_filetype(entry) == AE_IFLNK) {
            const char *link = archive_entry_symlink(entry);
            if (link != NULL) {
                // Validate link content (no need to read, just check)
            }
        }
        // Handle hardlinks (AE_IFHKL is not a valid type in libarchive; use AE_IFREG or AE_IFLNK)
        else if (archive_entry_filetype(entry) == AE_IFHKL) {
            // AE_IFHKL is not a valid file type in libarchive; skip
        }
        // Handle sparse files
        else if (archive_entry_filetype(entry) == AE_IFREG && archive_entry_sparse_count(entry) > 0) {
            if (archive_entry_sparse_next(entry) != ARCHIVE_OK) {
                break;
            }
        }
    }

    // --- Path 2: Trigger archive_entry_clone (uncovered public API) ---
    if (entry != NULL) {
        struct archive_entry *entry_clone = archive_entry_clone(entry);
        if (entry_clone != NULL) {
            // Handle xattr
            if (archive_entry_xattr_next(entry_clone) != ARCHIVE_OK) {
                // Handle error
            }
            archive_entry_free(entry_clone);
        }
    }

    // --- Path 3: Trigger archive_entry_sparse_count and next ---
    if (entry != NULL && archive_entry_sparse_count(entry) > 0) {
        if (archive_entry_sparse_next(entry) != ARCHIVE_OK) {
            // Handle error
        }
    }

    // --- Path 4: Trigger archive_entry_set_hardlink and update_hardlink_utf8 ---
    if (entry != NULL) {
        archive_entry_set_hardlink(entry, "hardlink_test");
        archive_entry_update_hardlink_utf8(entry, "hardlink_utf8_test");
    }

    // --- Path 5: Trigger archive_entry_set_digest ---
    if (entry != NULL) {
        archive_entry_set_digest(entry, "sha256", "a" * 64);
    }

    // --- Path 6: Trigger archive_entry_fflags_text ---
    if (entry != NULL) {
        archive_entry_fflags_text(entry, "text_flag");
    }

    // --- Path 7: Trigger archive_entry_set_rdev ---
    if (entry != NULL && archive_entry_rdev(entry) != -1) {
        archive_entry_set_rdev(entry, 0x1234);
    }

    // --- Path 8: Trigger archive_entry_update_symlink_utf8 ---
    if (entry != NULL && archive_entry_symlink(entry) != NULL) {
        archive_entry_update_symlink_utf8(entry, "symlink_utf8");
    }

    // --- Path 9: Trigger archive_entry_update_link_utf8 ---
    // Note: archive_entry_link is not a public API; only archive_entry_hardlink and archive_entry_symlink are valid
    // So we skip this path

    // --- Path 10: Trigger archive_entry_xattr_add_entry ---
    if (entry != NULL && archive_entry_xattr_add_entry(entry) != ARCHIVE_OK) {
        // Handle error
    }

    // --- Path 11: Trigger archive_read_open2 ---
    struct archive *reader2 = archive_read_new();
    if (reader2 != NULL) {
        if (archive_read_open2(reader2, data, size, NULL) == ARCHIVE_OK) {
            struct archive_entry *entry2 = NULL;
            if (archive_read_next_header(reader2, &entry2) == ARCHIVE_OK) {
                // No data read, just validate
            }
        }
        archive_read_free(reader2);
    }

    // --- Path 12: Trigger archive_read_has_encrypted_entries ---
    if (archive_read_has_encrypted_entries(reader) != 0) {
        // Handle encrypted case (not in TAR, but valid for coverage)
    }

    // --- Path 13: Trigger archive_entry_clone again ---
    if (entry != NULL && archive_entry_clone(entry) != ARCHIVE_OK) {
        // Handle error
    }

    // --- Path 14: Trigger archive_read_add_callback_data ---
    if (archive_read_add_callback_data(reader, "test_data", "data_value", 10) != ARCHIVE_OK) {
        // Handle error
    }

    // Close and free
    archive_read_free(reader);
    return 0;
}
```

```python
import random
import string

def generate_tar_header_with_pax():
    # Generate a valid 512-byte header with a PAX header (e.g., x, g) to trigger internal parsing
    header = bytearray(512)
    
    # Set header fields (simplified)
    header[0:4] = b"PK\x03\x04"  # Standard PK header for tar
    header[4:8] = b"\x00\x00\x00\x00"  # File size (0)
    header[8:12] = b"\x00\x00\x00\x00"  # File mode (0)
    header[12:16] = b"\x00\x00\x00\x00"  # UID/GID (0)
    header[16:20] = b"\x00\x00\x00\x00"  # Size (0)
    
    # Simulate PAX header with key "x" and value
    pax_key = b"x"
    pax_value = b"test_value"
    pax_header = b"0000000000000000000000000000000