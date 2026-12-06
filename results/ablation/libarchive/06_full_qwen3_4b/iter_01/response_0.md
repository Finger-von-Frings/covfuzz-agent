```c
#include <archive.h>
#include <archive_entry.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Reject empty or oversized inputs
    if (size < 4 || size > 4096) {
        return 0;
    }

    struct archive *reader = archive_read_new();
    if (!reader) {
        return 0;
    }

    // Try direct parsing (no control prefix) first
    int result = ARCHIVE_OK;
    if (archive_read_support_format_tar(reader) == ARCHIVE_OK) {
        // Attempt to open memory stream directly
        if (archive_read_open_memory(reader, data, size) != ARCHIVE_OK) {
            goto cleanup;
        }

        // Basic traversal: test entry types, data reading, and skip
        struct archive_entry *entry = NULL;
        for (unsigned i = 0; i < 16; ++i) {
            int err = archive_read_next_header(reader, &entry);
            if (err != ARCHIVE_OK) {
                break;
            }

            // Test various entry types
            if (archive_entry_filetype(entry) == AE_IFREG) {
                char chunk[512];
                if (archive_read_data(reader, chunk, sizeof(chunk)) < 0) {
                    break;
                }
            } else if (archive_entry_filetype(entry) == AE_IFLNK) {
                // Skip link data
                if (archive_read_data(reader, chunk, sizeof(chunk)) < 0) {
                    break;
                }
            } else if (archive_entry_filetype(entry) == AE_IFDIR) {
                // Skip directory entries
                continue;
            } else if (archive_entry_filetype(entry) == AE_IFSOCK || archive_entry_filetype(entry) == AE_IFCHR || archive_entry_filetype(entry) == AE_IFBLK) {
                // Skip special files
                continue;
            }

            // Test skip behavior
            if (i % 3 == 0 && archive_read_data_skip(reader) != ARCHIVE_OK) {
                break;
            }
        }
    }

    // Try control-byte prefix mode: slice first 4 bytes as control flags
    // Control byte 0: format (0=raw, 1=ustar, 2=pax, 3=gnu)
    // Control byte 1: skip (0=no, 1=yes)
    // Control byte 2: extract (0=no, 1=yes)
    // Control byte 3: sparse (0=no, 1=yes)

    uint8_t control_flags = 0;
    if (size >= 4) {
        control_flags = data[0];
        // Extract remaining data
        const uint8_t *payload = data + 4;
        size_t payload_size = size - 4;

        // Reset reader
        archive_read_reset(reader);

        // Set format based on control flags
        int format = (control_flags >> 0) & 0x03;
        int skip = (control_flags >> 2) & 0x01;
        int extract = (control_flags >> 3) & 0x01;
        int sparse = (control_flags >> 4) & 0x01;

        if (format == 0) {
            // Raw mode: just read data
            if (archive_read_open_memory(reader, payload, payload_size) != ARCHIVE_OK) {
                goto cleanup;
            }
            for (unsigned i = 0; i < 8; ++i) {
                struct archive_entry *entry = NULL;
                if (archive_read_next_header(reader, &entry) != ARCHIVE_OK) break;
                if (archive_entry_filetype(entry) == AE_IFREG) {
                    char buf[1024];
                    if (archive_read_data(reader, buf, sizeof(buf)) >= 0) {
                        // Simulate sparse behavior
                        if (sparse && i % 2 == 0) {
                            // Skip data block
                            if (archive_read_data_skip(reader) != ARCHIVE_OK) break;
                        }
                    }
                }
            }
        } else if (format == 1) {
            // ustar mode: test header parsing
            if (archive_read_open_memory(reader, payload, payload_size) != ARCHIVE_OK) {
                goto cleanup;
            }
            for (unsigned i = 0; i < 10; ++i) {
                struct archive_entry *entry = NULL;
                if (archive_read_next_header(reader, &entry) != ARCHIVE_OK) break;

                // Test skip behavior
                if (skip && i % 3 == 0) {
                    if (archive_read_data_skip(reader) != ARCHIVE_OK) break;
                }

                // Test extract behavior
                if (extract && i % 5 == 0) {
                    if (archive_read_extract(reader, entry, 0) != ARCHIVE_OK) {
                        break;
                    }
                }
            }
        } else if (format == 2 || format == 3) {
            // Pax/GNU mode: test extended attributes
            if (archive_read_open_memory(reader, payload, payload_size) != ARCHIVE_OK) {
                goto cleanup;
            }

            // Test entry cloning and attribute handling
            for (unsigned i = 0; i < 12; ++i) {
                struct archive_entry *entry = NULL;
                if (archive_read_next_header(reader, &entry) != ARCHIVE_OK) break;

                // Test sparse entries
                if (sparse && i % 4 == 0) {
                    if (archive_read_data_skip(reader) != ARCHIVE_OK) break;
                }

                // Test attribute handling (simulated via entry cloning)
                struct archive_entry *clone = NULL;
                if (archive_entry_clone(entry, &clone) == ARCHIVE_OK) {
                    // Simulate xattr or sparse behavior
                    if (archive_entry_xattr_next(clone) != ARCHIVE_OK) {
                        // Skip if xattr fails
                    }
                }
            }
        }
    }

    // Test format options and callbacks
    if (size >= 8 && data[0] == 0x01) {
        // Simulate format option setting
        archive_read_set_option(reader, "format", "tar", NULL);
        archive_read_set_option(reader, "filter", "none", NULL);
    }

    // Test skip and seek behavior
    if (size >= 12 && data[0] == 0x02) {
        if (archive_read_set_skip_callback(reader, NULL) != ARCHIVE_OK) {
            goto cleanup;
        }
        if (archive_read_set_seek_callback(reader, NULL) != ARCHIVE_OK) {
            goto cleanup;
        }
    }

cleanup:
    archive_read_free(reader);
    return 0;
}
```

```python
import random
import string
import os

def generate_seed(size=4096, num_seeds=1000):
    seeds = []
    for _ in range(num_seeds):
        # Generate valid tar-like headers (ustar, pax, gnu)
        header = b""
        
        # Random format: 0=raw, 1=ustar, 2=pax, 3=gnu
        format_type = random.randint(0, 3)
        
        # Control flags: skip, extract, sparse
        control_flags = 0
        if random.random() < 0.3:
            control_flags |= 0x01  # skip
        if random.random() < 0.3:
            control_flags |= 0x02  # extract
        if random.random() < 0.3:
            control_flags |= 0x04  # sparse
        
        # Build control header
        control_header = bytes([control_flags])
        
        # Build payload
        payload = b""
        
        # Add header data
        if format_type == 0:
            # Raw mode
            payload += b"raw_data" + os.urandom(size - 4 - len(control_header))
        elif format_type == 1:
            # ustar
            payload += b"ustar_header" + os.urandom(size - 4 - len(control_header))
        elif format_type == 2 or format_type == 3:
            # pax/gnu
            payload += b"pax_header" + os.urandom(size - 4 - len(control_header))
        
        # Ensure total size is correct
        if len(control_header) + len(payload) > size:
            payload = payload[:size - len(control_header)]
        
        # Pad to full size
        seed = control_header + payload.ljust(size - len(control_header), b'\x00')
        seeds.append(seed)
    
    # Add malformed inputs
    malformed = []
    for _ in range(100):
        malformed.append(b"\x00" * size)
        malformed.append(b"\x01" * size)
        malformed.append(b"\x02" * size)
        malformed.append(b"\x03" * size)
        malformed.append(b"\x04" * size)
    
    return seeds + malformed

def write_seeds(seeds, output_file="seeds.bin"):
    with open(output_file, "wb") as f:
        for seed in seeds:
            f.write(seed)
    print(f"Generated {len(seeds)} seeds and saved to {output_file}")

if __name__ == "__main__":
    seeds = generate_seed(size=4096, num_seeds=500)
    write_seeds(seeds)
```

```dict
[
    "ustar",
    "pax",
    "gnu",
    "raw",
    "skip",
    "extract",
    "sparse",
    "xattr",
    "hardlink",
    "digest",
    "sparse_next",
    "sparse_count",
    "acl",
    "link_utf8",
    "extract_set_skip_file",
    "archive_entry_clone",
    "archive_entry_sparse_add_entry",
    "archive_entry_xattr_add_entry",
    "archive_entry_set_hardlink",
    "archive_entry_update_hardlink_utf8",
    "archive_entry_update_symlink_utf8",
    "archive_entry_sparse_next",
    "archive_entry_digest",
    "archive_read_has_encrypted_entries",
    "archive_read_format_capabilities",
    "archive_read_set_filter_option",
    "archive_read_set_option",
    "archive_read_set_options",
    "archive_read_open2",
    "archive_read_open_filename",
    "archive_read_open_memory",
    "archive_read_open_fd",
    "archive_read_data_skip",
    "archive_read_data_into_fd",
    "archive_read_extract",
    "archive_read_extract2",
    "archive_read_set_skip_callback",
    "archive_read_set_seek_callback",
    "archive_read_set_close_callback",
    "archive_read_set_switch_callback",
    "archive_read_set_callback_data",
    "archive_read_add_callback_data",
    "archive_entry_hardlink",
    "archive_entry_hardlink_utf8",
    "archive_entry_update_link_utf8",
    "archive_entry_set_digest",
    "archive_entry_fflags_text",
    "archive_entry_sparse_count",
    "archive_entry_xattr_next",
    "archive_entry_clone",
    "archive_acl_from_text_nl",
    "archive_acl_from_text_w",
    "archive_acl_new_entry",
    "archive_string_normalize_C",
    "archive_string_normalize_D",
    "create_sconv_object",
    "setup_converter"
]
```