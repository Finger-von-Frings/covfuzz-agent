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

    int result = ARCHIVE_OK;

    // Try direct parsing (no control prefix) first
    if (archive_read_support_format_tar(reader) == ARCHIVE_OK) {
        if (archive_read_open_memory(reader, data, size) != ARCHIVE_OK) {
            goto cleanup;
        }

        struct archive_entry *entry = NULL;
        for (unsigned i = 0; i < 16; ++i) {
            int err = archive_read_next_header(reader, &entry);
            if (err != ARCHIVE_OK) {
                break;
            }

            if (archive_entry_filetype(entry) == AE_IFREG) {
                char buf[512];
                if (archive_read_data(reader, buf, sizeof(buf)) < 0) {
                    break;
                }
            } else if (archive_entry_filetype(entry) == AE_IFLNK) {
                // Skip link data — no buffer needed
            } else if (archive_entry_filetype(entry) == AE_IFDIR) {
                continue;
            } else if (archive_entry_filetype(entry) == AE_IFSOCK || 
                       archive_entry_filetype(entry) == AE_IFCHR || 
                       archive_entry_filetype(entry) == AE_IFBLK) {
                continue;
            }

            // Test skip behavior
            if (i % 3 == 0 && archive_read_data_skip(reader) != ARCHIVE_OK) {
                break;
            }
        }
    }

    // Try control-byte prefix mode: slice first 4 bytes as control flags
    uint8_t control_flags = 0;
    if (size >= 4) {
        control_flags = data[0];
        const uint8_t *payload = data + 4;
        size_t payload_size = size - 4;

        // Reset reader: free and re-create
        archive_read_free(reader);
        reader = archive_read_new();
        if (!reader) {
            goto cleanup;
        }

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
                    // No data buffer needed — just verify entry
                } else if (archive_entry_filetype(entry) == AE_IFLNK) {
                    // Skip link data
                } else if (archive_entry_filetype(entry) == AE_IFDIR) {
                    continue;
                } else if (archive_entry_filetype(entry) == AE_IFSOCK || 
                           archive_entry_filetype(entry) == AE_IFCHR || 
                           archive_entry_filetype(entry) == AE_IFBLK) {
                    continue;
                }

                if (sparse && i % 2 == 0) {
                    if (archive_read_data_skip(reader) != ARCHIVE_OK) {
                        break;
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

                if (skip && i % 3 == 0) {
                    if (archive_read_data_skip(reader) != ARCHIVE_OK) break;
                }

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

            for (unsigned i = 0; i < 12; ++i) {
                struct archive_entry *entry = NULL;
                if (archive_read_next_header(reader, &entry) != ARCHIVE_OK) break;

                if (sparse && i % 4 == 0) {
                    if (archive_read_data_skip(reader) != ARCHIVE_OK) break;
                }

                // Test entry cloning and attribute handling
                struct archive_entry *clone = NULL;
                if (archive_entry_clone(entry, &clone) == ARCHIVE_OK) {
                    if (archive_entry_xattr_next(clone) != ARCHIVE_OK) {
                        // Skip if xattr fails — no memory leak
                    }
                }
            }
        }
    }

    // Test format options and callbacks (only if size >= 8 and data[0] == 0x01 or 0x02)
    if (size >= 8 && data[0] == 0x01) {
        if (archive_read_set_option(reader, "format", "tar") != ARCHIVE_OK) {
            goto cleanup;
        }
        if (archive_read_set_option(reader, "filter", "none") != ARCHIVE_OK) {
            goto cleanup;
        }
    }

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

def generate_valid_archive_payload(size):
    if size < 4:
        return b""
    
    # Generate a valid ustar header-like structure (simplified)
    # First 4 bytes: control flags (0x00 to 0x03)
    control_flags = random.randint(0, 3)
    
    # Remaining payload: simulate valid archive data
    payload = b""
    
    # Add header-like data (e.g., file names, sizes, types)
    for i in range(0, size - 4, 100):
        if i + 100 > size - 4:
            break
        # Simulate a file entry with name, size, type
        file_name = b"file" + bytes([random.randint(0, 255) for _ in range(10)])
        file_type = random.randint(0, 3)  # AE_IFREG, AE_IFLNK, AE_IFDIR, etc.
        file_size = random.randint(1, 1000)
        
        # Construct a minimal header (not real archive format)
        header = file_name + b"\x00" * 10 + b"\x00" * 10 + b"\x00" * 10
        payload += header
        
        # Add data block (only for regular files)
        if file_type == 0:  # AE_IFREG
            data = bytes([random.randint(0, 255) for _ in range(100)])
            payload += data
    
    # Ensure total size is correct
    if len(payload) < size - 4:
        padding = b"\x00" * (size - 4 - len(payload))
        payload += padding
    
    # Combine control flags and payload
    full_payload = bytes([control_flags]) + payload
    return full_payload

def generate_test_cases(n=100):
    test_cases = []
    for _ in range(n):
        size = random.randint(4, 1000)
        payload = generate_valid_archive_payload(size)
        test_cases.append((payload, size))
    return test_cases
```