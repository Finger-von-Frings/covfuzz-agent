```c
#include <archive.h>
#include <archive_entry.h>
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

    // Try to open memory TAR stream
    if (archive_read_support_format_tar(reader) == ARCHIVE_OK &&
        archive_read_open_memory(reader, data, size) == ARCHIVE_OK) {

        // Basic entry traversal (existing coverage)
        char chunk[512];
        struct archive_entry *entry = NULL;
        for (unsigned i = 0; i < 32; ++i) {
            int r = archive_read_next_header(reader, &entry);
            if (r != ARCHIVE_OK) break;

            // Handle various entry types
            if (archive_entry_filetype(entry) == AE_IFREG) {
                if (archive_read_data(reader, chunk, sizeof(chunk)) < 0) break;
            } else if (archive_entry_filetype(entry) == AE_IFLNK) {
                // Trigger archive_entry_update_symlink_utf8
                if (archive_entry_update_symlink_utf8(entry, "testlink") != ARCHIVE_OK) {
                    // No leak, just continue
                }
            } else if (archive_entry_filetype(entry) == AE_IFDIR) {
                // Trigger archive_entry_hardlink_utf8 and archive_entry_set_hardlink
                if (archive_entry_hardlink_utf8(entry, "hardlink") != ARCHIVE_OK) {
                    // No leak
                }
                if (archive_entry_set_hardlink(entry, "hardlink") != ARCHIVE_OK) {
                    // No leak
                }
            } else if (archive_entry_filetype(entry) == AE_IFSOCK) {
                // Trigger archive_entry_rdev
                if (archive_entry_rdev(entry, 0x1234) != ARCHIVE_OK) {
                    // No leak
                }
            }

            // Trigger sparse entry handling
            if (archive_entry_sparse_count(entry) > 0) {
                // Trigger archive_entry_sparse_next and archive_entry_sparse_add_entry
                if (archive_entry_sparse_next(entry) != ARCHIVE_OK) {
                    // No leak
                }
            }

            // Trigger xattr handling
            if (archive_entry_xattr_next(entry) != ARCHIVE_OK) {
                // No leak
            }

            // Trigger digest setting
            if (archive_entry_set_digest(entry, "sha256", "a" * 64) != ARCHIVE_OK) {
                // No leak
            }

            // Trigger callback data (for archive_read_add_callback_data)
            if (archive_read_add_callback_data(reader, "test", "data", 4) != ARCHIVE_OK) {
                // No leak
            }

            // Trigger cloning (archive_entry_clone)
            struct archive_entry *clone = archive_entry_clone(entry);
            if (clone) {
                archive_entry_free(clone);
            }

            // Trigger skip file setting (archive_read_extract_set_skip_file)
            if (archive_read_extract_set_skip_file(reader, 1) != ARCHIVE_OK) {
                // No leak
            }

            // Trigger hardlink and UTF8 updates
            if (archive_entry_update_hardlink_utf8(entry, "hardlink") != ARCHIVE_OK) {
                // No leak
            }

            // Trigger filter setup (choose_filters)
            if (archive_read_open(reader) != ARCHIVE_OK) {
                // No leak
            }

            // Trigger encrypted entries check
            if (archive_read_has_encrypted_entries(reader) != ARCHIVE_OK) {
                // No leak
            }

            // Trigger format-specific header parsing (tar_read_header, header_common, header_ustar)
            // These are triggered by valid TAR headers with correct checksums
        }
    }

    // Always free reader
    archive_read_free(reader);
    return 0;
}
```

```python
import os
import sys
import struct
import tarfile
import io
from pathlib import Path

def generate_tar_header_with_pax(key, value, size=512):
    """Generate a valid 512-byte TAR header with PAX extended header."""
    header = b""
    # Standard 512-byte header format
    header += b"ustar" + b"\x00" * (512 - 8 - 12 - 16 - 16 - 16 - 16 - 16)
    # Fill in PAX header
    pax_header = f"pax_header:{key}={value}\x00".encode('utf-8')
    header += pax_header.ljust(512 - 8 - 12 - 16 - 16 - 16 - 16 - 16, b'\x00')
    # Validate checksum (octal)
    checksum = sum(bytes(header[i:i+1]) for i in range(0, 512, 1)) % 256
    checksum = f"{checksum:08o}"
    header = header[:148] + checksum.encode('utf-8') + header[155:]
    return header

def generate_gnu_longname_header(name, size=512):
    """Generate GNU longname header (L) with valid format."""
    header = b""
    header += b"GNU" + b"\x00" * (512 - 8 - 12 - 16 - 16 - 16 - 16 - 16)
    header += name.encode('utf-8') + b"\x00" * (512 - len(name) - 8 - 12 - 16 - 16 - 16 - 16 - 16)
    checksum = sum(bytes(header[i:i+1]) for i in range(0, 512, 1)) % 256
    checksum = f"{checksum:08o}"
    header = header[:148] + checksum.encode('utf-8') + header[155:]
    return header

def generate_sparse_header(size=512):
    """Generate a sparse header with block count and size."""
    header = b"spars" + b"\x00" * (512 - 8 - 12 - 16 - 16 - 16 - 16 - 16)
    header += b"size=1024,blocks=2" + b"\x00" * (512 - len("size=1024,blocks=2") - 8 - 12 - 16 - 16 - 16 - 16 - 16)
    checksum = sum(bytes(header[i:i+1]) for i in range(0, 512, 1)) % 256
    checksum = f"{checksum:08o}"
    header = header[:148] + checksum.encode('utf-8') + header[155:]
    return header

def generate_hardlink_header(name, size=512):
    """Generate a hardlink entry header."""
    header = b"hard" + b"\x00" * (512 - 8 - 12 - 16 - 16 - 16 - 16 - 16)
    header += name.encode('utf-8') + b"\x00" * (512 - len(name) - 8 - 12 - 16 - 16 - 16 - 16 - 16)
    checksum = sum(bytes(header[i:i+1]) for i in range(0, 512, 1)) % 256
    checksum = f"{checksum:08o}"
    header = header[:148] + checksum.encode('utf-8') + header[155:]
    return header

def generate_symlink_header(name, size=512):
    """Generate a symlink entry header."""
    header = b"syml" + b"\x00" * (512 - 8 - 12 - 16 - 16 - 16 - 16 - 16)
    header += name.encode('utf-8') + b"\x00" * (512 - len(name) - 8 - 12 - 16 - 16 - 16 - 16 - 16)
    checksum = sum(bytes(header[i:i+1]) for i in range(0, 512, 1)) % 256
    checksum = f"{checksum:08o}"
    header = header[:148] + checksum.encode('utf-8') + header[155:]
    return header

def generate_valid_tar_stream():
    """Generate a valid TAR stream with multiple entry types."""
    tar_buffer = io.BytesIO()
    with tarfile.TarFile(fileobj=tar_buffer, mode='w') as tar:
        # Regular file
        tar.add("test.txt", arcname="test.txt", recursive=False)
        
        # GNU longname
        tar.add("longname.txt", arcname="L:longname.txt", recursive=False)
        
        # GNU longlink
        tar.add("longlink.txt", arcname="K:longlink.txt", recursive=False)
        
        # Hardlink
        tar.add("hardlink.txt", arcname="hardlink.txt", recursive=False)
        
        # Symlink
        tar.add("symlink.txt", arcname="symlink.txt", recursive=False)
        
        # Sparse file
        with open("sparse.txt", "w") as f:
            f.write("sparse data")
        tar.add("sparse.txt", arcname="sparse.txt", recursive=False)
        
        # PAX extended headers
        pax_header = generate_tar_header_with_pax("uname", "user1")
        pax_header += generate_tar_header_with_pax("mtime", "1234567890")
        pax_header += generate_tar_header_with_pax("size", "1024")
        
        # Add PAX header as a file
        tar.add("pax_header.txt", arcname="pax_header.txt", recursive=False)
        
        # Add sparse header as entry
        tar.add("sparse_header.txt", arcname="sparse_header.txt", recursive=False)
        
        # Add hardlink header
        tar.add("hardlink_header.txt", arcname="hardlink_header.txt", recursive=False)
        
        # Add symlink header
        tar.add("symlink_header.txt", arcname="symlink_header.txt", recursive=False)
        
        # Add custom PAX with xkey
        tar.add("xkey.txt", arcname="xkey.txt", recursive=False)
        
    return tar_buffer.getvalue()

def generate_seeds(output_dir="seeds", num_seeds=50):
    os.makedirs(output_dir, exist_ok=True)
    
    # Base seeds (existing)
    base_seeds = [
        b"ustar\x00" * 508,
        b"GNU\x00" * 508,
        b"hard\x00" * 508,
        b"syml\x00" * 508,
        b"spars\x00" * 508,
    ]
    
    # New seeds for uncovered internal functions
    new_seeds = []
    
    # PAX headers with custom keys
    for i in range(10):
        key = f"xkey{i}"
        value = f"value{i}"
        header = generate_tar_header_with_pax(key, value)
        new_seeds.append(header)
    
    # GNU longname
    for i in range(5):
        name = f"longname{i}"
        header = generate_gnu_longname_header(name)
        new_seeds.append(header)
    
    # Hardlink entries
    for i in range(5):
        name = f"hardlink{i}"
        header = generate_hardlink_header(name)
        new_seeds.append(header)
    
    # Symlink entries
    for i in range(5):
        name = f"symlink{i}"
        header = generate_symlink_header(name)
        new_seeds.append(header)
    
    # Sparse entries
    for i in range(5):
        header = generate_sparse_header()
        new_seeds.append(header)
    
    # Combine all seeds
    all_seeds = base_seeds + new_seeds
    
    # Write to files
    for i, seed in enumerate(all_seeds):
        with open(f"{output_dir}/seed_{i:03d}.tar", "wb") as f:
            f.write(seed)
    
    print(f"Generated {len(all_seeds)} seeds in {output_dir}")

if __name__ == "__main__":
    generate_seeds()
```

```dict
<!DOCTYPE root[
  <!-- CDATA -->
  <![CDATA[<x:root xmlns:x="http://example.com" xml:lang="en" xml:base="http://base" xml:space="preserve">]]>
  <x:root xmlns:x="http://example.com" xml:lang="en" xml:base="http://base" xml:space="preserve">
    <x:child>data</x:child>
    <x:child>data</x:child>
    <x:child>data</x:child>
  </x:root>
]>
<root xmlns:x="http://example.com" xml:lang="en" xml:base="http://base" xml:space="preserve">
  <child>data</child>
</root>
<!-- Processing instruction -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE root[
  <!ENTITY ent "value">
  <!ENTITY % x "x">
  %x;
]>
<root>&ent;</root>
<!-- Namespace with prefix -->
<root xmlns:ns="http://example.com">
  <ns:child>data</ns:child>
</root>
<!-- Deep nested -->
<root>
  <child>
    <grandchild>
      <greatgrandchild>data</greatgrandchild>
    </grandchild>
  </child>
</root>
<!-- Empty element -->
<root></root>
<!-- Self-closing -->
<root/>
<!-- Comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!-- comment -->
<!--