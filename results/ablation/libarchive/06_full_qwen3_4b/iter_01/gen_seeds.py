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
