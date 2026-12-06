```python
import os
import random
import string

def generate_pax_header(key, value):
    header = bytearray(512)
    # Standard PAX header format
    header[0:12] = b'pax_header:'
    pos = 12
    if len(key) > 0:
        header[pos:pos + len(key)] = key.encode('utf-8')
        pos += len(key)
    header[pos:pos + 1] = b'='
    pos += 1
    if len(value) > 0:
        header[pos:pos + len(value)] = value.encode('utf-8')
        pos += len(value)
    # Fill remaining with null bytes
    for i in range(pos, 512):
        header[i] = 0

    # Calculate checksum (octal)
    checksum = 0
    for i in range(512):
        checksum += header[i]
    checksum %= 256
    checksum = checksum & 0xFF

    # Place checksum at correct position (148-155)
    header[148] = checksum // 100
    header[149] = (checksum // 10) % 10
    header[150] = checksum % 10
    header[151] = 0
    header[152] = 0
    header[153] = 0
    header[154] = 0
    header[155] = 0

    return bytes(header)

def generate_gnu_longname_header(name):
    header = bytearray(512)
    header[0:3] = b'GNU'
    pos = 3
    if len(name) > 0:
        header[pos:pos + len(name)] = name.encode('utf-8')
        pos += len(name)
    for i in range(pos, 512):
        header[i] = 0

    checksum = 0
    for i in range(512):
        checksum += header[i]
    checksum %= 256
    checksum = checksum & 0xFF

    header[148] = checksum // 100
    header[149] = (checksum // 10) % 10
    header[150] = checksum % 10
    header[151] = 0
    header[152] = 0
    header[153] = 0
    header[154] = 0
    header[155] = 0

    return bytes(header)

def generate_sparse_header():
    header = bytearray(512)
    header[0:6] = b'spars'
    header[6:25] = b'size=1024,blocks=2'
    for i in range(25, 512):
        header[i] = 0

    checksum = 0
    for i in range(512):
        checksum += header[i]
    checksum %= 256
    checksum = checksum & 0xFF

    header[148] = checksum // 100
    header[149] = (checksum // 10) % 10
    header[150] = checksum % 10
    header[151] = 0
    header[152] = 0
    header[153] = 0
    header[154] = 0
    header[155] = 0

    return bytes(header)

def generate_hardlink_header(name):
    header = bytearray(512)
    header[0:4] = b'hard'
    pos = 4
    if len(name) > 0:
        header[pos:pos + len(name)] = name.encode('utf-8')
        pos += len(name)
    for i in range(pos, 512):
        header[i] = 0

    checksum = 0
    for i in range(512):
        checksum += header[i]
    checksum %= 256
    checksum = checksum & 0xFF

    header[148] = checksum // 100
    header[149] = (checksum // 10) % 10
    header[150] = checksum % 10
    header[151] = 0
    header[152] = 0
    header[153] = 0
    header[154] = 0
    header[155] = 0

    return bytes(header)

def generate_symlink_header(name):
    header = bytearray(512)
    header[0:4] = b'syml'
    pos = 4
    if len(name) > 0:
        header[pos:pos + len(name)] = name.encode('utf-8')
        pos += len(name)
    for i in range(pos, 512):
        header[i] = 0

    checksum = 0
    for i in range(512):
        checksum += header[i]
    checksum %= 256
    checksum = checksum & 0xFF

    header[148] = checksum // 100
    header[149] = (checksum // 10) % 10
    header[150] = checksum % 10
    header[151] = 0
    header[152] = 0
    header[153] = 0
    header[154] = 0
    header[155] = 0

    return bytes(header)

def generate_test_vectors(output_dir="test_vectors"):
    os.makedirs(output_dir, exist_ok=True)
    
    # Generate random test cases
    keys = [f"key_{i}" for i in range(10)]
    values = [f"value_{i}" for i in range(10)]
    names = [f"file_{i}" for i in range(10)]
    
    for i in range(100):
        key = random.choice(keys)
        value = random.choice(values)
        name = random.choice(names)
        
        # Generate headers
        pax = generate_pax_header(key, value)
        gnu = generate_gnu_longname_header(name)
        sparse = generate_sparse_header()
        hard = generate_hardlink_header(name)
        sym = generate_symlink_header(name)
        
        # Save to file
        with open(f"{output_dir}/pax_{i}.bin", "wb") as f:
            f.write(pax)
        with open(f"{output_dir}/gnu_{i}.bin", "wb") as f:
            f.write(gnu)
        with open(f"{output_dir}/sparse_{i}.bin", "wb") as f:
            f.write(sparse)
        with open(f"{output_dir}/hard_{i}.bin", "wb") as f:
            f.write(hard)
        with open(f"{output_dir}/sym_{i}.bin", "wb") as f:
            f.write(sym)

if __name__ == "__main__":
    generate_test_vectors()
```