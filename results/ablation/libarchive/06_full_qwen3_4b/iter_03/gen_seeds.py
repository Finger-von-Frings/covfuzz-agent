import os
import random
import string

def generate_tar_like_data(size):
    data = b""
    # Generate a valid TAR-like header (minimal structure)
    # First 512 bytes: header + data
    header = b"ustar\x00" + bytes([0] * 12)  # minimal header
    data += header
    # Add random data to simulate file content
    while len(data) < size:
        chunk = b"".join(
            [random.choice(string.ascii_letters + string.digits) for _ in range(100)]
        )
        data += chunk
    return data[:size]

def generate_seeds(num_seeds=100):
    seeds = []
    for _ in range(num_seeds):
        size = random.randint(4, 4096)
        data = generate_tar_like_data(size)
        seeds.append(data)
    return seeds

if __name__ == "__main__":
    seeds = generate_seeds()
    # Save seeds to file for use in fuzzing
    with open("tar_fuzz_seeds.bin", "wb") as f:
        for seed in seeds:
            f.write(seed)
    print(f"Generated {len(seeds)} seeds of size up to 4096 bytes.")
