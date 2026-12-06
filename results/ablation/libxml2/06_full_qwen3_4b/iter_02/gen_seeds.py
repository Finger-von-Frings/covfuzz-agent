import random
import string
import os

def generate_xml_data(length):
    if length == 0:
        return b""
    
    # Generate a valid XML fragment to avoid parsing errors
    # Use a small, safe XML structure to ensure robustness
    xml_parts = [
        b"<root>",
        b"<element attr1='value1'>",
        b"<nested>content</nested>",
        b"</element>",
        b"</root>"
    ]
    
    # Randomly select a subset of parts to build a valid XML-like string
    selected = random.choices(xml_parts, k=random.randint(1, 5))
    xml_str = b"".join(selected)
    
    # Ensure total length is within bounds
    if len(xml_str) > length:
        xml_str = xml_str[:length]
    
    # Add random attributes to simulate real-world input
    if random.random() < 0.5:
        xml_str = xml_str.replace(b"<element", b"<element attr='test'>", 1)
    
    return xml_str

def gen_seeds(n=1000):
    seeds = []
    for _ in range(n):
        size = random.randint(1, 4096)
        data = generate_xml_data(size)
        seeds.append((data, size))
    return seeds

if __name__ == "__main__":
    # Generate 1000 test cases
    seeds = gen_seeds(1000)
    # Save to file (optional)
    with open("fuzz_seeds.bin", "wb") as f:
        for data, size in seeds:
            f.write(data)
    print(f"Generated {len(seeds)} test cases and saved to fuzz_seeds.bin")
