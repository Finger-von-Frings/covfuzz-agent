import os
import random
import string

def generate_xml_payload(length=100):
    # Generate a random XML string of given length
    chars = string.ascii_letters + string.digits + '<>{}[]"\''
    payload = '<root>'
    for _ in range(length):
        payload += random.choice(chars)
    payload += '</root>'
    return payload.encode('utf-8')

def generate_seeds(num_seeds=100):
    seeds = []
    for _ in range(num_seeds):
        # Generate random XML payloads of varying sizes
        size = random.randint(10, 4096)
        payload = generate_xml_payload(size)
        seeds.append(payload)
    return seeds

if __name__ == "__main__":
    seeds = generate_seeds()
    with open("seeds.xml", "wb") as f:
        for seed in seeds:
            f.write(seed)
    print(f"Generated {len(seeds)} XML seed files into seeds.xml")
