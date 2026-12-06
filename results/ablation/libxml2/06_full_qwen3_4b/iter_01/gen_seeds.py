import os
import xml.etree.ElementTree as ET
import random
import string

def generate_valid_xml():
    """Generate a minimal valid XML string."""
    return "<root attr1='val1' attr2='val2'/>"

def generate_malformed_xml():
    """Generate a malformed XML string."""
    return "<root bad='invalid'"

def generate_control_xml():
    """Generate XML with control byte at start."""
    return "\x01<root attr1='val'/>"

def generate_attribute_xml():
    """Generate XML with attributes."""
    return "<root attr1='val'/>"

def generate_schema_xml():
    """Generate XML for schema validation."""
    return "<root/>"

def generate_error_xml():
    """Generate XML for error handler test."""
    return "<root/>"

def generate_random_xml():
    """Generate random valid XML with attributes."""
    elements = ["root", "item", "product", "user"]
    attrs = ["id", "name", "type", "status", "value"]
    
    root = random.choice(elements)
    attrs_list = [f"{random.choice(attrs)}='{random.choice(['val1', 'val2', 'val3'])}'" for _ in range(random.randint(1, 3))]
    attrs_str = " ".join(attrs_list)
    
    return f"<{root} {attrs_str}/>"

def generate_seeds():
    """Generate a list of XML strings for testing."""
    seeds = [
        generate_valid_xml(),
        generate_malformed_xml(),
        generate_control_xml(),
        generate_attribute_xml(),
        generate_schema_xml(),
        generate_error_xml(),
        generate_random_xml(),
    ]
    
    # Add more variations
    for _ in range(10):
        seeds.append(generate_random_xml())
    
    return seeds

if __name__ == "__main__":
    seeds = generate_seeds()
    
    # Save to file
    with open("test_xml_seeds.txt", "w") as f:
        for i, xml in enumerate(seeds):
            f.write(f"seed_{i}: {xml}\n")
    
    print(f"Generated {len(seeds)} XML test cases and saved to test_xml_seeds.txt")
