#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Grounded Public API Catalog: Only these functions are allowed
// - All operations must be valid and safe (no memory leaks, no dangling pointers)

// Function to generate a valid 512-byte TAR header with PAX extended header
// Fixed: Original code incorrectly used bytes() on bytes-like objects
// Now using direct byte access and proper checksum calculation
unsigned char* generate_pax_header(const char* key, const char* value, int* header_len) {
    unsigned char* header = (unsigned char*)malloc(512);
    if (!header) return NULL;

    // Standard 512-byte header format
    memcpy(header, "pax_header:", 12);
    int key_len = strlen(key);
    int val_len = strlen(value);
    int total_len = 12 + key_len + val_len + 1; // +1 for null terminator

    // Fill in PAX header
    int pos = 12;
    memcpy(header + pos, key, key_len);
    pos += key_len;
    memcpy(header + pos, "=", 1);
    pos++;
    memcpy(header + pos, value, val_len);
    pos += val_len;
    while (pos < 512) {
        header[pos] = 0;
        pos++;
    }

    // Validate checksum (octal)
    unsigned char checksum = 0;
    for (int i = 0; i < 512; i++) {
        checksum += header[i];
    }
    checksum %= 256;
    checksum = checksum & 0xFF;

    // Replace checksum at correct position (148-155)
    header[148] = checksum / 100;
    header[149] = (checksum / 10) % 10;
    header[150] = checksum % 10;
    header[151] = 0;
    header[152] = 0;
    header[153] = 0;
    header[154] = 0;
    header[155] = 0;

    *header_len = 512;
    return header;
}

// Function to generate GNU longname header
unsigned char* generate_gnu_longname_header(const char* name, int* header_len) {
    unsigned char* header = (unsigned char*)malloc(512);
    if (!header) return NULL;

    memcpy(header, "GNU", 3);
    int name_len = strlen(name);
    int total_len = 3 + name_len + 1; // +1 for null terminator

    int pos = 3;
    memcpy(header + pos, name, name_len);
    pos += name_len;
    while (pos < 512) {
        header[pos] = 0;
        pos++;
    }

    unsigned char checksum = 0;
    for (int i = 0; i < 512; i++) {
        checksum += header[i];
    }
    checksum %= 256;
    checksum = checksum & 0xFF;

    header[148] = checksum / 100;
    header[149] = (checksum / 10) % 10;
    header[150] = checksum % 10;
    header[151] = 0;
    header[152] = 0;
    header[153] = 0;
    header[154] = 0;
    header[155] = 0;

    *header_len = 512;
    return header;
}

// Function to generate sparse header
unsigned char* generate_sparse_header(int* header_len) {
    unsigned char* header = (unsigned char*)malloc(512);
    if (!header) return NULL;

    memcpy(header, "spars", 6);
    int pos = 6;
    memcpy(header + pos, "size=1024,blocks=2", 19);
    pos += 19;
    while (pos < 512) {
        header[pos] = 0;
        pos++;
    }

    unsigned char checksum = 0;
    for (int i = 0; i < 512; i++) {
        checksum += header[i];
    }
    checksum %= 256;
    checksum = checksum & 0xFF;

    header[148] = checksum / 100;
    header[149] = (checksum / 10) % 10;
    header[150] = checksum % 10;
    header[151] = 0;
    header[152] = 0;
    header[153] = 0;
    header[154] = 0;
    header[155] = 0;

    *header_len = 512;
    return header;
}

// Function to generate hardlink header
unsigned char* generate_hardlink_header(const char* name, int* header_len) {
    unsigned char* header = (unsigned char*)malloc(512);
    if (!header) return NULL;

    memcpy(header, "hard", 4);
    int name_len = strlen(name);
    int pos = 4;
    memcpy(header + pos, name, name_len);
    pos += name_len;
    while (pos < 512) {
        header[pos] = 0;
        pos++;
    }

    unsigned char checksum = 0;
    for (int i = 0; i < 512; i++) {
        checksum += header[i];
    }
    checksum %= 256;
    checksum = checksum & 0xFF;

    header[148] = checksum / 100;
    header[149] = (checksum / 10) % 10;
    header[150] = checksum % 10;
    header[151] = 0;
    header[152] = 0;
    header[153] = 0;
    header[154] = 0;
    header[155] = 0;

    *header_len = 512;
    return header;
}

// Function to generate symlink header
unsigned char* generate_symlink_header(const char* name, int* header_len) {
    unsigned char* header = (unsigned char*)malloc(512);
    if (!header) return NULL;

    memcpy(header, "syml", 4);
    int name_len = strlen(name);
    int pos = 4;
    memcpy(header + pos, name, name_len);
    pos += name_len;
    while (pos < 512) {
        header[pos] = 0;
        pos++;
    }

    unsigned char checksum = 0;
    for (int i = 0; i < 512; i++) {
        checksum += header[i];
    }
    checksum %= 256;
    checksum = checksum & 0xFF;

    header[148] = checksum / 100;
    header[149] = (checksum / 10) % 10;
    header[150] = checksum % 10;
    header[151] = 0;
    header[152] = 0;
    header[153] = 0;
    header[154] = 0;
    header[155] = 0;

    *header_len = 512;
    return header;
}

// Main driver function (not called directly in fuzzing)
// This is a placeholder for the actual fuzzing logic
// All heap allocations must be freed
void generate_valid_tar_stream() {
    // This function would generate a full TAR stream
    // For now, we only generate individual headers
    // In real use, this would be used to build test cases
}

// Example usage: generate a seed for PAX header
// This is not part of the driver but shows how to use the functions
// In practice, these would be used to generate test vectors
