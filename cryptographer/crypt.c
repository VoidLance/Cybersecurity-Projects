#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/random.h>
#include <openssl/evp.h>

typedef char *string;

// Create random bytes for salt and r if not provided
static int fill_random(unsigned char *buffer, size_t length)
{
    size_t offset = 0;
    while (offset < length) {
        ssize_t count = getrandom(buffer + offset, length - offset, 0);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("getrandom");
            return 1;
        }
        if (count == 0) {
            fprintf(stderr, "getrandom returned no data\n");
            return 1;
        }
        offset += (size_t) count;
    }
    return 0;
}

// Convert a single hex character to its integer value
// Returns -1 if the character is not a valid hex digit
static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

// Parse a hex string into a byte array
// Returns 0 on success, 1 on failure
static int parse_hex(const char *text, unsigned char *output, size_t length)
{
    if (strlen(text) != length * 2)
    {
        return 1;
    }
    for (size_t i = 0; i < length; i++)
    {
        int high = hex_value(text[i * 2]);
        int low = hex_value(text[i * 2 + 1]);
        if (high < 0 || low < 0)
        {
            return 1;
        }
        output[i] = (unsigned char) (high * 16 + low);
    }
    return 0;
}

// Transform a single byte using the key, salt and r values
// Applies my customised ROT13 Caesar cipher transformation
static unsigned char transform_byte(unsigned char c, size_t i, const char *key,
                                    size_t key_len, const unsigned char salt[8],
                                    const unsigned char *r, size_t r_len)
{
    if (c >= 32 && c <= 126) // Printable ASCII range
    {
        c = ((c - 32 + 13) % 95) + 32; // ROT13 within printable ASCII
    }
    // Apply key-based XOR and r-based XOR transformations next
    size_t key_index = i % key_len;
    unsigned char salted_key = (unsigned char)(key[key_index] ^ salt[key_index % 8]); // XOR key byte with corresponding salt byte
    salted_key = (unsigned char) ~salted_key << 1 | (salted_key >> 7); // Rotate left by 1 bit after bitwise NOT, with wrap-around
    c ^= salted_key; // Apply the salted key XOR transformation
    c ^= r[i % r_len]; // Apply the r-based XOR transformation
    return c;
}

// Compute the BLAKE2b hash of the input data
// Returns 0 on success, 1 on failure
static int blake2b(const unsigned char *input, size_t length, unsigned char output[64])
{
    unsigned int output_length;
    if (EVP_Digest(input, length, output, &output_length, EVP_blake2b512(), NULL) != 1 ||
        output_length != 64)
    {
        fprintf(stderr, "BLAKE2b hashing failed\n");
        return 1;
    }
    return 0;
}

// Compute the final hash output using the password, key, salt, and r values
// Returns 0 on success, 1 on failure
static int hash_output(const char *password, size_t password_len, const char *key,
                       size_t key_len, const unsigned char salt[8],
                       const unsigned char *r, size_t r_len,
                       unsigned char hash[32])
{
    // Precompute BLAKE2b blocks for all possible byte values
    unsigned char blocks[256][64]; // Precomputed BLAKE2b hashes for each byte value
    unsigned char block_input[9] = {'b', 'l', 'o', 'c', 'k', 0, 0, 0, 0}; // Input for BLAKE2b block computation
    // Compute BLAKE2b hash for each possible byte value and store in blocks array
    for (size_t i = 0; i < 256; i++)
    {
        block_input[8] = (unsigned char) i; // Set the last byte of the block input to the current byte value
        if (blake2b(block_input, sizeof(block_input), blocks[i]) != 0) // Compute BLAKE2b hash for the current byte value
        {
            return 1;
        }
    }

    // Initialize the state and input buffers for the iterative hashing process
    unsigned char state[64] = {0};
    unsigned char input[129];
    for (size_t i = password_len; i-- > 0;)
    // Iterate over the password bytes in reverse order
    {
        memcpy(input, state, sizeof(state)); // Copy the current state into the input buffer
        memcpy(input + sizeof(state), blocks[state[0]], sizeof(state)); // Append the precomputed block corresponding to the first byte of the state
        input[128] = transform_byte((unsigned char) password[i], i, key, key_len, salt, r, r_len); // Transform the current password byte using the key, salt, and r values
        if (blake2b(input, sizeof(input), state) != 0) // Update the state with the BLAKE2b hash of the input buffer
        {
            return 1;
        }
    }
    memcpy(hash, state, 32); // Copy the first 32 bytes of the final state into the output hash buffer
    return 0;
}

int main(int argc, char *argv[])
{
    if ((argc != 3 && argc != 4 && argc != 6) ||
        (argc >= 4 && strcmp(argv[3], "hash") != 0))
    {
        // Print usage information if the command-line arguments are incorrect
        fprintf(stderr, "Usage: %s password key [hash [salt_hex r_hex]]\n", argv[0]);
        return 1;
    }

    // Extract the password and key from the command-line arguments
    string password = argv[1];
    string key = argv[2];
    size_t password_len = strlen(password);
    size_t key_len = strlen(key);

    // Ensure the password is not empty
    if (password_len == 0)
    {
        fprintf(stderr, "Password must not be empty\n");
        return 1;
    }

    // Ensure the key is not empty
    if (key_len == 0)
    {
        fprintf(stderr, "Key must not be empty\n");
        return 1;
    }

    unsigned char salt[8];
    unsigned char r[8];

    // Salt and r initialization
    // If provided, parse the salt and r values from the command-line arguments; otherwise, generate random values
    size_t r_len = sizeof(r);
    if (argc == 6)
    {
        // Determine the length of r based on the provided argument
        if (strlen(argv[5]) == 2)
        {
            r_len = 1;
        }
        // Parse the salt and r values from the command-line arguments
        if (parse_hex(argv[4], salt, sizeof(salt)) != 0 || // Get the salt from hex
            parse_hex(argv[5], r, r_len) != 0 || // Get the r value from hex
            (r_len == 1 && r[0] == 0))
        {
            fprintf(stderr, "Salt must be 16 hex digits and r must be 16 hex digits or a legacy value from 01 to ff\n");
            return 1;
        }
    }
    else
    {
        // Generate random salt and r values if not provided
        if (fill_random(salt, sizeof(salt)) != 0 ||
            fill_random(r, sizeof(r)) != 0)
        {
            return 1;
        }
    }

     // Compute the hash if requested using the provided password, key, salt, and r values
    unsigned char hash[32];
    if (argc >= 4 && hash_output(password, password_len, key, key_len, salt, r, r_len, hash) != 0)
    {
        return 1;
    }

    // Print the salt as hex
    printf("Salt: ");
    for (int i = 0; i < 8; i++)
    {
        printf("%02x", salt[i]);
    }
    printf(" ");

    // Print the r value as hex
    printf("r: ");
    for (size_t i = 0; i < r_len; i++)
    {
        printf("%02x", (unsigned int) r[i]);
    }
    printf(" ");

    // Print the hash if computed
    if (argc >= 4)
    {
        for (size_t i = 0; i < sizeof(hash); i++)
        {
            printf("%02x", (unsigned int) hash[i]);
        }
    }
    else
    // Print the transformed password as hex if hash was not computed
    {
        // Reverse, shift, XOR, and output as hex
        for (size_t i = password_len; i-- > 0;)
        {
            unsigned char c = transform_byte((unsigned char) password[i], i, key, key_len, salt, r, r_len);
            printf("%02x", (unsigned int) c);
        }
    }
    printf("\n");

    return 0;
}