def identify_hash(hash_str):
    # Receives hash as string and counts length to identify the type of hash
    hash_length = len(hash_str)

    # Check for hexadecimal format
    if not all(c in '0123456789abcdefABCDEF' for c in hash_str):
        return "Invalid hash format: Only hexadecimal characters (0-9, a-f) are allowed"

    # Identify hash type based on length
    if hash_length == 32:
        return 'MD5'
    elif hash_length == 40:
        return 'SHA-1'
    elif hash_length == 56:
        return 'SHA-224'
    elif hash_length == 64:
        return 'SHA-256'
    elif hash_length == 96:
        return 'SHA-384'
    elif hash_length == 128:
        return 'SHA-512'
    else:
        return 'Unknown hash type or not a hash'

# Prompt input, and handle reading input and printing result
hash_str = input("Enter the hash to identify: ")
print(f"\nHash: {hash_str} --> Type: {identify_hash(hash_str)}")