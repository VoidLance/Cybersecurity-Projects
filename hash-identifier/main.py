def identify_hash(hash_str):
    # Receives hash as string and counts length to identify the type of hash
    hash_length = len(hash_str)

    # Check for hexadecimal format
    if not all(c in '0123456789abcdefABCDEF' for c in hash_str):
        return "Invalid hash format: Only hexadecimal characters (0-9, a-f) are allowed"

    # Identify hash type based on length