# Cybersecurity-Projects
## Legal
All projects in this repository are for personal growth and demonstration purposes only. No tools created for this repository are to be used for anything other than testing on systems, files, networks, or labs that I (or whoever is using them) is authorised to test, and demonstrating my own skills in programming and cybersecurity knowledge.
 
## [Hash Identifier](https://github.com/VoidLance/Cybersecurity-Projects/tree/main/hash-identifier)
The hash identifier is a simple one-script Python CLI app for identifying which type of hash has been used for obscuring a string - usually a password. This is useful for cybersecurity as each hash method contains a clue as to how to how it was made, and once you know this, you can hand the hash to a cracking tool to start trying to recover the original string in the correct mode for it to work. The tool can be used in situations like:
- A pentester finds a dump file on a compromised server full of strings that look like unidentified hashes and needs to know what to feed their cracking tool.
- A CTF challenge hands you a hash with no hints about which algorithm made it
- Identifying the hash used to obscure passwords on a company's website is a good indicator of their security, as slow salted hashes are stronger than fast unsalted ones.

In building this project I have learned:
- What a cryptographic hash is
- The signals a hash leaks about itself (namely the length)
- Why modern password hashes announce themselves on purpose, and why older, faster hashes don't
- The differences between a fast hash and a slow hash
- Why you can never recover the exact password from a hash, only guess what the original string was and see if the hash matches
- A refresher on how to create Python projects and write in Python code


## [HTTP Headers Scanner](https://github.com/VoidLance/Cybersecurity-Projects/tree/main/HTTP-Headers-Scanner)
The HTTP Headers Scanner is another simple one-script Python CLI app that requests a webpage from a URL, records the headers sent back by the server, and checks those headers to ensure that they meet certain criteria for security best practices. It then generates a report of overall security of the page based on which, or how many, of the suggested headers are present.

In building this project I have learned:
- What HTTP headers are and why they matter for security
- How to use GET requests in Python to obtain information that would be sent to a browser
- How to use type hints in Python
- A refresher on try-except blocks in Python
- The purpose of common security headers
- How to follow redirects in a GET request
- How to set custom headers like User-Agent to flag and identify attempts
- How to evaluate whether a header is configured securely
- How to identify missing or misconfigured security headers
- How to generate a security report for a website
- How to use this type of tool to audit websites for security misconfigurations
- How to identify common security risks in web apps

## [Cryptographer](https://github.com/VoidLance/Cybersecurity-Projects/tree/main/cryptographer)
The cryptographer project (crypt.c) is an extension of a string obscuration algorithm I wrote while going through Harvard's CS50 course. It takes a string and key as arguments, and optionally a salt and r value (which are generated randomly if not given). It obscures the input by reversing its order, shifting printable ASCII characters 13 positions forward (modified ROT13 Caesar across all printable ASCII), and XORing them with a salted, inverted and shifted key (with wrap-around) and the r value. It can also optionally process the obscured input using those same values in a custom BLAKE2b-based hash construction.

This project is not secure and is not meant for practical use; I wanted it to be fast, use fun maths, and be a good learning base. For actual security, I would use a standard hash such as SHA-256 for general hashing, or a standardized and vetted password-hashing function like Argon2id for password storage. I would also avoid passing secrets through command-line arguments (perhaps piping then clearing logs would be a safer alternative using a similar system, but the better route is to change the system entirely). In a real workflow, password hashing would happen at the storage step, after any preprocessing, but this one would in theory be used entirely locally and manually (or with a tool to automate key cycling and secret extraction over multiple iterations), several steps before storage.

As a thought experiment, I can imagine extending the obscuration idea into a password-like preprocessor. For example, it could use random symbols at random positions to create a more complex value from a weak password for a separate hashing program. The aim would be to add steps a cracking attempt would need to account for; the random choices would also add entropy. The unhashed output is reversible if the key, salt, and r values are known. With several passes of both functions using different secret values, an attacker without those values would have to guess not only the password, but also the secret values to check a candidate against the final hash. That could be computationally infeasible, but it relies on keeping those values secret and is not a security guarantee for this custom construction. The final hash itself cannot be reversed; the saved values could help test guesses, not recover the plaintext directly. This hypothetical extension is separate from the purpose of the current toy, which is purely for learning and play and does not implement that workflow.

In building this project I have learned:
- C's string-handling conventions, and the 'typedef' workaround that made them easier to read
- How to pass command-line arguments into a program using C
- Passing buffers to functions, using size_t to store lengths, and working with unsigned char for byte data
- Parsing and encoding
- How to use bitwise operations, good uses for them, and what they do
- Using randomness sources and error handling
- Using libraries
- Program structure