# Cybersecurity-Projects
## Legal
All projects in this repository are for personal growth and demonstration purposes only. No tools created for this repository are to be used for anything other than testing on systems, files, networks, or labs that I (or whoever is using them) is authorised to test, and demonstrating my own skills in programming and cybersecurity knowledge.
 
## Hash Identifier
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