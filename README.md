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

