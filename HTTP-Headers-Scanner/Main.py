import requests
from typing import Dict, Optional, Tuple

class HTTPHeadersScanner:
    def __init__(self, url: str, timeout: int = 5):
        # Initialise scanner with a target URL
        self.url = url
        self.timeout = timeout
        # Set up the headers variable to get from page
        self.headers = {}
        # Set headers to compare against
        self.security_headers = {
            "Strict-Transport-Security": "HSTS",
            "Content-Security-Policy": "CSP",
            "X-Content-Type-Options": "X-Content-Type-Options",
            "X-Frame-Options": "X-Frame-Options",
            "X-XSS-Protection": "X-XSS-Protection",
            "Referrer-Policy": "Referrer-Policy",
            "Permissions-Policy": "Permissions-Policy",
            "Server": "Server (version leak)",
            "Set-Cookie": "Set-Cookie (session flags)",
        }

    def fetch_headers(self) -> Optional[Dict[str, str]]:
        # Fetch HTTP headers from the target URL
        # Returns key paired headers if successful, None otherwise
        try:
            # Send a GET request to the URL
            response = requests.get(
                self.url,
                # Set timeout threshold for async function
                timeout=self.timeout,
                # Follow any redirects (e.g. from http to https)
                allow_redirects=True,
                # Set a custom user agent to identify the activity as coming from the scanner
                headers={"User-Agent": "HTTPHeadersScanner/1.0"},
            )
            # If successful, convert response headers to a dict  and store them in self.headers
            self.headers = dict(response.headers)
            return self.headers
        # In any error case, catch exception, print error message and return None
        except requests.RequestException as e:
            print(f"[!] Failed to fetch headers: {e}")
            return None

    def analyse_headers(self) -> Dict[str, Tuple[bool, str]]:
            # Analyse the fetched headers for security best practices
            # Create an empty dict to store analysis results
            analysis = {}
            # Loop through each header in the list of headers we want to see
            for header, description in self.security_headers.items():
                # If the header exists in the returned list, is good
                if header in self.headers:
                    value = self.headers[header]
                    is_secure = self._is_secure_header(header, value)
                    analysis[header] = (is_secure, value)
                # If it is not, is bad
                else:
                    analysis[header] = (False, "Missing")
            # Return the results in the form of a paired header name (or missing) and boolean (secure = True, insecure = False)
            return analysis

    #This private method is where the magic happens - actually analysing the headers by value to check if they are secure
    def _is_secure_header(self, header: str, value: str) -> bool:
        # Check if a header is secure based on its value
        if header == "Strict-Transport-Security":
            return "max-age=" in value and "includeSubDomains" in value
        elif header == "Content-Security-Policy":
            return "default-src" in value
        elif header == "X-Content-Type-Options":
            return value.lower() == "nosniff"
        elif header == "X-Frame-Options":
            return value.lower()  in ["deny", "sameorigin"]
        elif header == "X-XSS-Protection":
            return value.lower() != "0"
        elif header == "Referrer-Policy":
            return value.lower() in [
                "no-referrer",
                "no-referrer-when-downgrade",
                "same-origin",
                "strict-origin",
                "strict-origin-when-cross-origin",
            ]
        elif header == "Permissions-Policy":
            return len(value) > 0
        elif header == "Server":
            return False # Presence of Server header indicates a version leak
        elif header == "Set-Cookie":
            return "Secure" in value and "HttpOnly" in value
        return False

    def generate_report(self) -> str:
        # Generate a report summarising the results of analysis
        if not self.headers:
            return "[!] No headers fetched. Check the URL and try again."

        # Set up variables
        analysis = self.analyse_headers()
        report = []
        # Write the report
        report.append(f"HTTP Headers Scanner Report for: {self.url}\n")
        report.append("=" * 50)
        report.append("\n Security Headers Analysis: \n")

        # Loop through to write report for each header
        for header, (is_secure, value) in analysis.items():
            status = "Secure" if is_secure else "Insecure/Missing"
            report.append(f"- **{header}**: {status}")
            report.append(f"Value: {value}")
            report.append("")

        # Generate Summary
        # Calculate the number of headers that are secure
        secure_count = sum(1 for _, (is_secure, _) in analysis.items() if is_secure)
        # Vs the total number of headers looked for
        total_headers = len(analysis)
        report.append("=" * 50)
        report.append(f"\nSummary: {secure_count}/{total_headers} headers are secure.")

        # Send the report to the relevant function
        return "\n".join(report)

    def run(self) -> None:
        # Run the scan and print the report
        print(f"Scanning: {self.url}")
        if not self.fetch_headers():
            return

        report = self.generate_report()
        print(report)


# CLI Interface
url = input("Enter the URL to scan (e.g. https://example.com): ").strip()
scanner = HTTPHeadersScanner(url)
scanner.run()