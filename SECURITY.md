# Security

Run diagnostics only against systems and networks that you are authorized to test. Diagnostic outputs can expose topology, addresses and service information. Review and redact outputs before sharing.

Report vulnerabilities privately through the repository's Private Vulnerability Reporting feature when enabled. If it is unavailable, contact the repository owner privately through GitHub. Include affected versions and a minimal synthetic example. Keep credentials, captures and exploit payloads out of public issues.

For offline parsing, run TShark with an ordinary user account and install a
patched release from your operating system vendor or Wireshark. Keep Python,
Windows, tcpdump and libpcap on supported, patched builds. NetPulse uses the
standard Python library and invokes separately installed system executables.

- [Wireshark security advisories](https://www.wireshark.org/security/)
- [tcpdump and libpcap vulnerability list](https://www.tcpdump.org/public-cve-list.txt)

See [PRIVACY.md](PRIVACY.md) for private and sanitized exports.
