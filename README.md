
# Subdomain DNS & Potential Takeover Auditor

A Bash-based reconnaissance tool designed to audit subdomains for potential dangling CNAME records, DNS misconfigurations, and third-party service takeover indicators.

The tool performs DNS resolution checks, follows CNAME chains, checks HTTP/HTTPS responses, and identifies basic service fingerprints to help security researchers investigate potential subdomain takeover vulnerabilities.

## Features

- **CNAME Detection:** Identifies CNAME records associated with subdomains.
- **CNAME Chain Resolution:** Follows CNAME chains up to a configurable depth.
- **DNS Validation:** Checks A and AAAA records.
- **Dangling CNAME Detection:** Identifies CNAME targets returning NXDOMAIN.
- **DNS Error Handling:** Distinguishes NXDOMAIN, NODATA, SERVFAIL, and timeout conditions.
- **HTTP/HTTPS Checks:** Retrieves HTTP and HTTPS response status codes.
- **Service Fingerprinting:** Detects basic fingerprints associated with third-party services.
- **Duplicate Handling:** Automatically skips duplicate subdomains.
- **Input Validation:** Normalizes and validates hostname entries.
- **CSV Reporting:** Exports audit results into a structured CSV file.
- **Colored Output:** Displays findings using color-coded terminal output.

## Requirements

The following tools are required:

- Bash
- dig (DNS utilities)
- curl
- grep
- gawk
- coreutils

### Installation

On Debian-based Linux distributions:

```bash
sudo apt update

sudo apt install dnsutils curl grep gawk coreutils
```

## Installation

Clone the repository:

```bash
git clone https://github.com/USERNAME/subdomain-takeover-auditor.git

cd subdomain-takeover-auditor
```

Make the script executable:

```bash
chmod +x audit_subdomains.sh
```

## Usage

```bash
./audit_subdomains.sh <subdomains.txt> [output.csv]
```

### Basic Usage

```bash
./audit_subdomains.sh subdomains.txt
```

The results will automatically be saved to:

```text
subdomain_audit.csv
```

### Custom CSV Output

```bash
./audit_subdomains.sh subdomains.txt audit_results.csv
```

## Input Format

Provide a text file containing one subdomain per line.

Example: `subdomains.txt`

```text
www.example.com
dev.example.com
staging.example.com
api.example.com
blog.example.com
```

Comments and empty lines are ignored.

```text
# Production
www.example.com
api.example.com

# Development
dev.example.com
staging.example.com
```

## Output Classification

The tool categorizes findings into the following classifications:

| Classification | Description |
|---|---|
| DANGLING | CNAME target returned NXDOMAIN. Potential dangling DNS record. |
| POTENTIAL | A recognized third-party service fingerprint was detected. |
| REVIEW | DNS behavior requires further investigation. |
| ACTIVE | DNS resolution succeeded or no CNAME was found. |
| ERROR | DNS resolution failed or returned an unexpected error. |

**Note:** These classifications are preliminary indicators. A dangling CNAME or service fingerprint does not independently confirm a subdomain takeover vulnerability. Manual claimability verification is required.

## Supported Service Fingerprints

The current implementation includes basic response-body fingerprints for:

| Service | Fingerprint Indicator |
|---|---|
| GitHub Pages | GitHub Pages site not found |
| AWS S3 | NoSuchBucket |
| Heroku | No such app |
| Azure App Service | 404 Web Site not found |
| Fastly | Unknown domain |
| Shopify | Shop unavailable |
| Zendesk | Help Center Closed |

Fingerprint coverage is limited and should not be considered exhaustive.

## CSV Report

The generated CSV report contains the following fields:

| Field | Description |
|---|---|
| Subdomain | Target subdomain |
| CNAME Chain | Resolved CNAME chain |
| DNS Status | DNS classification or response status |
| HTTP Status | HTTP response code |
| HTTPS Status | HTTPS response code |
| Fingerprint | Detected third-party service |
| Classification | Final audit classification |

## Configuration

You can customize the following variables directly in the script:

```bash
DNS_TIMEOUT=2
DNS_RETRIES=1
HTTP_TIMEOUT=8
CONNECT_TIMEOUT=4
MAX_CNAME_DEPTH=10
```

| Variable | Description |
|---|---|
| DNS_TIMEOUT | DNS query timeout in seconds |
| DNS_RETRIES | Number of DNS query attempts |
| HTTP_TIMEOUT | Maximum HTTP request duration |
| CONNECT_TIMEOUT | Maximum connection establishment time |
| MAX_CNAME_DEPTH | Maximum CNAME chain traversal depth |

## Limitations

- Service fingerprinting currently covers a limited number of providers.
- HTTP response codes alone cannot establish takeover vulnerability.
- DNS resolution results can change over time.
- DNS wildcard configurations may affect results.
- Some third-party services require additional verification.
- A missing A record does not necessarily indicate a dangling CNAME.
- The script performs sequential checks and may take time with large input lists.

## Responsible Usage

This tool is intended for authorized security assessments, penetration testing, and educational purposes.

Only audit domains and subdomains that you own or have explicit permission to assess.

Do not attempt to claim, register, or modify third-party resources without authorization.

## Contributing

Contributions are welcome!

You can contribute by:

- Adding new third-party service fingerprints.
- Improving DNS resolution logic.
- Reducing false positives.
- Improving HTTP/HTTPS analysis.
- Adding concurrency support.
- Improving reporting capabilities.

## License

This project is distributed under the MIT License.


## Support the Developer

If you find this tool useful, consider supporting its development. Your support helps me maintain and improve open-source cybersecurity tools.

You can support me through **Superchat BD**, a Buy Me a Coffee-style creator support platform.

<a href="https://superchat.bd/mr_vill4in" target="_blank">
  <img src="https://img.shields.io/badge/Support%20Me-Superchat%20BD-orange?style=for-the-badge&logo=buymeacoffee" alt="Support me on Superchat BD">
</a>

**Support link:** https://superchat.bd/mr_vill4in

Thank you for your support! ❤️


See [LICENSE](LICENSE) for details.
