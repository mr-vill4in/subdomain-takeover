
#!/usr/bin/env bash

# Subdomain DNS & Potential Takeover Auditor
#
# Usage:
#   chmod +x audit_subdomains.sh
#   ./audit_subdomains.sh subdomains.txt
#   ./audit_subdomains.sh subdomains.txt results.csv
#
# Authorized security testing only.

set -uo pipefail

# ---------------- Configuration ----------------

DNS_TIMEOUT=2
DNS_RETRIES=1
HTTP_TIMEOUT=8
CONNECT_TIMEOUT=4
MAX_CNAME_DEPTH=10

INPUT_FILE="${1:-}"
CSV_FILE="${2:-subdomain_audit.csv}"

# ---------------- Colors ----------------

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# ---------------- Counters ----------------

TOTAL=0
DANGLING=0
POTENTIAL=0
ACTIVE=0
REVIEW=0
ERRORS=0

declare -A SEEN

# ---------------- Validation ----------------

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: $0 <subdomains.txt> [output.csv]"
    exit 1
fi

if [[ ! -f "$INPUT_FILE" || ! -r "$INPUT_FILE" ]]; then
    echo -e "${RED}[ERROR] Input file not found or unreadable.${NC}"
    exit 1
fi

if ! command -v dig >/dev/null 2>&1; then
    echo "[ERROR] dig is required."
    exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
    echo "[ERROR] curl is required."
    exit 1
fi

TMP_DIR=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP_DIR"' EXIT

# ---------------- Helpers ----------------

log() {
    printf '%b\n' "$1"
}

csv_escape() {
    local value="${1//\"/\"\"}"
    printf '"%s"' "$value"
}

write_csv() {
    local first=1
    for value in "$@"; do
        (( first == 0 )) && printf ','
        csv_escape "$value"
        first=0
    done
    printf '\n'
}

normalize_domain() {
    local domain="$1"

    # Remove leading/trailing whitespace and trailing dots.
    domain="${domain#"${domain%%[![:space:]]*}"}"
    domain="${domain%"${domain##*[![:space:]]}"}"
    domain="${domain%.}"

    printf '%s' "${domain,,}"
}

valid_domain() {
    local domain="$1"

    [[ ${#domain} -le 253 ]] || return 1

    [[ "$domain" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$ ]]
}

# ---------------- DNS Helpers ----------------

dns_query() {
    dig "$1" "$2" \
        +time="$DNS_TIMEOUT" \
        +tries="$DNS_RETRIES" \
        +noall +comments +answer 2>/dev/null
}

dns_status() {
    local response="$1"

    if [[ "$response" =~ status:\ ([A-Z]+) ]]; then
        printf '%s' "${BASH_REMATCH[1]}"
    else
        printf 'TIMEOUT'
    fi
}

dns_records() {
    local response="$1"
    local record_type="$2"

    awk -v type="$record_type" '$4 == type {print $5}' <<< "$response"
}

# ---------------- CNAME Resolution ----------------

check_cname_chain() {
    local original="$1"
    local current="$1"
    local depth=0
    local chain=""
    local response status target
    local a_response a_status
    local aaaa_response aaaa_status
    local a_records aaaa_records

    response=$(dns_query "$current" CNAME)
    status=$(dns_status "$response")

    target=$(dns_records "$response" CNAME | head -n 1)
    target="${target%.}"

    # No CNAME record.
    if [[ -z "$target" ]]; then
        printf 'NO_CNAME|%s|%s\n' "$status" "$chain"
        return
    fi

    chain="$target"

    while [[ -n "$target" && $depth -lt $MAX_CNAME_DEPTH ]]; do

        current="$target"
        ((depth += 1))

        response=$(dns_query "$current" CNAME)
        status=$(dns_status "$response")

        if [[ "$status" == "NXDOMAIN" ]]; then
            printf 'DANGLING|NXDOMAIN|%s\n' "$chain"
            return
        fi

        if [[ "$status" != "NOERROR" ]]; then
            printf 'ERROR|%s|%s\n' "$status" "$chain"
            return
        fi

        target=$(dns_records "$response" CNAME | head -n 1)
        target="${target%.}"

        if [[ -n "$target" ]]; then
            chain+=" -> $target"
            continue
        fi

        # Check IPv4.
        a_response=$(dns_query "$current" A)
        a_status=$(dns_status "$a_response")
        a_records=$(dns_records "$a_response" A)

        # Check IPv6.
        aaaa_response=$(dns_query "$current" AAAA)
        aaaa_status=$(dns_status "$aaaa_response")
        aaaa_records=$(dns_records "$aaaa_response" AAAA)

        if [[ -n "$a_records" || -n "$aaaa_records" ]]; then
            printf 'ACTIVE|RESOLVED|%s\n' "$chain"
            return
        fi

        if [[ "$a_status" == "NXDOMAIN" || "$aaaa_status" == "NXDOMAIN" ]]; then
            printf 'DANGLING|NXDOMAIN|%s\n' "$chain"
            return
        fi

        if [[ "$a_status" == "SERVFAIL" || "$aaaa_status" == "SERVFAIL" ||
              "$a_status" == "TIMEOUT" || "$aaaa_status" == "TIMEOUT" ]]; then
            printf 'ERROR|DNS_FAILURE|%s\n' "$chain"
            return
        fi

        printf 'REVIEW|NODATA|%s\n' "$chain"
        return
    done

    if [[ $depth -ge $MAX_CNAME_DEPTH ]]; then
        printf 'REVIEW|MAX_CNAME_DEPTH|%s\n' "$chain"
    fi
}

# ---------------- HTTP Fingerprinting ----------------

fingerprint_service() {
    local body="$1"

    if grep -Eiq "There isn't a GitHub Pages site here" "$body"; then
        echo "GitHub Pages"
    elif grep -Eiq "NoSuchBucket|The specified bucket does not exist" "$body"; then
        echo "AWS S3"
    elif grep -Eiq "No such app" "$body"; then
        echo "Heroku"
    elif grep -Eiq "404 Web Site not found" "$body"; then
        echo "Azure App Service"
    elif grep -Eiq "Fastly error: unknown domain" "$body"; then
        echo "Fastly"
    elif grep -Eiq "Sorry, this shop is currently unavailable" "$body"; then
        echo "Shopify"
    elif grep -Eiq "Help Center Closed" "$body"; then
        echo "Zendesk"
    else
        echo "Unknown"
    fi
}

http_check() {
    local domain="$1"
    local scheme="$2"
    local body="$TMP_DIR/http_body"
    local status

    status=$(curl \
        --silent \
        --show-error \
        --location \
        --max-time "$HTTP_TIMEOUT" \
        --connect-timeout "$CONNECT_TIMEOUT" \
        --max-redirs 5 \
        --output "$body" \
        --write-out '%{http_code}' \
        "${scheme}://${domain}" 2>/dev/null) || true

    [[ -n "$status" ]] || status="000"

    printf '%s' "$status"
}

# ---------------- Main ----------------

log "${CYAN}"
log "=============================================="
log "       SUBDOMAIN DNS & TAKEOVER AUDITOR"
log "=============================================="
log "${NC}"

log "Input: $INPUT_FILE"
log "CSV:   $CSV_FILE"
echo

write_csv \
    "Subdomain" \
    "CNAME Chain" \
    "DNS Status" \
    "HTTP Status" \
    "HTTPS Status" \
    "Fingerprint" \
    "Classification" > "$CSV_FILE"

while IFS= read -r subdomain || [[ -n "$subdomain" ]]; do

    # Remove Windows carriage returns.
    subdomain="${subdomain//$'\r'/}"

    # Ignore empty lines and comments.
    [[ -z "$subdomain" || "$subdomain" =~ ^[[:space:]]*# ]] && continue

    subdomain=$(normalize_domain "$subdomain")

    [[ -z "$subdomain" ]] && continue

    if ! valid_domain "$subdomain"; then
        log "${YELLOW}[SKIP] Invalid hostname: $subdomain${NC}"
        continue
    fi

    # Remove duplicates.
    [[ -n "${SEEN[$subdomain]+x}" ]] && continue
    SEEN["$subdomain"]=1

    ((TOTAL += 1))

    log "${BLUE}[*] Checking: $subdomain${NC}"

    # Check CNAME.
    result=$(check_cname_chain "$subdomain")

    IFS='|' read -r classification dns_status cname_chain <<< "$result"

    http_status="N/A"
    https_status="N/A"
    fingerprint="N/A"

    # Check HTTP/HTTPS only for CNAME records.
    if [[ "$classification" != "NO_CNAME" ]]; then
        http_status=$(http_check "$subdomain" "http")
        https_status=$(http_check "$subdomain" "https")

        # Fingerprint HTTPS first, then HTTP if necessary.
        if [[ "$https_status" != "000" ]]; then
            fingerprint=$(fingerprint_service "$TMP_DIR/http_body")
        fi

        if [[ "$fingerprint" == "Unknown" && "$http_status" != "000" ]]; then
            fingerprint=$(fingerprint_service "$TMP_DIR/http_body")
        fi
    fi

    case "$classification" in

        DANGLING)
            ((DANGLING += 1))
            log "${RED}[DANGLING] $subdomain -> $cname_chain${NC}"
            ;;

        ACTIVE)
            if [[ "$fingerprint" != "Unknown" ]]; then
                classification="POTENTIAL"
                ((POTENTIAL += 1))
                log "${YELLOW}[POTENTIAL] $subdomain -> $cname_chain ($fingerprint)${NC}"
            else
                ((ACTIVE += 1))
                log "${GREEN}[ACTIVE] $subdomain -> $cname_chain${NC}"
            fi
            ;;

        REVIEW)
            ((REVIEW += 1))
            log "${YELLOW}[REVIEW] $subdomain -> $cname_chain ($dns_status)${NC}"
            ;;

        ERROR)
            ((ERRORS += 1))
            log "${RED}[ERROR] $subdomain ($dns_status)${NC}"
            ;;

        NO_CNAME)
            ((ACTIVE += 1))
            log "${GREEN}[NO CNAME] $subdomain${NC}"
            ;;

    esac

    write_csv \
        "$subdomain" \
        "$cname_chain" \
        "$dns_status" \
        "$http_status" \
        "$https_status" \
        "$fingerprint" \
        "$classification" >> "$CSV_FILE"

done < "$INPUT_FILE"

# ---------------- Summary ----------------

echo
log "${CYAN}=============================================="
log "                 AUDIT SUMMARY"
log "==============================================${NC}"

echo "Total checked:       $TOTAL"
log "${RED}Potential dangling:   $DANGLING${NC}"
log "${YELLOW}Potential services:   $POTENTIAL${NC}"
log "${YELLOW}Needs review:         $REVIEW${NC}"
log "${GREEN}Active / no CNAME:    $ACTIVE${NC}"
log "${RED}Errors:               $ERRORS${NC}"

echo
log "${GREEN}[+] CSV report saved: $CSV_FILE${NC}"
log "${CYAN}[+] Audit completed.${NC}"
