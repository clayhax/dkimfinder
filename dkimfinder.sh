#!/bin/bash

# dkimfinder v1.3 by cl4yh4x

version="1.3"

# Colors
green=$'\033[0;32m'
red=$'\033[0;31m'
yellow=$'\033[0;33m'
cyan=$'\033[0;36m'
bold=$'\033[1m'
nc=$'\033[0m'

# Default to selectors.txt next to the script, so it can be run from anywhere
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
selector_file="$script_dir/selectors.txt"
threads=20
show_banner=true
check_policy=true

print_banner() {
  [[ "$show_banner" == false ]] && return

  # "dkim" (green) and "finder" side by side; single quotes keep the art literal
  local left=(
    '    _ _   _       '
    ' __| | |_(_)_ __  '
    '/ _` | / / | '"'"'  \ '
    '\__,_|_\_\_|_|_|_|'
  )
  local right=(
    '  __ _         _'
    ' / _(_)_ _  __| |___ _ _'
    '|  _| | '"'"' \/ _` / -_) '"'"'_|'
    '|_| |_|_||_\__,_\___|_|'
  )
  local i

  for i in "${!left[@]}"; do
    printf '%s%s%s%s\n' "$green" "${left[$i]}" "$nc" "${right[$i]}"
  done

  printf '\n          %sv%s%s by cl4yh4x\n\n' "$green" "$version" "$nc"
}

usage() {
  print_banner

  echo "Usage:"
  echo "  $0 domain.com"
  echo "  $0 domain1.com domain2.com domain3.com"
  echo "  $0 domain1.com,domain2.com,domain3.com"
  echo "  $0 -d FILE  Read target domains from FILE"
  echo
  echo "Options:"
  echo "  -s FILE      Selector list (default: selectors.txt next to the script)"
  echo "  -t N         Parallel DNS lookups (default: 20)"
  echo "  --dkim-only  Skip the DMARC and SPF checks"
  echo "  --no-banner  Suppress the ASCII banner"
  echo "  --no-color   Disable colored output"
  exit 1
}

# ---------------------------------------------------------------------------
# DNS lookup (runs in parallel workers)
# ---------------------------------------------------------------------------

# Fetch the TXT record for a name and return it as one string per record.
# dig +short prints each record on its own line as one or more quoted
# strings ("abc" "def"); the strings of one record must be joined with
# no separator, and dig's escapes (\" and \\) must be undone.
get_txt() {
  dig +short TXT "$1" 2>/dev/null | while IFS= read -r line; do
    [[ "$line" == \"* ]] || continue        # skip CNAME lines dig prints
    line="${line#\"}"
    line="${line%\"}"
    line="${line//\" \"/}"                  # join multi-string records
    line="${line//\\\"/\"}"                 # \" -> "
    line="${line//\\\\/\\}"                 # \\ -> \
    printf '%s\n' "$line"
  done
}

scan_selector() {
  local selector="$1"
  local fqdn="${selector}._domainkey.${domain}"
  local cname record target

  cname=$(dig +short CNAME "$fqdn" 2>/dev/null | head -n1)
  target="${cname:-$fqdn}"

  # Pick the first TXT record that looks like a DKIM key
  record=$(get_txt "$target" | grep -E -m1 '(^|;)[[:space:]]*(v=DKIM1|p=)')
  [[ -z "$record" ]] && return

  # One file per hit; fields split by \x1f (not whitespace, so an empty CNAME survives)
  printf '%s\x1f%s\x1f%s\n' "$fqdn" "${cname%.}" "$record" > "$temp_dir/$selector.dkim"
}

export -f scan_selector get_txt

# ---------------------------------------------------------------------------
# Record analysis
# ---------------------------------------------------------------------------

# Return the value of a DKIM tag (e.g. "p") from a record, whitespace removed
get_tag() {
  local record="$1" tag="$2" part name
  local IFS=';'
  for part in $record; do
    name="${part%%=*}"
    name="${name//[[:space:]]/}"
    if [[ "$name" == "$tag" && "$part" == *=* ]]; then
      part="${part#*=}"
      printf '%s' "${part//[[:space:]]/}"
      return 0
    fi
  done
  return 1
}

# Print the RSA modulus size in bits for a base64 public key, or nothing
rsa_bits() {
  local der bits
  command -v openssl >/dev/null 2>&1 || return 1
  der=$(mktemp)
  printf '%s' "$1" | base64 -d > "$der" 2>/dev/null
  # Most providers publish SubjectPublicKeyInfo; some publish raw PKCS#1
  bits=$(openssl pkey -pubin -inform DER -in "$der" -noout -text 2>/dev/null |
         grep -oE '[0-9]+ bit' | head -n1)
  [[ -z "$bits" ]] && bits=$(openssl rsa -RSAPublicKey_in -inform DER -in "$der" \
         -noout -text 2>/dev/null | grep -oE '[0-9]+ bit' | head -n1)
  rm -f "$der"
  [[ -n "$bits" ]] && printf '%s' "${bits% bit}"
}

# Record a finding: severity, record name, title, detail.
# Terminal lines are held until print_findings so they can be sorted.
add_finding() {
  local sev="$1" color rank
  case "$sev" in
    HIGH)   color="$red";    rank=1 ;;
    MEDIUM) color="$yellow"; rank=2 ;;
    LOW)    color="$cyan";   rank=3 ;;
    *)      color="";        rank=4 ;;
  esac
  printf '%s\t    %s[%s]%s %s\n' "$rank" "$color" "$sev" "$nc" "$3" >> "$temp_dir/pending"
  printf '%s\t%s\t%s\t%s\n' "$sev" "$2" "$3" "$4" >> "$findings_tmp"
}

# Print the held findings for the current record, most severe first
# (stable sort, so equal severities keep the order the checks ran in)
print_findings() {
  [[ -s "$temp_dir/pending" ]] || return
  sort -s -t$'\t' -k1,1n "$temp_dir/pending" | cut -f2-
  rm -f "$temp_dir/pending"
}

analyze_record() {
  local fqdn="$1" record="$2"
  local k p t h v bits clean

  v=$(get_tag "$record" v)
  k=$(get_tag "$record" k) || k="rsa"     # k= defaults to rsa (RFC 6376 3.6.1)
  t=$(get_tag "$record" t)
  h=$(get_tag "$record" h)
  p=$(get_tag "$record" p)

  if ! get_tag "$record" p >/dev/null; then
    add_finding INFO "$fqdn" "Malformed DKIM record: no p= tag" \
      "The record has no public key tag, so receivers cannot verify signatures for this selector."
    return
  fi

  if [[ -z "$p" ]]; then
    add_finding INFO "$fqdn" "Revoked DKIM key (empty p=)" \
      "The selector is published with an empty key, which means it has been revoked."
    return
  fi

  # Characters outside the base64 alphabet mean the record was published wrong
  clean="${p//[^A-Za-z0-9+\/=]/}"
  if [[ "$clean" != "$p" ]]; then
    add_finding LOW "$fqdn" "Malformed DKIM key (invalid characters in p=)" \
      "The p= value contains characters outside base64 (e.g. a stray quote or backslash). Strict verifiers will reject it and DKIM will fail for this selector."
  fi

  if [[ -n "$v" && "$v" != "DKIM1" ]]; then
    add_finding INFO "$fqdn" "Unexpected DKIM version (v=$v)" \
      "RFC 6376 requires v=DKIM1 when the v= tag is present."
  fi

  case "${k,,}" in
    rsa)
      bits=$(rsa_bits "$clean")
      if [[ -z "$bits" ]]; then
        add_finding INFO "$fqdn" "RSA key could not be parsed" \
          "The public key could not be decoded, so its length is unknown."
      elif (( bits < 1024 )); then
        add_finding HIGH "$fqdn" "Weak DKIM key: ${bits}-bit RSA" \
          "RSA keys under 1024 bits can be factored cheaply, letting an attacker forge DKIM-signed mail for the domain. RFC 8301 requires at least 1024 bits; 2048 bits is recommended."
      elif (( bits < 2048 )); then
        add_finding LOW "$fqdn" "Weak DKIM key: ${bits}-bit RSA" \
          "Keys under 2048 bits are below current guidance (RFC 8301, M3AAWG). Not practically factorable today, but rotate to a 2048-bit key."
      fi
      ;;
    ed25519)
      ;;
    *)
      add_finding INFO "$fqdn" "Unknown key type (k=$k)" \
        "Receivers will not recognise this key type and will ignore signatures made with it."
      ;;
  esac

  # t= is a colon-separated list of flags
  if [[ ":${t}:" == *":y:"* ]]; then
    add_finding LOW "$fqdn" "DKIM selector in test mode (t=y)" \
      "Test mode tells receivers to treat failed signatures as unsigned, so DKIM gives no protection for this selector. Remove t=y once deployment is verified."
  fi

  if [[ -n "$h" && ":${h,,}:" == *":sha1:"* ]]; then
    add_finding LOW "$fqdn" "DKIM selector allows SHA-1 (h=$h)" \
      "RFC 8301 deprecates rsa-sha1; restrict h= to sha256."
  fi
}

# helper
valid_domain() {
  local d="$1"

  # Reject empty values and anything that looks like an option
  [[ -n "$d" ]] || return 1
  [[ "$d" != -* ]] || return 1

  # Basic hostname/domain validation
  [[ "$d" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]]
}

# ---------------------------------------------------------------------------
# DMARC
# ---------------------------------------------------------------------------

check_dmarc() {
  local d="$domain" name records count record p sp pct rua inherited="" effective

  # Look at _dmarc.<domain>; if absent, walk up to parent domains the way
  # receivers do, so a subdomain inherits its organizational domain's policy
  while :; do
    name="_dmarc.$d"
    records=$(get_txt "$name" | grep -iE '^v=DMARC1[[:space:]]*(;|$)')
    [[ -n "$records" ]] && break
    [[ "$d" == *.*.* ]] || break
    d="${d#*.}"
    inherited="$d"
  done

  if [[ -z "$records" ]]; then
    printf '  DMARC: %bnone%b\n' "$red" "$nc"
    add_finding MEDIUM "_dmarc.$domain" "No DMARC record" \
      "Without DMARC, receivers apply no policy to mail that fails SPF and DKIM, so the domain can be spoofed in the From: header. Publish a DMARC record and move to p=reject."
    return
  fi

  count=$(printf '%s\n' "$records" | wc -l)
  record=$(printf '%s\n' "$records" | head -n1)
  printf '  DMARC: %s' "$name"
  [[ -n "$inherited" ]] && printf ' (inherited)'
  printf ' | %s\n' "$record"

  if (( count > 1 )); then
    add_finding MEDIUM "$name" "Multiple DMARC records ($count)" \
      "RFC 7489 says receivers must ignore DMARC when more than one record is published, so no policy is applied. Keep a single record."
    return
  fi

  p=$(get_tag "$record" p);     p="${p,,}"
  sp=$(get_tag "$record" sp);   sp="${sp,,}"
  pct=$(get_tag "$record" pct)
  rua=$(get_tag "$record" rua)

  case "$p" in
    none|quarantine|reject) ;;
    *)
      add_finding MEDIUM "$name" "Invalid DMARC policy (p=${p:-missing})" \
        "The p= tag is missing or not none/quarantine/reject, so receivers may ignore the record entirely."
      return
      ;;
  esac

  # A subdomain that inherits the policy gets sp= (which defaults to p=)
  effective="$p"
  if [[ -n "$inherited" ]]; then
    effective="${sp:-$p}"
  fi

  case "$effective" in
    none)
      add_finding MEDIUM "$name" "DMARC policy not enforced (p=none${inherited:+, inherited from $inherited})" \
        "p=none only monitors; spoofed mail that fails SPF and DKIM is still delivered. Move to p=quarantine, then p=reject."
      ;;
    quarantine)
      add_finding INFO "$name" "DMARC policy is quarantine, not reject" \
        "Spoofed mail is sent to spam rather than rejected. p=reject is the strongest setting."
      ;;
  esac

  if [[ -z "$inherited" && "$p" != "none" && "$sp" == "none" ]]; then
    add_finding LOW "$name" "DMARC not enforced on subdomains (sp=none)" \
      "The domain is protected but its subdomains are not, so mail can be spoofed from any subdomain (e.g. billing.$domain)."
  fi

  if [[ -n "$pct" && "$pct" =~ ^[0-9]+$ && "$pct" -lt 100 && "$effective" != "none" ]]; then
    add_finding LOW "$name" "DMARC policy applied to only ${pct}% of mail (pct=$pct)" \
      "The policy is applied to a sample of failing mail; the rest is treated as p=none (or one step weaker). Set pct=100."
  fi

  if [[ -z "$rua" ]]; then
    add_finding INFO "$name" "No DMARC aggregate reporting (rua=)" \
      "Without rua= the domain owner gets no reports of who is sending mail as the domain, so spoofing goes unnoticed."
  fi
}

# ---------------------------------------------------------------------------
# SPF
# ---------------------------------------------------------------------------

# Walk an SPF record and its includes, counting DNS-querying terms
# (include, a, mx, ptr, exists, redirect). RFC 7208 4.6.4 caps these at 10.
spf_walk() {
  local d="$1" depth="$2" records record term mech target
  (( depth > 10 )) && return
  spf_seen["$d"]=1

  records=$(get_txt "$d" | grep -iE '^v=spf1([[:space:]]|$)')
  if [[ -z "$records" ]]; then
    if dig +noall +comments TXT "$d" 2>/dev/null | grep -q 'status: NXDOMAIN'; then
      spf_broken+=("$d (domain does not exist)")
      spf_nxdomain=true
    else
      spf_broken+=("$d (no SPF record)")
    fi
    return
  fi
  if (( $(printf '%s\n' "$records" | wc -l) > 1 )); then
    spf_broken+=("$d (multiple SPF records)")
  fi
  record=$(printf '%s\n' "$records" | head -n1)

  for term in $record; do
    term="${term#[-+~?]}"
    mech="${term,,}"
    target=""
    case "$mech" in
      include:*)  target="${term#*:}" ;;
      redirect=*) target="${term#*=}" ;;
      a|a:*|a/*|mx|mx:*|mx/*|exists:*) ;;
      ptr|ptr:*)  spf_ptr=true ;;
      *) continue ;;
    esac
    (( spf_lookups++ ))
    # Recurse into includes, skipping macros (%{...}) and loops
    if [[ -n "$target" && "$target" != *%* && -z "${spf_seen[${target,,}]:-}" ]]; then
      spf_walk "${target,,}" $((depth + 1))
    fi
  done
}

# Print the qualifier of the record's "all", following redirect= if needed
spf_all_qualifier() {
  local d="$1" hops=0 record term redirect
  while (( hops++ < 5 )); do
    record=$(get_txt "$d" | grep -iE -m1 '^v=spf1([[:space:]]|$)')
    [[ -z "$record" ]] && return
    redirect=""
    for term in $record; do
      case "${term,,}" in
        all|+all)  printf '+'; return ;;
        -all)      printf '-'; return ;;
        "~all")    printf '~'; return ;;
        "?all")    printf '?'; return ;;
        redirect=*) redirect="${term#*=}" ;;
      esac
    done
    [[ -z "$redirect" ]] && return
    d="$redirect"
  done
}

check_spf() {
  local records count record qual
  declare -gA spf_seen=()
  spf_broken=()
  spf_lookups=0
  spf_ptr=false
  spf_nxdomain=false

  records=$(get_txt "$domain" | grep -iE '^v=spf1([[:space:]]|$)')

  if [[ -z "$records" ]]; then
    printf '  SPF:   %bnone%b\n' "$red" "$nc"
    add_finding MEDIUM "$domain" "No SPF record" \
      "Receivers cannot tell which servers may send for the domain. Publish SPF; a domain that sends no mail should publish \"v=spf1 -all\"."
    return
  fi

  count=$(printf '%s\n' "$records" | wc -l)
  record=$(printf '%s\n' "$records" | head -n1)
  printf '  SPF:   %s | %s\n' "$domain" "$record"

  if (( count > 1 )); then
    add_finding MEDIUM "$domain" "Multiple SPF records ($count)" \
      "RFC 7208 treats more than one SPF record as a permanent error, so SPF fails for all mail from the domain. Merge them into one record."
    return
  fi

  qual=$(spf_all_qualifier "$domain")
  case "$qual" in
    +)
      add_finding HIGH "$domain" "SPF allows any sender (+all)" \
        "+all authorises every server on the internet to send as the domain, so SPF passes for spoofed mail. Use -all."
      ;;
    \?)
      add_finding MEDIUM "$domain" "SPF neutral policy (?all)" \
        "?all gives no verdict for unauthorised senders, so SPF provides no protection. Use -all (or ~all with DMARC enforcement)."
      ;;
    "~")
      add_finding INFO "$domain" "SPF soft fail (~all)" \
        "Unauthorised senders soft-fail rather than fail. This is common and acceptable when DMARC is enforced; on its own it does not block spoofing."
      ;;
    "")
      add_finding MEDIUM "$domain" "SPF record has no all mechanism" \
        "With no all or redirect, unlisted senders get a neutral result, so SPF provides no protection. End the record with -all."
      ;;
  esac

  spf_walk "${domain,,}" 0
  printf '         DNS lookups: %s/10\n' "$spf_lookups"

  if (( spf_lookups > 10 )); then
    add_finding MEDIUM "$domain" "SPF exceeds 10 DNS lookups ($spf_lookups)" \
      "RFC 7208 makes the 11th lookup a permanent error (permerror). Mail matched by earlier terms still passes, but any sender reached after the limit, including spoofed mail that should hit the all mechanism, gets permerror instead of pass or fail, and DMARC must rely on DKIM for it. Flatten or remove includes."
  fi

  if (( ${#spf_broken[@]} > 0 )); then
    local broken detail
    broken=$(IFS=','; printf '%s' "${spf_broken[*]}" | sed 's/,/, /g')
    detail="These include/redirect targets cause a permanent SPF error (permerror) when reached: $broken. Remove them or replace them with the provider's current SPF include."
    if [[ "$spf_nxdomain" == true ]]; then
      detail+=" A target domain that does not exist may be registrable; if an attacker registers it, they can publish SPF that authorises their own servers to send as $domain. Check whether the domain is available."
      add_finding HIGH "$domain" "SPF includes a non-existent domain" "$detail"
    else
      add_finding MEDIUM "$domain" "SPF include/redirect is broken" "$detail"
    fi
  fi

  if [[ "$spf_ptr" == true ]]; then
    add_finding INFO "$domain" "SPF uses the deprecated ptr mechanism" \
      "RFC 7208 says ptr should not be used; it is slow and unreliable. Replace it with ip4/ip6 or include."
  fi
}

# ---------------------------------------------------------------------------
# Scan a single domain
# ---------------------------------------------------------------------------

scan_domain() {
  domain="$1"
  local base="${domain//./-}"
  local output_file="valid-selectors-${base}.txt"
  local findings_file="email-findings-${base}.txt"
  local fqdn cname record selector f
  temp_dir=$(mktemp -d -t dkimcheck-XXXXXXXX)
  findings_tmp="$temp_dir/findings"
  : > "$findings_tmp"

  export domain temp_dir

  echo
  printf '%bValid DKIM selectors for %s:%b\n' "$bold" "$domain" "$nc"
  echo "-----------------------------------"

  while read -r selector; do
    [[ -z "$selector" ]] && continue
    [[ "$selector" =~ ^[[:space:]]*# ]] && continue
    echo "$selector"
  done < "$selector_file" |
    xargs -r -P "$threads" -I{} bash -c 'scan_selector "$@"' _ {}

  if ! compgen -G "$temp_dir/*.dkim" > /dev/null; then
    echo -e "\nNo DKIM records found for $domain"
  else
    scan_report_dkim
  fi

  if [[ "$check_policy" == true ]]; then
    echo
    printf '%bDMARC / SPF for %s:%b\n' "$bold" "$domain" "$nc"
    echo "-----------------------------------"
    check_dmarc
    print_findings
    check_spf
    print_findings
  fi

  write_findings
  rm -rf "$temp_dir"
}

# Print DKIM hits, save them, and analyse each record
scan_report_dkim() {
  local fqdn cname record selector f

  : > "$output_file"

  # Print and analyse hits in a stable (sorted) order
  for f in $(printf '%s\n' "$temp_dir"/*.dkim | sort); do
    IFS=$'\x1f' read -r fqdn cname record < "$f"
    selector="${fqdn%%._domainkey.*}"

    printf '\n%b%s%b._domainkey.%s' "$green" "$selector" "$nc" "$domain"
    [[ -n "$cname" ]] && printf ' -> %s' "$cname"
    printf ' | %s\n' "$record"

    # printf, not echo -e: DNS data must never be interpreted as escapes
    if [[ -n "$cname" ]]; then
      printf '%s -> %s | %s\n\n' "$fqdn" "$cname" "$record" >> "$output_file"
    else
      printf '%s | %s\n\n' "$fqdn" "$record" >> "$output_file"
    fi

    analyze_record "$fqdn" "$record"
    print_findings
  done

  echo -e "\nResults saved to $output_file"
}

# Write the sorted findings file and print a one-line summary
write_findings() {
  echo
  if [[ -s "$findings_tmp" ]]; then
    {
      printf 'Email security findings for %s\n' "$domain"
      printf '%s\n\n' "Generated $(date -u '+%Y-%m-%d %H:%M UTC') by dkimfinder v$version"
      # Sort HIGH > MEDIUM > LOW > INFO
      awk -F'\t' 'BEGIN{o["HIGH"]=1;o["MEDIUM"]=2;o["LOW"]=3;o["INFO"]=4}
                  {print o[$1] "\t" $0}' "$findings_tmp" | sort -t$'\t' -k1,1n -k3,3 |
        while IFS=$'\t' read -r _ sev fqdn title detail; do
          printf '[%s] %s\n  Record: %s\n  %s\n\n' "$sev" "$title" "$fqdn" "$detail"
        done
    } > "$findings_file"

    printf '%bFindings:%b ' "$bold" "$nc"
    # Counts in severity order, e.g. "1 HIGH, 2 MEDIUM, 2 LOW"
    awk -F'\t' '{n[$1]++} END {
      split("HIGH MEDIUM LOW INFO", order, " ")
      for (i = 1; i <= 4; i++) if (n[order[i]]) {
        printf "%s%d %s", (out++ ? ", " : ""), n[order[i]], order[i]
      }
      print ""
    }' "$findings_tmp"
    echo "Findings saved to $findings_file"
  else
    echo "No weaknesses found."
  fi
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

args=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dkim-only)
      check_policy=false
      ;;
    --no-banner)
      show_banner=false
      ;;
    --no-color)
      green="" red="" yellow="" cyan="" bold="" nc=""
      ;;
    -s)
      [[ -n "${2:-}" ]] || { echo "Error: -s requires a selector file."; exit 1; }
      selector_file="$2"
      shift
      ;;
    -t)
      [[ "${2:-}" =~ ^[1-9][0-9]*$ ]] || { echo "Error: -t requires a positive number."; exit 1; }
      threads="$2"
      shift
      ;;
    *)
      args+=("$1")
      ;;
  esac
  shift
done

# Plain output when not writing to a terminal (e.g. piping to tee or a file)
[[ -t 1 ]] || { green="" red="" yellow="" cyan="" bold="" nc=""; }

export green nc

set -- "${args[@]}"

case "${1:-}" in
  -h|--help)
    usage
    ;;
esac

# Check dependencies
if ! command -v dig >/dev/null 2>&1; then
  echo "Error: dig is required but was not found."
  echo "Install it with: sudo apt install dnsutils"
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "Warning: openssl not found; RSA key lengths will not be checked." >&2
fi

# Check selector file
if [[ ! -f "$selector_file" ]]; then
  echo "Error: $selector_file not found."
  exit 1
fi

# No arguments
if [[ $# -eq 0 ]]; then
  usage
fi

domains=()

# Domain list mode
if [[ "$1" == "-d" ]]; then

  if [[ -z "${2:-}" ]]; then
    echo "Error: -d requires a domain list."
    echo
    usage
  fi

  domain_file="$2"

  if [[ ! -f "$domain_file" ]]; then
    echo "Error: Domain file '$domain_file' not found."
    exit 1
  fi

  while IFS= read -r line || [[ -n "$line" ]]; do
    # Remove comments
    line="${line%%#*}"

    # Support comma-separated entries inside the file too
    line="${line//,/ }"

    for entry in $line; do
      [[ -n "$entry" ]] && domains+=("$entry")
    done
  done < "$domain_file"

else

  # Positional domain arguments
  # Supports either spaces or commas
  for arg in "$@"; do
    IFS=',' read -ra entries <<< "$arg"

    for entry in "${entries[@]}"; do
      entry="${entry#"${entry%%[![:space:]]*}"}"
      entry="${entry%"${entry##*[![:space:]]}"}"

      [[ -n "$entry" ]] && domains+=("$entry")
    done
  done

fi

if [[ ${#domains[@]} -eq 0 ]]; then
  echo "Error: No domains supplied."
  exit 1
fi

# Validate all domains before beginning scan
for domain in "${domains[@]}"; do
  if ! valid_domain "$domain"; then
    echo "Error: Invalid domain: $domain" >&2
    echo "Use -h or --help for usage." >&2
    exit 1
  fi
done

print_banner

echo "Domains queued: ${#domains[@]}"

for domain in "${domains[@]}"; do
  scan_domain "$domain"
done
