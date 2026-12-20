# dkimfinder

A fast, parallelized Bash tool for discovering valid DKIM selectors for a given domain.

Built for security professionals, pentesters, and OSINT workflows to quickly enumerate and validate DKIM records at scale.

<p align="center">
  <img src="screenshots/dkimfinder-demo.png" width="800">
</p>

---

## Features

* Scans a list of common DKIM selectors against a target domain
* Parallelized lookups for speed (uses `xargs -P`)
* Automatically detects valid DKIM records (`v=DKIM1`, `p=`, `k=rsa`)
* Handles CNAME-based DKIM configurations
* Clean CLI output with color + ASCII banner
* Saves valid results to file
* Flags weak DKIM configurations (short RSA keys, `t=y` test mode, SHA-1, malformed or revoked keys)
* Checks DMARC (policy, subdomain policy, `pct`, reporting) and SPF (`all` qualifier, 10-lookup limit, broken or non-existent includes)

---

## Requirements

* Bash
* `dig` (DNS utilities)
* `xargs`
* `openssl` (for RSA key length checks)

Install dependencies:

```bash
sudo apt install dnsutils openssl -y
```

---

## Usage

```bash
./dkimfinder.sh example.com
```
```bash
./dkimfinder.sh example.com example2.com example3.com
```
```bash
./dkimfinder.sh example.com,example2.com,example3.com
```
```bash
./dkimfinder.sh -d domains.lst
```

Options:

* `-s FILE` custom selector list (default: `selectors.txt` next to the script)
* `-t N` parallel DNS lookups (default: 20)
* `--dkim-only` skip the DMARC and SPF checks
* `--no-banner` / `--no-color`
---

## Input

The tool expects a file in the same directory named:

```bash
selectors.txt
```

This should contain a list of DKIM selectors (one per line), for example:

```
default
selector1
selector2
google
k1
s1
```

---

## Output

Valid DKIM selectors are printed to the terminal and saved to:

```bash
valid-selectors-domain-com.txt
```

Each domain gets its own output file. If any weaknesses are found they are written to:

```bash
email-findings-domain-com.txt
```

| Severity | Check |
|---|---|
| HIGH | DKIM RSA key under 1024 bits, SPF `+all`, SPF include of a non-existent domain |
| MEDIUM | No DMARC, DMARC `p=none`, invalid or duplicate DMARC, no SPF, SPF `?all` or no `all`, duplicate SPF, SPF over 10 lookups, broken SPF include |
| LOW | DKIM RSA key under 2048 bits, `t=y` test mode, `h=` allows sha1, invalid characters in `p=`, DMARC `sp=none`, DMARC `pct<100` |
| INFO | Revoked DKIM key, missing `p=`, unknown `k=`, DMARC `quarantine`, no DMARC `rua=`, SPF `~all`, SPF `ptr` |

Example terminal output:

```
Domains queued: 1

Valid DKIM selectors for example.com:
-----------------------------------

legacy._domainkey.example.com | t=y; k=rsa; p=MFwwDQYJKoZIhvcNAQEBBQADSwAw...
    [HIGH] Weak DKIM key: 512-bit RSA
    [LOW] DKIM selector in test mode (t=y)

selector1._domainkey.example.com -> selector1-example-com._domainkey.example.onmicrosoft.com | v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEB...
    [LOW] Weak DKIM key: 1024-bit RSA

zendesk1._domainkey.example.com -> zendesk1._domainkey.zendesk.com | v=DKIM1; t=s; n=core; k=rsa; p=MIIBIjANBgkqhkiG9w0B...

Results saved to valid-selectors-example-com.txt

DMARC / SPF for example.com:
-----------------------------------
  DMARC: _dmarc.example.com | v=DMARC1; p=none; rua=mailto:dmarc@example.com
    [MEDIUM] DMARC policy not enforced (p=none)
  SPF:   example.com | v=spf1 include:spf.protection.outlook.com include:_netblocks.mimecast.com include:mail.zendesk.com -all
         DNS lookups: 11/10
    [MEDIUM] SPF exceeds 10 DNS lookups (11)

Findings: 1 HIGH, 2 MEDIUM, 2 LOW
Findings saved to email-findings-example-com.txt
```

`valid-selectors-example-com.txt` holds one line per selector, with the CNAME target when there is one:

```
selector1._domainkey.example.com -> selector1-example-com._domainkey.example.onmicrosoft.com | v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEB...
```

`email-findings-example-com.txt` lists findings by severity, ready for a report:

```
Email security findings for example.com
Generated 2026-12-20 03:57 UTC by dkimfinder v1.3

[HIGH] Weak DKIM key: 512-bit RSA
  Record: legacy._domainkey.example.com
  RSA keys under 1024 bits can be factored cheaply, letting an attacker forge DKIM-signed mail for the domain. RFC 8301 requires at least 1024 bits; 2048 bits is recommended.

[MEDIUM] DMARC policy not enforced (p=none)
  Record: _dmarc.example.com
  p=none only monitors; spoofed mail that fails SPF and DKIM is still delivered. Move to p=quarantine, then p=reject.
...
```

---

## How It Works

For each domain:

1. **Find DKIM selectors.** Every selector in `selectors.txt` is looked up in parallel:

   ```
   selector._domainkey.domain.com
   ```

   * If the name is a CNAME, the target is followed and shown in the output (e.g. `-> selector1-example-com._domainkey.example.onmicrosoft.com`). This shows which provider hosts the key, which matters for who can fix it.
   * The TXT record is rebuilt exactly as published: records split across several strings are joined, and DNS escapes are removed.
   * A record counts as a DKIM key if it has a `v=DKIM1` or `p=` tag.

2. **Check each DKIM key.**

   * Decodes `p=` with `openssl` and measures the RSA key length.
   * Flags test mode (`t=y`), SHA-1 (`h=sha1`), characters that aren't base64 in `p=`, revoked keys (empty `p=`) and unknown key types (`k=`).

3. **Check DMARC** at `_dmarc.domain.com`.

   * If a subdomain has no record, the parent domain's record is used, the same way mail servers do, and its `sp=` subdomain policy applies.
   * Checks the policy (`p=`), the subdomain policy (`sp=`), `pct=`, aggregate reporting (`rua=`), and whether more than one record is published.

4. **Check SPF** on `domain.com`.

   * Finds the `all` qualifier, following `redirect=` if needed.
   * Follows every `include:` and `redirect=` to count DNS lookups against the RFC 7208 limit of 10.
   * Flags includes that have no SPF record or point to domains that don't exist, duplicate records, and the deprecated `ptr` mechanism.

5. **Write results.** Selectors go to `valid-selectors-<domain>.txt` and findings, sorted by severity, go to `email-findings-<domain>.txt`.

Use `--dkim-only` to skip steps 3 and 4.

---

## Performance

* Uses parallel DNS resolution (`xargs -P`)
* Default concurrency: **20 threads**
* When scanning multiple domains, domains are processed sequentially while selector lookups for each domain are performed in parallel. This prevents bulk scans from creating an excessive number of simultaneous DNS queries.
---

## Customization

* Modify `selectors.txt` to expand coverage

---

## ⚠ Disclaimer

This tool is intended for **authorized security testing only**.

## 👤 Author

clayhax

---

Comments, suggestions, and improvements are always welcome. Be sure to follow @0xclayhax on Twitter for the latest updates.
