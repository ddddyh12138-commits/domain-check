# domain-check

A tiny command-line tool that checks whether a domain name is **likely
available**, using nothing but the Python standard library.

## What it does

For each domain it queries DNS for `A`, `AAAA`, `MX` and `NS` records
with a minimal built-in UDP DNS client (no third-party packages, no
`dig`/`nslookup` needed):

- If the name resolves to any records — or even exists in DNS without
  records of those types — it is almost certainly registered:
  `likely registered`.
- If every query comes back `NXDOMAIN`, the name is probably free:
  `likely available`.
- If DNS cannot be reached or gives no conclusive answer, it reports
  `unknown` instead of guessing.

## Usage

```bash
python3 domain_check.py example.com
python3 domain_check.py example.com another.org
python3 domain_check.py myname --tlds com net org io
python3 domain_check.py --file domains.txt
python3 domain_check.py example.com --server 8.8.8.8 --timeout 5
```

Each domain gets one line of output:

```
google.com                               -> likely registered (A, AAAA, MX, NS)
xkqzjwvmqplz12345.com                   -> likely available (NXDOMAIN)
```

A bare name without a dot (e.g. `myname`) is expanded across the given
TLDs (default: `com net org io`). A file passed with `--file` is read one
domain per line; lines starting with `#` are ignored.

Exit code is `0` when every check completed, `1` if any domain was
`unknown` or the input was invalid.

## Limitations — read this before buying anything

This tool is a **DNS-based heuristic, not a registrar lookup**:

- A domain can be registered yet have **no DNS records at all**. Such a
  name may show up as `likely available` here while actually being taken.
- A domain with wildcard DNS can show up as `likely registered` even
  though only the wildcard exists.
- DNS answers can be cached, blocked, or filtered by your network.

**Always confirm with a registrar before trying to buy a domain.**
`likely available` here means "nothing in DNS says otherwise", nothing more.

## Requirements

- Python 3.8+
- No dependencies (standard library only)
- Outbound UDP port 53 to a public DNS server (default `8.8.8.8`,
  `1.1.1.1`). If raw UDP DNS is blocked, the tool falls back to
  DNS-over-HTTPS (`dns.google`), and finally to the system resolver —
  with a wildcard check, so a captive resolver that answers for any
  name cannot produce false "registered" results.

## License

MIT — see [LICENSE](LICENSE).
