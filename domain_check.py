#!/usr/bin/env python3
"""domain-check: check whether a domain name is likely available.

Uses a minimal pure-stdlib DNS client (UDP) to query A, AAAA, MX and NS
records for a domain. If the name resolves to anything (or even exists in
DNS without records of those types), it is almost certainly registered.
If every query comes back NXDOMAIN, the name is probably available.
If raw UDP port 53 is blocked, it falls back to DNS-over-HTTPS, and
finally to the system resolver (with a wildcard-resolver check, so a
captive resolver that answers for any name cannot produce false
"registered" results).

This is a DNS-based heuristic ONLY. A domain can be registered yet have
no DNS records at all, so "likely available" is NOT a guarantee -- always
confirm with a registrar before trying to buy a name.

Usage:
    python3 domain_check.py example.com
    python3 domain_check.py example.com another.org
    python3 domain_check.py myname --tlds com net org io
    python3 domain_check.py --file domains.txt

Exit code: 0 if all checks completed, 1 if any domain was "unknown"
(e.g. DNS timeout) or the input was invalid.
"""

import argparse
import json
import random
import re
import socket
import struct
import sys
import urllib.parse
import urllib.request

DEFAULT_SERVERS = ["8.8.8.8", "1.1.1.1"]
DEFAULT_TLDS = ["com", "net", "org", "io"]
QUERY_TYPES = {"A": 1, "AAAA": 28, "MX": 15, "NS": 2}

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def build_query(name, qtype, txid):
    """Build a minimal DNS query packet (header + one question)."""
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD set
    qname = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in name.rstrip(".").split(".")
    ) + b"\x00"
    question = qname + struct.pack(">HH", qtype, 1)  # QCLASS IN
    return header + question


def skip_name(data, offset):
    """Skip a (possibly compressed) domain name in a DNS message."""
    while True:
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:  # compression pointer: 2 bytes
            return offset + 2
        offset += 1 + length


def parse_response(data, txid):
    """Parse a DNS response. Returns (rcode, answer_count).

    Raises ValueError on a malformed packet or mismatched transaction id.
    """
    if len(data) < 12:
        raise ValueError("short response")
    (rid, flags, qdcount, ancount, _ns, _ar) = struct.unpack(">HHHHHH", data[:12])
    if rid != txid:
        raise ValueError("transaction id mismatch")
    rcode = flags & 0x000F
    offset = 12
    for _ in range(qdcount):
        offset = skip_name(data, offset)
        offset += 4  # QTYPE + QCLASS
    for _ in range(ancount):
        offset = skip_name(data, offset)
        _rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10 + rdlen
    return rcode, ancount


def dns_query(name, qtype, server, timeout):
    """Send one DNS query over UDP. Returns (rcode, answer_count)."""
    txid = random.randint(0, 0xFFFF)
    packet = build_query(name, qtype, txid)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, 53))
        data, _addr = sock.recvfrom(2048)
    finally:
        sock.close()
    return parse_response(data, txid)


def resolve_with_system(name):
    """Fallback: use the system resolver (A/AAAA only).

    Returns True if the name resolves, False if it is definitively
    absent, None if the result is inconclusive.
    """
    try:
        socket.getaddrinfo(name, None)
        return True
    except socket.gaierror as exc:
        # EAI_NONAME (-2) means the name is unknown to the resolver.
        if exc.errno == socket.EAI_NONAME:
            return False
        return None
    except OSError:
        return None


DOH_ENDPOINT = "https://dns.google/resolve"


def doh_query(name, qtype_name, timeout):
    """DNS-over-HTTPS query (RFC 8484 JSON API). Returns (rcode, answer_count).

    Used when raw UDP port 53 is blocked. Raises OSError/ValueError on
    transport or response errors.
    """
    url = "{}?{}&{}".format(
        DOH_ENDPOINT,
        urllib.parse.urlencode({"name": name, "type": qtype_name}),
        urllib.parse.urlencode({"cd": "false"}),
    )
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    return payload.get("Status", -1), len(payload.get("Answer", []))


def system_resolver_is_wildcard():
    """Detect captive/wildcard resolvers that answer for any name.

    Probes a random label that cannot exist; if it "resolves", this
    resolver's answers cannot be trusted for availability checks.
    """
    probe = "nx-{}-probe.com".format(random.randint(10**15, 10**16 - 1))
    try:
        socket.getaddrinfo(probe, None)
        return True
    except (socket.gaierror, OSError):
        return False


def check_domain(name, servers, timeout):
    """Check one domain.

    Returns (status, detail) where status is one of:
      "likely registered" | "likely available" | "unknown"
    """
    name = name.rstrip(".").lower()
    if not DOMAIN_RE.match(name) or ".." in name:
        return "unknown", "invalid domain name"

    saw_nxdomain = False
    saw_exists = False
    detail_parts = []
    udp_worked = False

    for qname, qtype in QUERY_TYPES.items():
        answered = False
        for server in servers:
            try:
                rcode, ancount = dns_query(name, qtype, server, timeout)
                udp_worked = True
                answered = True
                break
            except (socket.timeout, OSError, ValueError):
                continue
        if not answered:
            continue  # try next record type; UDP may be blocked entirely
        if rcode == 0:
            saw_exists = True
            if ancount:
                detail_parts.append(qname)
        elif rcode == 3:  # NXDOMAIN
            saw_nxdomain = True

    if saw_exists:
        detail = ", ".join(detail_parts) if detail_parts else "name exists in DNS"
        return "likely registered", detail
    if saw_nxdomain:
        return "likely available", "NXDOMAIN"
    if not udp_worked:
        # Raw UDP DNS is blocked here; try DNS-over-HTTPS next.
        doh_worked = False
        for qname in QUERY_TYPES:
            try:
                rcode, ancount = doh_query(name, qname, timeout)
                doh_worked = True
            except (OSError, ValueError, KeyError):
                continue
            if rcode == 0:
                saw_exists = True
                if ancount:
                    detail_parts.append(qname)
            elif rcode == 3:
                saw_nxdomain = True
        if doh_worked:
            if saw_exists:
                detail = ", ".join(detail_parts) if detail_parts else "name exists in DNS"
                return "likely registered", detail + " (DoH)"
            if saw_nxdomain:
                return "likely available", "NXDOMAIN (DoH)"
        # Last resort: the system resolver, but only if it is not a
        # wildcard/captive resolver (those answer for any name).
        if system_resolver_is_wildcard():
            return "unknown", "local resolver answers for nonexistent names"
        result = resolve_with_system(name)
        if result is True:
            return "likely registered", "resolves (system resolver)"
        if result is False:
            return "likely available", "unknown to system resolver"
        return "unknown", "DNS lookup failed"
    return "unknown", "no conclusive DNS answer"


def expand_tlds(name, tlds):
    """If name has no dot, expand it across the given TLDs."""
    if "." in name.rstrip("."):
        return [name]
    return ["{}.{}".format(name, tld) for tld in tlds]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check whether domain names are likely available (DNS heuristic)."
    )
    parser.add_argument("domains", nargs="*", help="domain names to check")
    parser.add_argument(
        "--tlds", nargs="+", default=DEFAULT_TLDS,
        help="TLDs to try for bare names (default: com net org io)",
    )
    parser.add_argument(
        "--file", metavar="PATH",
        help="read one domain per line from a file (lines starting with # ignored)",
    )
    parser.add_argument(
        "--server", action="append", dest="servers", default=None,
        help="DNS server to query (repeatable; default: 8.8.8.8, 1.1.1.1)",
    )
    parser.add_argument(
        "--timeout", type=float, default=3.0,
        help="seconds to wait per DNS query (default: 3)",
    )
    args = parser.parse_args(argv)

    names = list(args.domains)
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        names.append(line)
        except OSError as exc:
            print("error: cannot read {}: {}".format(args.file, exc), file=sys.stderr)
            return 1
    if not names:
        parser.print_usage(sys.stderr)
        print("error: no domains given", file=sys.stderr)
        return 1

    servers = args.servers or DEFAULT_SERVERS
    targets = []
    for name in names:
        targets.extend(expand_tlds(name, args.tlds))

    had_unknown = False
    for target in targets:
        status, detail = check_domain(target, servers, args.timeout)
        if status == "unknown":
            had_unknown = True
        print("{:<40} -> {} ({})".format(target, status, detail))

    return 1 if had_unknown else 0


if __name__ == "__main__":
    sys.exit(main())
