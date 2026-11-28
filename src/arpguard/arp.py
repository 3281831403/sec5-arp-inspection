"""ARP inspection against a static IP and MAC binding table.

Every ARP packet is canonicalized before it is compared with the binding
table, so that spelling differences never hide a spoofed sender.  Bindings
are keyed by address and compared on MAC, port and VLAN; conflicts keep the
incumbent binding.
"""

_HEX = set("0123456789abcdef")


def canonical_mac(value):
    """Return the lowercase colon form of a MAC address.

    Accepts mixed case and either colon or hyphen separators.  Raises
    ``ValueError`` whose message is exactly the stable code
    ``arp:invalid-mac`` (packet data is never echoed) for anything else.
    """
    if not isinstance(value, str):
        raise ValueError("arp:invalid-mac")
    parts = value.strip().replace("-", ":").split(":")
    if len(parts) != 6:
        raise ValueError("arp:invalid-mac")
    for part in parts:
        if len(part) != 2 or not set(part.lower()) <= _HEX:
            raise ValueError("arp:invalid-mac")
    return ":".join(part.lower() for part in parts)


def _ipv4(value):
    """Canonicalize an IPv4 address, stripping leading zeroes."""
    if not isinstance(value, str):
        raise ValueError("arp:invalid-ip")
    parts = value.strip().split(".")
    if len(parts) != 4:
        raise ValueError("arp:invalid-ip")
    octets = []
    for part in parts:
        if not part.isdigit():
            raise ValueError("arp:invalid-ip")
        try:
            octet = int(part)
        except ValueError:
            raise ValueError("arp:invalid-ip")
        if octet > 255:
            raise ValueError("arp:invalid-ip")
        octets.append(str(octet))
    return ".".join(octets)


def _vlan(value):
    """Validate a VLAN id, which must be an integer in 0..4094."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("arp:invalid-vlan")
    if value < 0 or value > 4094:
        raise ValueError("arp:invalid-vlan")
    return value


def parse_arp(packet):
    """Return the normalized form of one ARP packet."""
    if not isinstance(packet, dict):
        raise ValueError("arp:invalid-op")
    op = packet.get("op")
    if op not in (1, 2) or isinstance(op, bool):
        raise ValueError("arp:invalid-op")
    sender_mac = canonical_mac(packet.get("sha"))
    sender_ip = _ipv4(packet.get("spa"))
    target_mac = canonical_mac(packet.get("tha"))
    target_ip = _ipv4(packet.get("tpa"))
    vlan = _vlan(packet.get("vlan", 0))
    gratuitous = op == 1 and (
        sender_ip == target_ip or target_mac == "ff:ff:ff:ff:ff:ff"
    )
    return {
        "op": op,
        "sender_mac": sender_mac,
        "sender_ip": sender_ip,
        "target_mac": target_mac,
        "target_ip": target_ip,
        "vlan": vlan,
        "gratuitous": gratuitous,
    }


def check_binding(entry, table):
    """Return the problems seen for one observed sender against a table.

    The address is the key.  An address absent from the table reports only
    ``binding:missing``; otherwise the canonicalized MACs, ports and VLANs
    are compared and every mismatch is reported.
    """
    ip = entry.get("ip")
    mac = canonical_mac(entry.get("mac"))
    table = table or {}
    bound = table.get(ip)
    if bound is None:
        return ["binding:missing"]
    problems = []
    if canonical_mac(bound.get("mac")) != mac:
        if entry.get("gratuitous"):
            problems.append("binding:gratuitous-conflict")
        else:
            problems.append("binding:mac")
    if int(bound.get("port", 0)) != int(entry.get("port", 0)):
        problems.append("binding:port")
    if int(bound.get("vlan", 0)) != int(entry.get("vlan", 0)):
        problems.append("binding:vlan")
    return sorted(problems)


def detect_spoof(entries, window):
    """Return the spoofing report for a capture of observed bindings.

    Only observations inside the policy window participate: the window ends
    at the newest timestamp and stretches ``span`` seconds backwards, so
    history older than the window can never combine into a conflict.
    """
    window = window or {}
    span = int(window.get("span", 60))
    max_changes = int(window.get("max_changes", 2))

    observations = [
        (
            int(item.get("ts", 0)),
            item.get("ip"),
            canonical_mac(item.get("mac")),
        )
        for item in entries
    ]
    if not observations:
        return []

    cutoff = max(ts for ts, _, _ in observations) - span
    recent = [obs for obs in observations if obs[0] >= cutoff]

    macs_by_ip = {}
    ips_by_mac = {}
    for _, ip, mac in recent:
        macs_by_ip.setdefault(ip, set()).add(mac)
        ips_by_mac.setdefault(mac, set()).add(ip)

    problems = []
    for ip, macs in macs_by_ip.items():
        if len(macs) > 1:
            problems.append("spoof:conflict:" + str(ip))
    for mac, ips in ips_by_mac.items():
        if len(ips) > max_changes:
            problems.append("spoof:frequent:" + mac)
    return sorted(problems)


def update_table(table, entry):
    """Return a new binding table with the observation folded in.

    Unknown addresses are inserted; a same-address/same-MAC observation
    refreshes only port and VLAN; a different MAC is a conflict and the
    incumbent binding is kept untouched.  The input table is never mutated.
    """
    ip = entry.get("ip")
    mac = canonical_mac(entry.get("mac"))
    port = int(entry.get("port", 0))
    vlan = int(entry.get("vlan", 0))

    updated = {key: dict(value) for key, value in (table or {}).items()}
    incumbent = updated.get(ip)
    if incumbent is None:
        updated[ip] = {"mac": mac, "port": port, "vlan": vlan}
    elif canonical_mac(incumbent.get("mac")) == mac:
        incumbent["port"] = port
        incumbent["vlan"] = vlan
    # Different MAC: a conflict.  Keep the incumbent, the newcomer loses.
    return updated


def batch_check(items):
    """Inspect several packets, each against its own binding table."""
    results = []
    for packet, table in items:
        frame = parse_arp(packet)
        entry = {
            "ip": frame["sender_ip"],
            "mac": frame["sender_mac"],
            "port": int(packet.get("port", 0)),
            "vlan": frame["vlan"],
            "gratuitous": frame["gratuitous"],
        }
        results.append(
            {"mac": frame["sender_mac"], "problems": check_binding(entry, table)}
        )
    return results
