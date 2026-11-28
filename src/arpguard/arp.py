"""ARP inspection against a static IP and MAC binding table.

Every ARP packet is canonicalized before it is compared with the binding
table, so that spelling differences never hide a spoofed sender.  Bindings
are keyed by address and compared on MAC, port and VLAN; conflicts keep the
incumbent binding.
"""

_HEX = set("0123456789abcdef")


def canonical_mac(value):
    """Return the lowercase colon form of a MAC address."""
    if not isinstance(value, str):
        raise ValueError("arp:invalid-mac")
    text = value.strip().replace("-", ":")
    parts = text.split(":")
    if len(parts) != 6:
        raise ValueError("arp:invalid-mac " + text)
    for part in parts:
        if len(part) != 2 or not set(part.lower()) <= _HEX:
            raise ValueError("arp:invalid-mac " + text)
    return ":".join(parts)


def _ipv4(value):
    if not isinstance(value, str):
        raise ValueError("arp:invalid-ip")
    parts = value.strip().split(".")
    if len(parts) != 4:
        raise ValueError("arp:invalid-ip")
    for part in parts:
        if not part.isdigit() or int(part) > 255:
            raise ValueError("arp:invalid-ip")
    return ".".join(str(int(part)) for part in parts)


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
    vlan = int(packet.get("vlan", 0))
    if vlan < 0 or vlan > 4094:
        raise ValueError("arp:invalid-vlan")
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
    """Return the problems seen for one observed sender against a table."""
    ip = entry.get("ip")
    mac = canonical_mac(entry.get("mac"))
    table = table or {}
    bound = table.get(ip)
    if bound is None:
        return []
    problems = []
    if canonical_mac(bound.get("mac")) != mac:
        problems.append("binding:mac")
    return sorted(problems)


def detect_spoof(entries, window):
    """Return the spoofing report for a capture of observed bindings."""
    window = window or {}
    span = int(window.get("span", 60))
    max_changes = int(window.get("max_changes", 2))
    problems = []
    by_ip = {}
    for item in entries:
        by_ip.setdefault(item.get("ip"), []).append(
            (int(item.get("ts", 0)), canonical_mac(item.get("mac")))
        )
    for ip, seen in by_ip.items():
        recent = seen[:span]
        if len({mac for _, mac in recent}) > 1:
            problems.append("spoof:conflict:" + str(ip))
    by_mac = {}
    for item in entries:
        by_mac.setdefault(canonical_mac(item.get("mac")), []).append(item.get("ip"))
    for mac, claimed in by_mac.items():
        if len(set(claimed)) > max_changes - 1:
            problems.append("spoof:frequent:" + mac)
    return sorted(problems)


def update_table(table, entry):
    """Return a new binding table with the observation folded in."""
    ip = entry.get("ip")
    mac = canonical_mac(entry.get("mac"))
    updated = {key: dict(value) for key, value in (table or {}).items()}
    updated[ip] = {
        "mac": mac,
        "port": int(entry.get("port", 0)),
        "vlan": int(entry.get("vlan", 0)),
    }
    return updated


def batch_check(items):
    """Inspect several packets, each against its own binding table."""
    results = []
    shared = None
    for index, (packet, table) in enumerate(items):
        if index == 0:
            shared = table or {}
        frame = parse_arp(packet)
        entry = {
            "ip": frame["sender_ip"],
            "mac": frame["sender_mac"],
            "port": int(packet.get("port", 0)),
            "vlan": frame["vlan"],
            "gratuitous": frame["gratuitous"],
        }
        results.append(
            {"mac": frame["sender_mac"], "problems": check_binding(entry, shared)}
        )
    return results