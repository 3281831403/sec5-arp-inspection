"""Public smoke tests for ARP binding inspection."""

from __future__ import annotations

from arpguard import batch_check, check_binding, parse_arp, update_table

TABLE = {"10.0.0.5": {"mac": "aa:bb:cc:00:11:22", "port": 1, "vlan": 10}}


def _packet(**overrides):
    packet = {
        "op": 1,
        "sha": "AA:BB:CC:00:11:22",
        "spa": "10.0.0.5",
        "tha": "00:00:00:00:00:00",
        "tpa": "10.0.0.1",
        "vlan": 10,
        "port": 1,
    }
    packet.update(overrides)
    return packet


def test_sender_mac_is_canonicalized() -> None:
    frame = parse_arp(_packet(sha="AA-BB-CC-00-11-22"))
    assert frame["sender_mac"] == "aa:bb:cc:00:11:22"


def test_address_without_a_binding_is_reported() -> None:
    entry = {
        "ip": "10.0.0.9",
        "mac": "aa:bb:cc:00:11:22",
        "port": 1,
        "vlan": 10,
    }
    assert check_binding(entry, {}) == ["binding:missing"]


def test_port_mismatch_is_reported() -> None:
    entry = {
        "ip": "10.0.0.5",
        "mac": "aa:bb:cc:00:11:22",
        "port": 2,
        "vlan": 10,
    }
    assert check_binding(entry, TABLE) == ["binding:port"]


def test_conflict_keeps_the_incumbent_binding() -> None:
    entry = {
        "ip": "10.0.0.5",
        "mac": "aa:bb:cc:00:11:99",
        "port": 1,
        "vlan": 10,
    }
    updated = update_table(TABLE, entry)
    assert updated["10.0.0.5"]["mac"] == "aa:bb:cc:00:11:22"


def test_batch_items_use_their_own_table() -> None:
    items = [(_packet(), TABLE), (_packet(), {})]
    assert batch_check(items) == [
        {"mac": "aa:bb:cc:00:11:22", "problems": []},
        {"mac": "aa:bb:cc:00:11:22", "problems": ["binding:missing"]},
    ]