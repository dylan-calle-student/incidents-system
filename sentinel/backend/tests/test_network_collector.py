"""Tests for live port scan detection and internet background-noise separation."""

import socket
import struct
import asyncio
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.models import Base, Incident
from app.collectors import network_collector
from app.engine.noise_collector import collect_internet_noise


def _make_test_db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine)()


def _build_ipv4_tcp_packet(src_ip: str, dst_ip: str, dst_port: int, tcp_flags: int) -> bytes:
    """Builds a minimal IPv4 + TCP packet for parser unit tests."""
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,  # Version 4, IHL 5 (20 bytes)
        0,
        40,
        12345,
        0,
        64,
        6,  # TCP
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        54321,
        dst_port,
        1,
        0,
        0x50,  # Data offset 5 (20 bytes)
        tcp_flags,
        65535,
        0,
        0,
    )
    return ip_header + tcp_header


def _reset_collector_state():
    network_collector._probed_ports.clear()
    network_collector._probed_scan_types.clear()
    network_collector._recent_alert_until.clear()
    network_collector._background_noise_probes.clear()


def test_parse_sll_and_sll2_filters_outgoing_and_detects_syn():
    ip_pkt = _build_ipv4_tcp_packet("198.51.100.10", "127.0.0.1", 22, 0x02)

    # Linux SLL: pkttype=0 (HOST), proto=0x0800
    sll_host = struct.pack("!HHH8sH", 0, 1, 6, b"\x00" * 8, 0x0800) + ip_pkt
    assert network_collector.parse_link_layer_frame(
        sll_host, network_collector.LINKTYPE_LINUX_SLL, local_ips={"127.0.0.1"}
    ) == ("198.51.100.10", 22, "SYN")

    # Linux SLL: pkttype=4 (OUTGOING) must be ignored
    sll_out = struct.pack("!HHH8sH", 4, 1, 6, b"\x00" * 8, 0x0800) + ip_pkt
    assert network_collector.parse_link_layer_frame(
        sll_out, network_collector.LINKTYPE_LINUX_SLL, local_ips={"127.0.0.1"}
    ) is None

    # Linux SLL2: proto=0x0800, pkttype=0 (HOST)
    sll2_host = struct.pack("!HHIHBB8s", 0x0800, 0, 1, 1, 0, 6, b"\x00" * 8) + ip_pkt
    assert network_collector.parse_link_layer_frame(
        sll2_host, network_collector.LINKTYPE_LINUX_SLL2, local_ips={"127.0.0.1"}
    ) == ("198.51.100.10", 22, "SYN")


def test_parse_fin_null_xmas_and_ignore_syn_ack():
    syn_ack = _build_ipv4_tcp_packet("198.51.100.10", "127.0.0.1", 80, 0x12)
    assert network_collector.parse_ipv4_tcp_probe(syn_ack, local_ips={"127.0.0.1"}) is None

    fin_pkt = _build_ipv4_tcp_packet("198.51.100.10", "127.0.0.1", 80, 0x01)
    assert network_collector.parse_ipv4_tcp_probe(fin_pkt, local_ips={"127.0.0.1"}) == (
        "198.51.100.10", 80, "FIN"
    )

    null_pkt = _build_ipv4_tcp_packet("198.51.100.10", "127.0.0.1", 443, 0x00)
    assert network_collector.parse_ipv4_tcp_probe(null_pkt, local_ips={"127.0.0.1"}) == (
        "198.51.100.10", 443, "NULL"
    )

    xmas_pkt = _build_ipv4_tcp_packet("198.51.100.10", "127.0.0.1", 8080, 0x29)
    assert network_collector.parse_ipv4_tcp_probe(xmas_pkt, local_ips={"127.0.0.1"}) == (
        "198.51.100.10", 8080, "XMAS"
    )


def test_parse_firewall_log_line():
    ufw_line = "Dec  8 12:00:01 vps kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=45.155.205.91 DST=10.0.0.5 PROTO=TCP SPT=51234 DPT=3389 SYN"
    assert network_collector.parse_firewall_log_line(ufw_line) == ("45.155.205.91", 3389)


def test_background_noise_vs_port_scan_promotion(monkeypatch):
    _reset_collector_state()
    db = _make_test_db()

    async def noop_playbooks(incident, session):
        return None

    monkeypatch.setattr(network_collector, "execute_playbooks", noop_playbooks)

    async def run_scenario():
        # 1. Sub-threshold probes (< 5 ports) from a public IP stay in background noise
        for port in (22, 80):
            res = await network_collector.record_port_probe("8.8.4.4", port, db, scan_type="SYN")
            assert res is None

        assert db.query(Incident).count() == 0
        noise_items = network_collector.get_observed_network_noise()
        assert len(noise_items) == 1
        assert noise_items[0]["ip"] == "8.8.4.4"

        # 2. Escalating to >= 5 unique ports promotes it to a PORT_SCAN incident
        for port in (443, 3306, 8080):
            await network_collector.record_port_probe("8.8.4.4", port, db, scan_type="SYN")

        incidents = db.query(Incident).all()
        assert len(incidents) == 1
        assert incidents[0].event_type == "PORT_SCAN"
        assert incidents[0].source_ip == "8.8.4.4"
        assert network_collector.get_observed_network_noise() == []

        # 3. Noise collector excludes active incident IPs
        noise_resp = collect_internet_noise(db, exclude_ips={"8.8.4.4"})
        assert all(node["ip"] != "8.8.4.4" for node in noise_resp["noise_nodes"])

    asyncio.run(run_scenario())
