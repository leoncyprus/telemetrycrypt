import struct

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from telemetrycrypt import Device, GroundStation, HandshakeError, InvalidPacket, ReplayDetected, UnknownKey
from telemetrycrypt.handshake import _pub_bytes


@pytest.fixture
def world():
    g_key = Ed25519PrivateKey.generate()
    d_key = Ed25519PrivateKey.generate()
    gs = GroundStation(g_key, {"drone-1": d_key.public_key()})
    dev = Device("drone-1", d_key, g_key.public_key())
    return g_key, d_key, gs, dev


def run(gs, dev):
    m1 = dev.start()
    m2 = gs.handle_m1(m1)
    m3, ds = dev.finish(m2)
    gsess = gs.handle_m3(m3)
    return m1, m2, m3, ds, gsess


def test_full_handshake_and_telemetry(world):
    _, _, gs, dev = world
    *_, ds, gsess = run(gs, dev)
    assert ds.master_key == gsess.master_key and ds.key_id == gsess.key_id
    tx = dev.sender(ds)
    out = gs.receiver.decrypt(tx.encrypt(b"alt=112"))
    assert out.plaintext == b"alt=112" and out.device_id == b"drone-1"


def test_two_sessions_unrelated_keys_and_ids(world):
    _, _, gs, dev = world
    a = run(gs, dev)[3]
    b = run(gs, dev)[3]
    assert a.master_key != b.master_key and a.key_id != b.key_id


def test_ephemeral_keys_erased(world):
    _, _, gs, dev = world
    run(gs, dev)
    assert dev._eph is None  # ileri gizlilik: geçici özel anahtar tutulmuyor
    assert all(not hasattr(v, "eph") for v in gs._pending.values())


def _holds_x25519_private(obj, depth=0) -> bool:
    if isinstance(obj, X25519PrivateKey):
        return True
    if depth > 4:
        return False
    items = []
    if isinstance(obj, dict):
        items = list(obj.values())
    elif isinstance(obj, (list, tuple, set)):
        items = list(obj)
    elif hasattr(obj, "__dict__"):
        items = list(vars(obj).values())
    elif hasattr(obj, "__slots__"):
        items = [getattr(obj, a, None) for a in obj.__slots__]
    return any(_holds_x25519_private(v, depth + 1) for v in items)


def test_forward_secrecy_no_ephemeral_private_key_retained(world):
    """İleri gizlilik önkoşulu: el sıkışma bitince iki tarafta da geçici özel anahtar kalmaz."""
    _, _, gs, dev = world
    run(gs, dev)
    assert not _holds_x25519_private(dev)
    assert not _holds_x25519_private(gs)


def test_mitm_swaps_ground_ephemeral_key(world):
    _, _, gs, dev = world
    m1 = dev.start()
    m2 = bytearray(gs.handle_m1(m1))
    m2[2:34] = _pub_bytes(X25519PrivateKey.generate())  # araya giren kendi anahtarını koyar
    with pytest.raises(HandshakeError):
        dev.finish(bytes(m2))


def test_mitm_swaps_device_ephemeral_key(world):
    _, _, gs, dev = world
    m1 = bytearray(dev.start())
    m1[5 + 7 : 5 + 7 + 32] = _pub_bytes(X25519PrivateKey.generate())
    m2 = gs.handle_m1(bytes(m1))  # yer istasyonu sahte M1'i imzalar...
    with pytest.raises(HandshakeError):
        dev.finish(m2)  # ...ama cihaz kendi M1'iyle uyuşmayan kaydı reddeder


def test_attacker_without_ground_key_cannot_impersonate_ground(world):
    _, d_key, _, dev = world
    fake = GroundStation(Ed25519PrivateKey.generate(), {"drone-1": d_key.public_key()})
    with pytest.raises(HandshakeError):
        dev.finish(fake.handle_m1(dev.start()))


def test_attacker_without_device_key_cannot_impersonate_device(world):
    g_key, _, gs, _ = world
    rogue = Device("drone-1", Ed25519PrivateKey.generate(), g_key.public_key())
    m1 = rogue.start()
    m3, _ = rogue.finish(gs.handle_m1(m1))
    with pytest.raises(HandshakeError):
        gs.handle_m3(m3)


def test_unknown_device_rejected(world):
    g_key, _, gs, _ = world
    stranger = Device("drone-9", Ed25519PrivateKey.generate(), g_key.public_key())
    with pytest.raises(HandshakeError):
        gs.handle_m1(stranger.start())


def test_replayed_m1_rejected(world):
    _, _, gs, dev = world
    m1 = dev.start()
    gs.handle_m1(m1)
    with pytest.raises(HandshakeError):
        gs.handle_m1(m1)


def test_replayed_m3_rejected(world):
    _, _, gs, dev = world
    _, _, m3, _, _ = run(gs, dev)
    with pytest.raises(HandshakeError):
        gs.handle_m3(m3)


def test_stale_timestamp_rejected(world):
    _, _, gs, dev = world
    with pytest.raises(HandshakeError):
        gs.handle_m1(dev.start(now_ms=1_000))  # 1970'ten kalma


def test_clockless_device_still_protected_by_nonce_cache():
    g, d = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    gs = GroundStation(g, {"x": d.public_key()}, max_skew_ms=None)
    dev = Device("x", d, g.public_key())
    m1 = dev.start(now_ms=0)
    gs.handle_m1(m1)
    with pytest.raises(HandshakeError):
        gs.handle_m1(m1)


@pytest.mark.parametrize("junk", [b"", b"TLH1", b"\x00" * 10, b"TLH1" + b"\x05" + b"\x00" * 20])
def test_garbage_m1(world, junk):
    _, _, gs, _ = world
    with pytest.raises(HandshakeError):
        gs.handle_m1(junk)


@pytest.mark.parametrize("junk", [b"", b"\x01", b"\x05abc"])
def test_garbage_m3(world, junk):
    _, _, gs, _ = world
    with pytest.raises(HandshakeError):
        gs.handle_m3(junk)


def test_truncated_m2(world):
    _, _, gs, dev = world
    m2 = gs.handle_m1(dev.start())
    with pytest.raises(HandshakeError):
        dev.finish(m2[:-1])


def test_retire_old_session_and_rekey(world):
    _, _, gs, dev = world
    *_, ds1, g1 = run(gs, dev)
    tx1 = dev.sender(ds1)
    old_packet = tx1.encrypt(b"old")
    *_, ds2, g2 = run(gs, dev)
    gs.retire(g1.key_id)
    with pytest.raises(UnknownKey):
        gs.receiver.decrypt(old_packet)
    assert gs.receiver.decrypt(dev.sender(ds2).encrypt(b"new")).plaintext == b"new"


def test_old_packet_replay_after_rekey_rejected(world):
    _, _, gs, dev = world
    *_, ds1, _ = run(gs, dev)
    pkt = dev.sender(ds1).encrypt(b"x")
    gs.receiver.decrypt(pkt)
    run(gs, dev)
    with pytest.raises(ReplayDetected):
        gs.receiver.decrypt(pkt)


def test_flood_limit():
    g, d = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    gs = GroundStation(g, {"x": d.public_key()}, max_pending=3)
    dev = Device("x", d, g.public_key())
    for _ in range(3):
        gs.handle_m1(dev.start())
    with pytest.raises(HandshakeError):
        gs.handle_m1(dev.start())


def test_message_sizes(world):
    _, _, gs, dev = world
    m1, m2, m3, *_ = run(gs, dev)
    assert (len(m1), len(m2), len(m3)) == (5 + 7 + 32 + 16 + 8, 114, 1 + 7 + 2 + 64)
