import pytest

from telemetrycrypt import (
    InvalidPacket,
    Receiver,
    ReplayDetected,
    Sender,
    UnknownKey,
    generate_master_key,
)


@pytest.fixture
def key():
    return generate_master_key()


def test_roundtrip(key):
    s, r = Sender(key, "dev-1"), Receiver({1: key})
    out = r.decrypt(s.encrypt(b'{"temp": 21.5}'))
    assert out.plaintext == b'{"temp": 21.5}'
    assert out.device_id == b"dev-1" and out.seq == 0


def test_tamper_every_byte_rejected(key):
    s = Sender(key, "dev-1")
    pkt = s.encrypt(b"hello")
    for i in range(len(pkt)):
        bad = bytearray(pkt)
        bad[i] ^= 0x01
        with pytest.raises((InvalidPacket, UnknownKey, ReplayDetected)):
            Receiver({1: key}).decrypt(bytes(bad))


def test_replay_rejected(key):
    s, r = Sender(key, "dev-1"), Receiver({1: key})
    pkt = s.encrypt(b"a")
    r.decrypt(pkt)
    with pytest.raises(ReplayDetected):
        r.decrypt(pkt)


def test_out_of_order_within_window_ok(key):
    s, r = Sender(key, "dev-1"), Receiver({1: key})
    pkts = [s.encrypt(bytes([i])) for i in range(5)]
    for i in (4, 2, 0, 3, 1):
        assert r.decrypt(pkts[i]).plaintext == bytes([i])
    for p in pkts:
        with pytest.raises(ReplayDetected):
            r.decrypt(p)


def test_too_old_rejected(key):
    s, r = Sender(key, "dev-1"), Receiver({1: key})
    first = s.encrypt(b"x")
    for _ in range(70):
        r.decrypt(s.encrypt(b"y"))
    with pytest.raises(ReplayDetected):
        r.decrypt(first)


def test_wrong_key(key):
    s = Sender(key, "dev-1")
    with pytest.raises(InvalidPacket):
        Receiver({1: generate_master_key()}).decrypt(s.encrypt(b"a"))


def test_unknown_key_id(key):
    s = Sender(key, "dev-1", key_id=7)
    with pytest.raises(UnknownKey):
        Receiver({1: key}).decrypt(s.encrypt(b"a"))


def test_key_rotation(key):
    new = generate_master_key()
    r = Receiver({1: key, 2: new})
    assert r.decrypt(Sender(key, "d", key_id=1).encrypt(b"old")).plaintext == b"old"
    assert r.decrypt(Sender(new, "d", key_id=2).encrypt(b"new")).plaintext == b"new"


def test_associated_data_bound(key):
    s, r = Sender(key, "dev-1"), Receiver({1: key})
    pkt = s.encrypt(b"a", associated_data=b"topic/a")
    with pytest.raises(InvalidPacket):
        r.decrypt(pkt, associated_data=b"topic/b")
    assert r.decrypt(pkt, associated_data=b"topic/a").plaintext == b"a"


def test_devices_isolated(key):
    """Bir cihazın paketi başka cihaz kimliğiyle çözülemez/taklit edilemez."""
    s = Sender(key, "dev-1")
    pkt = bytearray(s.encrypt(b"a"))
    pkt[7:12] = b"dev-2"  # device_id alanını değiştir
    with pytest.raises(InvalidPacket):
        Receiver({1: key}).decrypt(bytes(pkt))


def test_forged_packet_does_not_poison_window(key):
    s, r = Sender(key, "dev-1"), Receiver({1: key})
    good = s.encrypt(b"ok")
    bad = bytearray(s.encrypt(b"next"))
    bad[-1] ^= 1
    with pytest.raises(InvalidPacket):
        r.decrypt(bytes(bad))
    assert r.decrypt(good).plaintext == b"ok"


def test_unique_ciphertexts_and_sessions(key):
    a, b = Sender(key, "dev-1"), Sender(key, "dev-1")
    assert a.encrypt(b"same") != a.encrypt(b"same")
    assert a.encrypt(b"same") != b.encrypt(b"same")
    r = Receiver({1: key})
    r.decrypt(a.encrypt(b"1"))
    r.decrypt(b.encrypt(b"1"))  # yeni oturum, sayaç sıfırdan başlar ama kabul edilir


@pytest.mark.parametrize("junk", [b"", b"TLM1", b"XXXX" + b"\x00" * 60, b"\x00" * 64])
def test_garbage(key, junk):
    with pytest.raises(InvalidPacket):
        Receiver({1: key}).decrypt(junk)


def test_short_master_key():
    with pytest.raises(ValueError):
        Sender(b"short", "d")
