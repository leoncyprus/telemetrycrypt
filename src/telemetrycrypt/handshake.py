"""Kimlik doğrulamalı anahtar değişimi (X25519 + Ed25519, SIGMA tarzı). TASLAK, DENETLENMEDİ.

Tasarım ve gerekçe: docs/handshake.md. Mümkünse denetlenmiş bir Noise (IK) kütüphanesi tercih edin.

    D -> G  M1 = "TLH1" | dev_len u8 | device_id | eD(32) | nD(16) | ts u64(ms)
    G -> D  M2 = key_id u16 | eG(32) | nG(16) | Sig_G("TLH1-G" | H(M1 | key_id | eG | nG))
    D -> G  M3 = dev_len u8 | device_id | key_id u16 | Sig_D("TLH1-D" | H(M1 | M2))

    shared = X25519(e_priv, peer_e_pub)
    master = HKDF-SHA256(shared, salt = nD | nG, info = "tlm2|" + device_id + "|" + H(M1 | key_id | eG | nG))

Geçici (ephemeral) özel anahtarlar `master` türetilir türetilmez silinir: uzun vadeli anahtarlar
sızsa bile kaydedilmiş oturumlar çözülemez (ileri gizlilik).
"""

from __future__ import annotations

import hashlib
import os
import struct
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import serialization

from .core import Receiver, Sender, TelemetryCryptoError

MAGIC = b"TLH1"
NONCE_LEN = 16
_PUB = serialization.Encoding.Raw, serialization.PublicFormat.Raw


class HandshakeError(TelemetryCryptoError):
    """El sıkışma mesajı geçersiz, sahte, tekrar edilmiş veya süresi geçmiş."""


def _pub_bytes(k: X25519PrivateKey) -> bytes:
    return k.public_key().public_bytes(*_PUB)


def _h(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def _derive(eph: X25519PrivateKey, peer_pub: bytes, n_d: bytes, n_g: bytes, device_id: bytes, th: bytes) -> bytes:
    try:
        shared = eph.exchange(X25519PublicKey.from_public_bytes(peer_pub))
    except ValueError as exc:  # düşük dereceli nokta vb.
        raise HandshakeError("geçersiz geçici anahtar") from exc
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=n_d + n_g, info=b"tlm2|" + device_id + b"|" + th
    ).derive(shared)


def _verify(pub: Ed25519PublicKey, sig: bytes, msg: bytes) -> None:
    try:
        pub.verify(sig, msg)
    except InvalidSignature as exc:
        raise HandshakeError("imza doğrulanamadı") from exc


@dataclass
class Session:
    device_id: bytes
    key_id: int
    master_key: bytes


class Device:
    """Cihaz tarafı. `start()` -> M1, `finish(M2)` -> M3 ve oturum."""

    def __init__(self, device_id: str | bytes, identity: Ed25519PrivateKey, ground_public: Ed25519PublicKey):
        self.device_id = device_id.encode() if isinstance(device_id, str) else bytes(device_id)
        if not 1 <= len(self.device_id) <= 255:
            raise ValueError("device_id 1-255 bayt olmalı")
        self._id_key = identity
        self._ground_pub = ground_public
        self._eph: X25519PrivateKey | None = None
        self._m1 = b""
        self._n_d = b""

    def start(self, now_ms: int | None = None) -> bytes:
        self._eph = X25519PrivateKey.generate()
        self._n_d = os.urandom(NONCE_LEN)
        ts = int(time.time() * 1000) if now_ms is None else now_ms
        self._m1 = MAGIC + bytes([len(self.device_id)]) + self.device_id + _pub_bytes(self._eph) + self._n_d + struct.pack(">Q", ts)
        return self._m1

    def finish(self, m2: bytes) -> tuple[bytes, Session]:
        if self._eph is None:
            raise HandshakeError("önce start() çağrılmalı")
        if len(m2) != 2 + 32 + NONCE_LEN + 64:
            raise HandshakeError("M2 uzunluğu geçersiz")
        key_id = struct.unpack(">H", m2[:2])[0]
        e_g, n_g, sig_g = m2[2:34], m2[34:50], m2[50:]
        th = _h(self._m1, m2[:2], e_g, n_g)
        _verify(self._ground_pub, sig_g, b"TLH1-G" + th)
        master = _derive(self._eph, e_g, self._n_d, n_g, self.device_id, th)
        sig = self._id_key.sign(b"TLH1-D" + _h(self._m1, m2))
        m3 = bytes([len(self.device_id)]) + self.device_id + m2[:2] + sig
        self._eph = None  # ileri gizlilik: geçici özel anahtar silinir
        return m3, Session(self.device_id, key_id, master)

    def sender(self, session: Session) -> Sender:
        return Sender(session.master_key, self.device_id, key_id=session.key_id)


@dataclass
class _Pending:
    key_id: int
    master: bytes
    m1: bytes
    m2: bytes
    created: float


class GroundStation:
    """Yer istasyonu. `handle_m1` -> M2; `handle_m3` -> Session ve `receiver`a anahtar eklenir."""

    def __init__(
        self,
        identity: Ed25519PrivateKey,
        devices: dict[bytes | str, Ed25519PublicKey],
        max_skew_ms: int | None = 30_000,
        pending_ttl_s: float = 10.0,
        max_pending: int = 1024,
        nonce_cache: int = 100_000,
    ):
        self._id_key = identity
        self._devices = {(k.encode() if isinstance(k, str) else bytes(k)): v for k, v in devices.items()}
        self._skew = max_skew_ms  # None: saati olmayan cihazlar için kapalı; nonce önbelleği yine korur
        self._ttl = pending_ttl_s
        self._max_pending = max_pending
        self._nonce_cache_max = nonce_cache
        self._seen: OrderedDict[bytes, None] = OrderedDict()
        self._pending: OrderedDict[tuple[bytes, int], _Pending] = OrderedDict()
        self._next_key_id = 1
        self._lock = threading.Lock()
        self.receiver = Receiver({0: b"\x00" * 32})  # 0 numaralı yer tutucu anahtar kullanılmaz
        self.receiver.remove_key(0)

    def _alloc_key_id(self) -> int:
        for _ in range(0x10000):
            kid = self._next_key_id
            self._next_key_id = self._next_key_id % 0xFFFF + 1
            if not self.receiver.has_key(kid) and all(k[1] != kid for k in self._pending):
                return kid
        raise HandshakeError("boş key_id kalmadı; eski oturumları retire edin")

    def handle_m1(self, m1: bytes, now_ms: int | None = None) -> bytes:
        try:
            if m1[:4] != MAGIC:
                raise HandshakeError("bilinmeyen el sıkışma biçimi")
            dev_len = m1[4]
            end = 5 + dev_len + 32 + NONCE_LEN + 8
            if dev_len == 0 or len(m1) != end:
                raise HandshakeError("M1 uzunluğu geçersiz")
            device_id = m1[5 : 5 + dev_len]
            e_d = m1[5 + dev_len : 37 + dev_len]
            n_d = m1[37 + dev_len : 37 + dev_len + NONCE_LEN]
            (ts,) = struct.unpack(">Q", m1[-8:])
        except (IndexError, struct.error) as exc:
            raise HandshakeError("M1 bozuk") from exc
        if device_id not in self._devices:
            raise HandshakeError("bilinmeyen cihaz")
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if self._skew is not None and abs(now - ts) > self._skew:
            raise HandshakeError("zaman damgası pencere dışında")
        with self._lock:
            cache_key = device_id + n_d
            if cache_key in self._seen:
                raise HandshakeError("tekrar edilmiş M1")
            self._seen[cache_key] = None
            while len(self._seen) > self._nonce_cache_max:
                self._seen.popitem(last=False)
            self._expire()
            if len(self._pending) >= self._max_pending:
                raise HandshakeError("çok fazla bekleyen el sıkışma")
            key_id = self._alloc_key_id()
            eph = X25519PrivateKey.generate()
            n_g = os.urandom(NONCE_LEN)
            e_g = _pub_bytes(eph)
            kid = struct.pack(">H", key_id)
            th = _h(m1, kid, e_g, n_g)
            master = _derive(eph, e_d, n_d, n_g, device_id, th)
            sig = self._id_key.sign(b"TLH1-G" + th)
            m2 = kid + e_g + n_g + sig
            self._pending[(device_id, key_id)] = _Pending(key_id, master, m1, m2, time.monotonic())
        return m2

    def handle_m3(self, m3: bytes) -> Session:
        """M3 = dev_len u8 | device_id | key_id u16 | Sig_D (64 bayt)."""
        try:
            dev_len = m3[0]
            if dev_len == 0 or len(m3) != 1 + dev_len + 2 + 64:
                raise HandshakeError("M3 uzunluğu geçersiz")
            did = m3[1 : 1 + dev_len]
            (key_id,) = struct.unpack(">H", m3[1 + dev_len : 3 + dev_len])
            sig = m3[3 + dev_len :]
        except (IndexError, struct.error) as exc:
            raise HandshakeError("M3 bozuk") from exc
        with self._lock:
            self._expire()
            p = self._pending.pop((did, key_id), None)  # tek kullanımlık: M3 tekrarı reddedilir
        if p is None:
            raise HandshakeError("bekleyen el sıkışma yok (süresi dolmuş veya tekrar)")
        _verify(self._devices[did], sig, b"TLH1-D" + _h(p.m1, p.m2))
        self.receiver.add_key(p.key_id, p.master)
        return Session(did, p.key_id, p.master)

    def retire(self, key_id: int) -> None:
        """Oturum anahtarını bellekten siler (yeniden anahtarlama sonrası eski oturum)."""
        self.receiver.remove_key(key_id)

    def _expire(self) -> None:
        cutoff = time.monotonic() - self._ttl
        for k in [k for k, v in self._pending.items() if v.created < cutoff]:
            del self._pending[k]
