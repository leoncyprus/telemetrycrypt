"""Telemetri paketleri için doğrulanmış şifreleme (AES-256-GCM).

Tasarım:
- Ana anahtar (master key) -> cihaz anahtarı -> oturum anahtarı (HKDF-SHA256).
- Her Sender oturumu rastgele 16 baytlık tuz üretir; böylece her oturumun anahtarı
  benzersizdir ve nonce olarak yalnızca sayaç kullanılır (nonce tekrarı imkansız).
- Başlık (cihaz kimliği, anahtar kimliği, tuz, sıra no) AAD olarak doğrulanır.
- Receiver, her (cihaz, oturum) için kayan pencereyle tekrar (replay) saldırısını engeller.
- Anahtar rotasyonu: key_id ile birden fazla ana anahtar tutulur.

Paket formatı:
    MAGIC(4) | key_id u16 | dev_len u8 | device_id | salt(16) | seq u64 | ciphertext+tag(16)
"""

from __future__ import annotations

import struct
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"TLM1"
SALT_LEN = 16
KEY_LEN = 32
MAX_SEQ = 2**64 - 1
MAX_PACKETS_PER_SESSION = 2**32  # GCM güvenlik sınırı çok altında kalır
MAX_PLAINTEXT = 1 << 20  # 1 MiB
_HEADER_FIXED = struct.Struct(">4sHB")  # magic, key_id, dev_len
_TAIL = struct.Struct(">Q")  # seq


class TelemetryCryptoError(Exception):
    """Tüm kütüphane hatalarının tabanı."""


class InvalidPacket(TelemetryCryptoError):
    """Paket bozuk, kurcalanmış veya anahtarla doğrulanamadı."""


class ReplayDetected(TelemetryCryptoError):
    """Aynı veya eski sıra numaralı paket tekrar gönderilmiş."""


class UnknownKey(TelemetryCryptoError):
    """Pakette belirtilen key_id için ana anahtar tanımlı değil."""


class SessionExhausted(TelemetryCryptoError):
    """Oturum paket sınırına ulaştı; yeni Sender oluşturun."""


def _hkdf(key: bytes, info: bytes, salt: bytes | None = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=salt, info=info).derive(key)


def _check_master(master_key: bytes) -> None:
    if not isinstance(master_key, (bytes, bytearray)) or len(master_key) < KEY_LEN:
        raise ValueError("ana anahtar en az 32 bayt olmalı")


def _device_key(master_key: bytes, device_id: bytes) -> bytes:
    return _hkdf(bytes(master_key), b"tlm1-device|" + device_id)


def _session_key(device_key: bytes, salt: bytes) -> bytes:
    return _hkdf(device_key, b"tlm1-session", salt=salt)


def _nonce(seq: int) -> bytes:
    return b"\x00\x00\x00\x00" + struct.pack(">Q", seq)


def _normalize_device_id(device_id: str | bytes) -> bytes:
    raw = device_id.encode("utf-8") if isinstance(device_id, str) else bytes(device_id)
    if not 1 <= len(raw) <= 255:
        raise ValueError("device_id 1-255 bayt olmalı")
    return raw


def generate_master_key() -> bytes:
    """Kriptografik olarak güvenli 32 baytlık ana anahtar üretir."""
    import os

    return os.urandom(KEY_LEN)


@dataclass(frozen=True)
class Decrypted:
    device_id: bytes
    key_id: int
    seq: int
    plaintext: bytes


class Sender:
    """Cihaz tarafı: telemetri paketlerini şifreler.

    Her örnek yeni bir oturumdur. Cihaz yeniden başlarsa yeni Sender oluşturun;
    sayaç kalıcı saklanmak zorunda değildir.
    """

    def __init__(self, master_key: bytes, device_id: str | bytes, key_id: int = 1) -> None:
        import os

        _check_master(master_key)
        if not 0 <= key_id <= 0xFFFF:
            raise ValueError("key_id 0-65535 aralığında olmalı")
        self._device_id = _normalize_device_id(device_id)
        self._key_id = key_id
        self._salt = os.urandom(SALT_LEN)
        self._aead = AESGCM(_session_key(_device_key(master_key, self._device_id), self._salt))
        self._seq = 0
        self._lock = threading.Lock()

    def encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> bytes:
        """Paketi şifreler. `associated_data` şifrelenmez ama doğrulanır (ör. konu adı)."""
        if len(plaintext) > MAX_PLAINTEXT:
            raise ValueError("veri çok büyük")
        with self._lock:
            if self._seq >= MAX_PACKETS_PER_SESSION:
                raise SessionExhausted("oturum doldu, yeni Sender oluşturun")
            seq = self._seq
            self._seq += 1
        header = (
            _HEADER_FIXED.pack(MAGIC, self._key_id, len(self._device_id))
            + self._device_id
            + self._salt
            + _TAIL.pack(seq)
        )
        ct = self._aead.encrypt(_nonce(seq), plaintext, header + associated_data)
        return header + ct


class _Window:
    """64 paketlik kayan pencere ile tekrar tespiti."""

    __slots__ = ("highest", "bitmap")
    SIZE = 64

    def __init__(self) -> None:
        self.highest = -1
        self.bitmap = 0

    def check(self, seq: int) -> bool:
        if seq > self.highest:
            return True
        diff = self.highest - seq
        if diff >= self.SIZE:
            return False
        return not (self.bitmap >> diff) & 1

    def accept(self, seq: int) -> None:
        if seq > self.highest:
            shift = seq - self.highest if self.highest >= 0 else 0
            self.bitmap = ((self.bitmap << shift) | 1) & ((1 << self.SIZE) - 1) if shift < self.SIZE else 1
            self.highest = seq
        else:
            self.bitmap |= 1 << (self.highest - seq)


class Receiver:
    """Sunucu tarafı: paketleri doğrular, çözer ve tekrarları reddeder."""

    def __init__(self, master_keys: Mapping[int, bytes], max_sessions: int = 100_000) -> None:
        if not master_keys:
            raise ValueError("en az bir ana anahtar gerekli")
        for k in master_keys.values():
            _check_master(k)
        self._keys = {int(i): bytes(k) for i, k in master_keys.items()}
        self._sessions: OrderedDict[tuple[bytes, bytes], _Window] = OrderedDict()
        self._max_sessions = max_sessions
        self._lock = threading.Lock()

    def add_key(self, key_id: int, master_key: bytes) -> None:
        """Yeni bir ana anahtar ekler (ör. el sıkışma sonrası oturum anahtarı)."""
        _check_master(master_key)
        with self._lock:
            self._keys[int(key_id)] = bytes(master_key)

    def remove_key(self, key_id: int) -> None:
        """Anahtarı bellekten kaldırır; bu anahtarla gelen paketler artık UnknownKey olur."""
        with self._lock:
            self._keys.pop(int(key_id), None)

    def has_key(self, key_id: int) -> bool:
        with self._lock:
            return int(key_id) in self._keys

    def decrypt(self, packet: bytes, associated_data: bytes = b"") -> Decrypted:
        try:
            magic, key_id, dev_len = _HEADER_FIXED.unpack_from(packet, 0)
        except struct.error as exc:
            raise InvalidPacket("paket çok kısa") from exc
        if magic != MAGIC:
            raise InvalidPacket("bilinmeyen paket biçimi")
        off = _HEADER_FIXED.size
        end = off + dev_len + SALT_LEN + _TAIL.size
        if dev_len == 0 or len(packet) < end + 16:
            raise InvalidPacket("paket çok kısa")
        device_id = packet[off : off + dev_len]
        salt = packet[off + dev_len : off + dev_len + SALT_LEN]
        (seq,) = _TAIL.unpack_from(packet, off + dev_len + SALT_LEN)
        header, ct = packet[:end], packet[end:]

        with self._lock:
            master = self._keys.get(key_id)
        if master is None:
            raise UnknownKey(f"key_id={key_id} tanımlı değil")

        skey = _session_key(_device_key(master, device_id), salt)
        sid = (device_id, salt)
        with self._lock:
            win = self._sessions.get(sid)
            if win is not None and not win.check(seq):
                raise ReplayDetected("tekrar edilen veya çok eski paket")
        try:
            pt = AESGCM(skey).decrypt(_nonce(seq), ct, header + associated_data)
        except InvalidTag as exc:
            raise InvalidPacket("doğrulama başarısız") from exc

        # Doğrulama geçtikten SONRA durum güncellenir (sahte paket pencereyi bozamaz).
        with self._lock:
            win = self._sessions.get(sid)
            if win is None:
                win = _Window()
                self._sessions[sid] = win
                while len(self._sessions) > self._max_sessions:
                    self._sessions.popitem(last=False)
            else:
                self._sessions.move_to_end(sid)
            if not win.check(seq):
                raise ReplayDetected("tekrar edilen veya çok eski paket")
            win.accept(seq)
        return Decrypted(device_id=device_id, key_id=key_id, seq=seq, plaintext=pt)


def now_ms() -> int:
    return int(time.time() * 1000)
