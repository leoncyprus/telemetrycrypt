# Authenticated key exchange for telemetrycrypt

Status: the custom sketch below is IMPLEMENTED in `src/telemetrycrypt/handshake.py` (v0.2.0) and
tested (see Test plan), but it is NOT audited and was designed by the library author. Noise IK
from an audited library remains the recommended choice for production. Read `README.md`
(Threat model) first.

## Goal

Give every session fresh keys that cannot be recomputed later, even if long-term keys leak
(forward secrecy), without allowing a man in the middle (authentication).
Today `Sender`/`Receiver` use a pre-shared master key: if it leaks, ALL recorded traffic can be decrypted.

## Decision: prefer Noise over a custom protocol

Do not invent a handshake if a proven one fits. Recommended: **Noise_IK_25519_ChaChaPoly_SHA256**
(or AESGCM variant) from an audited Noise library.

- IK = the device already knows the ground station's static public key (pinned at provisioning); the
  device's static key is sent encrypted in the first message. One round trip, mutual authentication,
  forward secrecy for the session, identity hiding for the device.
- The Noise output (two transport keys, or one key we split) becomes the master key fed to the
  existing `Sender`/`Receiver`, so the packet format, replay window and rotation stay unchanged.

Fallback if no Noise library is acceptable on the device: the custom sketch below. It is a sketch:
build it only with a protocol review, and never reuse a key for two purposes.

## Custom sketch (X25519 + Ed25519, SIGMA-style)

Long-term keys: each device has an Ed25519 key (public part registered on the ground station);
the ground station has an Ed25519 key (public part pinned on every device).

    D -> G  M1 = "TLH1" | device_id | eD (X25519 pub, 32B) | nD (random 16B) | ts
    G -> D  M2 = key_id u16 | eG (X25519 pub, 32B) | nG (random 16B) | Sig_G(H(M1 | key_id | eG | nG))
    D -> G  M3 = Sig_D(H(M1 | M2))

    shared  = X25519(eD_priv, eG_pub)            (both sides)
    master  = HKDF-SHA256(shared, salt = nD | nG, info = "tlm2|" + device_id + "|" + H(M1|M2))
    key_id  = fresh value; master is handed to Sender/Receiver as the master key

Rules:
- Ephemeral private keys are deleted right after `master` is derived (this is what gives forward secrecy).
- Signatures cover the whole transcript, including both ephemeral keys and both nonces. A signature
  over only the ephemeral key allows key-substitution tricks.
- Ground station keeps a cache of recent `nD` plus a timestamp window to reject replayed M1.
  A replayed M1 is harmless anyway because the ground station contributes a fresh `eG` each time,
  but the cache stops resource exhaustion.
- Under flood, answer M1 only after a stateless cookie round trip (or rate limit per device_id).
- Rekey: new handshake after N packets or T hours, whichever comes first (default 2^20 packets / 1 hour).
  `Sender` already stops at 2^32 packets per session; the rekey limit is far below it.
- Compromise of a long-term signing key lets the holder impersonate from then on, but does not
  decrypt past sessions. Revocation: remove the device public key on the ground station.

## Cost (measured, `examples/bench_handshake.py`, 500 handshakes, one 2-core cloud CPU, Python)

- CPU per side: median 0.27 ms, p95 about 0.44 ms (device side and ground side each).
- Bytes: M1 = 68, M2 = 114, M3 = 74, total 256 bytes for the whole handshake (one device id of 7 bytes).
- Latency on the air is dominated by the radio round trip (three messages, 1.5 round trips), not by CPU.

NOT measured: embedded hardware (a microcontroller will be 100x to 1000x slower than this machine),
retransmissions under packet loss, power use. Measure on the target device before relying on these numbers.

## Implementation notes

- Ephemeral X25519 private keys are never stored on the object: the device drops its key at the end of
  `finish()`, the ground station keeps the derived master only. A test scans both objects for retained keys.
- Ground station: M1 nonce cache (replay), optional timestamp window (`max_skew_ms=None` for devices without a
  clock), pending handshakes expire after 10 s and are single use (replayed M3 fails), at most `max_pending`
  open handshakes (flood limit). No stateless cookie yet: the flood limit protects memory, not CPU.
- `key_id` is assigned by the ground station, unique among live sessions. `retire(key_id)` deletes the key.

## Out of scope

Post-quantum security (X25519 and Ed25519 are not quantum-safe; a hybrid with ML-KEM is the usual
next step), traffic analysis and metadata hiding, denial of service by jamming the radio link.

## Test plan (done unless marked)

DONE in `tests/test_handshake.py`: MITM test (attacker swaps ephemeral keys: signature
check must fail); replayed M1/M3; truncated and reordered messages; two sessions of one device get
unrelated keys; no ephemeral private key retained. TODO: known-answer vectors from a reference implementation,
fuzzing, constant-time review, and an independent protocol review.
