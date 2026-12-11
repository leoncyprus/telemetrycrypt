# telemetrycrypt

[![CI](https://github.com/leoncyprus/telemetrycrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/leoncyprus/telemetrycrypt/actions/workflows/ci.yml)

Authenticated encryption for telemetry packets (IoT, drone, sensor, log streams).

- AES-256-GCM (via `cryptography`)
- Master key -> per-device key -> per-session key (HKDF-SHA256)
- Counter nonces inside a random-salted session: nonce reuse is impossible
- Header (device id, key id, salt, sequence) is authenticated as AAD
- Replay protection with a 64-packet sliding window, updated only after authentication
- Key rotation through `key_id`
- Thread-safe sender and receiver

## At a glance

- Problem: drone and sensor telemetry is often sent in clear or with ad-hoc crypto. This library gives each packet authenticated encryption, replay protection and key rotation with a small, readable code base.
- Cost: 49 bytes overhead and about 18 microseconds per packet on a cloud CPU. Handshake with forward secrecy: 256 bytes nominal.
- Try it: `pip install .[test]` then `pytest` (42 tests). Used end to end in the [fleetplan](https://github.com/leoncyprus/fleetplan) mission demo, where a leaked fixed key exposes 100% of recorded packets and the handshake mode exposes none.
- Honest limits: the handshake is my own unaudited design and nothing was tested on hardware or a real radio link. For real deployments use an audited Noise implementation.
- Author: [leoncyprus](https://github.com/leoncyprus). Security review and bug reports are especially welcome.

## Status

- Works and is tested (42 tests, CI on Python 3.10/3.12/3.13): AES-256-GCM telemetry packets with HKDF key hierarchy, replay window, key rotation, and the v0.2.0 handshake (X25519 + Ed25519) including MITM, replay and forward-secrecy tests.
- Measured: packet overhead 49 B, about 18 us per packet; handshake 256 B nominal, about 0.27 ms CPU per side (cloud CPU, not an embedded target).
- Not audited: the handshake is my own design and has had no independent review. For real deployments use an audited Noise IK implementation.
- Used in a simulated multi-drone mission with [fleetplan](https://github.com/leoncyprus/fleetplan) (see its `docs/architecture.md`); no hardware or radio testing.

## Open work

- Independent review of the handshake design, or replacement by an audited Noise IK implementation.
- Measure packet and handshake cost on an embedded target (current numbers are from a cloud CPU).
- Test over a real radio link with real packet loss and reordering.
- Constant-time and side-channel review of the key handling on the target hardware.

## Install

    pip install .

## Use

```python
from telemetrycrypt import Sender, Receiver, generate_master_key

master = generate_master_key()          # store securely, never in the repo

# device side
tx = Sender(master, device_id="drone-07", key_id=1)
packet = tx.encrypt(b'{"alt": 112.4, "bat": 87}', associated_data=b"telemetry/v1")

# server side
rx = Receiver({1: master})              # add {2: new_key} while rotating
msg = rx.decrypt(packet, associated_data=b"telemetry/v1")
print(msg.device_id, msg.seq, msg.plaintext)
```

Errors: `InvalidPacket` (tampered or wrong key), `ReplayDetected`, `UnknownKey`, `SessionExhausted`.

## Handshake (v0.2.0, unaudited)

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from telemetrycrypt import Device, GroundStation

g_key, d_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()   # long-term identities
gs  = GroundStation(g_key, {"drone-07": d_key.public_key()})                # ground knows device keys
dev = Device("drone-07", d_key, g_key.public_key())                          # device pins ground key

m1 = dev.start()                 # device -> ground
m2 = gs.handle_m1(m1)            # ground -> device
m3, session = dev.finish(m2)     # device -> ground
gs.handle_m3(m3)                 # ground now accepts this session's packets

tx = dev.sender(session)
msg = gs.receiver.decrypt(tx.encrypt(b"alt=112"))
gs.retire(session.key_id)        # drop the session key after rekeying
```

Cost: 256 bytes total, about 0.3 ms CPU per side on a cloud CPU (not measured on embedded hardware).

## Packet format

    "TLM1" | key_id u16 | dev_len u8 | device_id | salt(16) | seq u64 | ciphertext+tag(16)

## Threat model

Protected assets: confidentiality and integrity of telemetry packets between devices (drones,
sensors) and a ground station or server.

Attacker (assumed): controls the radio or network link. Can read, drop, delay, reorder, replay,
modify and inject packets. Does NOT hold the master key.

| Threat | Covered? |
|---|---|
| Eavesdropping on packet contents | Yes (AES-256-GCM) |
| Modifying a packet, its device id, key id, salt or sequence number | Yes (all authenticated) |
| Replaying a captured packet | Yes (64-packet sliding window, per session) |
| Forging a packet for another device | Yes (per-device derived keys) |
| Traffic analysis (who sends, when, how much) | No. Device id and sizes are visible |
| Dropping or delaying packets | No. Detectable by sequence gaps, not preventable |
| Master key leak (pre-shared key mode) | No. All recorded traffic becomes readable |
| Long-term key leak with the handshake (`Device`, `GroundStation`) | Past sessions stay secret (forward secrecy). Future sessions can be impersonated until the key is revoked |
| Physical capture of one device | Partly. Per-device keys limit forged traffic to that device if only the device key is provisioned |
| Quantum computers | Symmetric AES-256 is fine; there is no public-key part yet |

Forward secrecy is impossible with a pre-shared key by construction. Version 0.2.0 adds an
authenticated ephemeral key exchange (X25519 plus Ed25519 signatures), see `docs/handshake.md`.
It is unaudited; prefer an audited Noise IK implementation for production.
It matters most if devices can be physically captured or the master key is stored on a server
that could be breached after traffic was recorded.

## Limits and notes

- Create a new `Sender` after every device restart; the counter does not need to be persisted.
- Receiver replay state lives in memory (`max_sessions` bounded). Persist it if you need replay protection across server restarts.
- Packets older than 64 sequence numbers behind the newest are rejected.
- Device keys are derived from the master key, so protect the master key on the server; on devices, provision only the derived device key if you need compromise isolation.
- This library has not had an independent security audit.

## Test

    pip install .[test]
    pytest

## License

MIT, see LICENSE.
