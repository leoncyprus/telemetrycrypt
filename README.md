# telemetrycrypt

Authenticated encryption for telemetry packets (IoT, drone, sensor, log streams).

- AES-256-GCM (via `cryptography`)
- Master key -> per-device key -> per-session key (HKDF-SHA256)
- Counter nonces inside a random-salted session: nonce reuse is impossible
- Header (device id, key id, salt, sequence) is authenticated as AAD
- Replay protection with a 64-packet sliding window, updated only after authentication
- Key rotation through `key_id`
- Thread-safe sender and receiver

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

## Packet format

    "TLM1" | key_id u16 | dev_len u8 | device_id | salt(16) | seq u64 | ciphertext+tag(16)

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
