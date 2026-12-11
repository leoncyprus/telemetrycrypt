# Authenticated key exchange for telemetrycrypt (design, not yet implemented)

Status: DRAFT. Nothing here is implemented or audited. Read `README.md` (Threat model) first.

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
    G -> D  M2 = eG (X25519 pub, 32B) | nG (random 16B) | Sig_G(H(M1 | eG | nG)) 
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

## Costs to measure before shipping

- Handshake latency (ms) on target hardware, with and without packet loss (M1 and M2 retransmission).
- CPU time and RAM for X25519 + Ed25519 on the device class used.
- Extra bytes: M1 about 70, M2 about 112, M3 64 (plus framing).

## Out of scope

Post-quantum security (X25519 and Ed25519 are not quantum-safe; a hybrid with ML-KEM is the usual
next step), traffic analysis and metadata hiding, denial of service by jamming the radio link.

## Test plan

Known-answer tests against the library's vectors; MITM test (attacker swaps ephemeral keys: signature
check must fail); replayed M1/M3; truncated and reordered messages; two sessions of one device get
unrelated keys; leaked long-term key does not decrypt a recorded earlier session.
