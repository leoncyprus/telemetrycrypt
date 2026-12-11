"""python examples/bench_handshake.py : el sıkışma CPU süresi ve bayt maliyeti (bu makinede)."""
import statistics
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from telemetrycrypt import Device, GroundStation

g, d = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
gs = GroundStation(g, {"drone-1": d.public_key()}, nonce_cache=10_000_000, max_pending=10**7)
dev = Device("drone-1", d, g.public_key())
dt_dev, dt_gs, sizes = [], [], None
for _ in range(500):
    t = time.perf_counter(); m1 = dev.start(); a = time.perf_counter() - t
    t = time.perf_counter(); m2 = gs.handle_m1(m1); b = time.perf_counter() - t
    t = time.perf_counter(); m3, s = dev.finish(m2); c = time.perf_counter() - t
    t = time.perf_counter(); gs.handle_m3(m3); e = time.perf_counter() - t
    dt_dev.append((a + c) * 1e3); dt_gs.append((b + e) * 1e3)
    sizes = (len(m1), len(m2), len(m3))
    gs.retire(s.key_id)
q = lambda x: statistics.quantiles(x, n=100)[94]
print(f"cihaz tarafı CPU : medyan {statistics.median(dt_dev):.2f} ms, p95 {q(dt_dev):.2f} ms")
print(f"yer istasyonu CPU: medyan {statistics.median(dt_gs):.2f} ms, p95 {q(dt_gs):.2f} ms")
print(f"mesaj boyutları  : M1={sizes[0]} B, M2={sizes[1]} B, M3={sizes[2]} B, toplam={sum(sizes)} B")
