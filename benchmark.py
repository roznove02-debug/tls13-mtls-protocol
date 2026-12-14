import asyncio
import json
import os
import socket
import statistics
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from tcp_client import SecureLabClient, build_client_ssl_context
from tcp_protocol import OP_ECHO, STATUS_OK
from tcp_server import SecureLabServer, build_server_ssl_context

try:
    import matplotlib.pyplot as plt
    HAS_MPL = True
except ImportError:
    HAS_MPL = False


def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def percentile_95(values: list[float]) -> float:
    return statistics.quantiles(values, n=20)[-1]


def bench_aead():
    print("=== 1. Бенчмарк AEAD: AES-256-GCM vs ChaCha20-Poly1305 ===")
    sizes = [64, 1024, 65_536, 1_048_576]
    series_count = 3
    ops_per_series = 100

    algos = {
        "AES-256-GCM": AESGCM(AESGCM.generate_key(256)),
        "ChaCha20-Poly1305": ChaCha20Poly1305(ChaCha20Poly1305.generate_key()),
    }

    # Прогрев
    warm_data = os.urandom(4096)
    warm_nonce = os.urandom(12)
    for cipher in algos.values():
        for _ in range(50):
            ct = cipher.encrypt(warm_nonce, warm_data, b"warmup")
            cipher.decrypt(warm_nonce, ct, b"warmup")

    results = {}
    print(f"{'Алгоритм':<20} | {'Размер':<10} | {'Enc (МБ/с)':<12} | {'Dec (МБ/с)':<12} | {'Enc med (мкс)':<14} | {'Dec med (мкс)'}")
    print("-" * 92)

    for algo_name, cipher in algos.items():
        results[algo_name] = {"sizes": [], "enc_mbps": [], "dec_mbps": []}
        for size in sizes:
            # Заранее готовим данные и уникальные nonce, чтобы не включать их в тайминг
            plaintexts = [os.urandom(size) for _ in range(ops_per_series)]
            nonces = [i.to_bytes(12, "big") for i in range(ops_per_series)]
            aad = b"bench-aad"

            enc_throughputs = []
            dec_throughputs = []
            enc_latencies_us = []
            dec_latencies_us = []

            for _ in range(series_count):
                ciphertexts = []
                t0 = time.perf_counter_ns()
                for pt, nc in zip(plaintexts, nonces):
                    ciphertexts.append(cipher.encrypt(nc, pt, aad))
                t1 = time.perf_counter_ns()

                t2 = time.perf_counter_ns()
                for ct, nc in zip(ciphertexts, nonces):
                    cipher.decrypt(nc, ct, aad)
                t3 = time.perf_counter_ns()

                enc_sec = (t1 - t0) / 1e9
                dec_sec = (t3 - t2) / 1e9
                total_mb = (size * ops_per_series) / (1024 * 1024)

                enc_throughputs.append(total_mb / enc_sec)
                dec_throughputs.append(total_mb / dec_sec)
                enc_latencies_us.append(((t1 - t0) / ops_per_series) / 1e3)
                dec_latencies_us.append(((t3 - t2) / ops_per_series) / 1e3)

            med_enc_mb = statistics.median(enc_throughputs)
            med_dec_mb = statistics.median(dec_throughputs)
            med_enc_us = statistics.median(enc_latencies_us)
            med_dec_us = statistics.median(dec_latencies_us)

            results[algo_name]["sizes"].append(size)
            results[algo_name]["enc_mbps"].append(med_enc_mb)
            results[algo_name]["dec_mbps"].append(med_dec_mb)

            size_label = f"{size} Б" if size < 1024 else (f"{size // 1024} КиБ" if size < 1048576 else "1 МиБ")
            print(f"{algo_name:<20} | {size_label:<10} | {med_enc_mb:<12.1f} | {med_dec_mb:<12.1f} | {med_enc_us:<14.2f} | {med_dec_us:.2f}")

    return results


async def bench_network():
    print("\n=== 2. Сравнение TCP vs TLS 1.3 (mTLS): Handshake и RTT echo (30+ замеров) ===")
    n_runs = 40
    payload = os.urandom(1024)

    with open("certs/allowed_clients.json", "r", encoding="utf-8") as f:
        allowed = json.load(f)

    # Запуск двух серверов: Plain TCP и TLS 1.3 mTLS
    tcp_port = get_free_port()
    tls_port = get_free_port()

    tcp_srv = SecureLabServer("127.0.0.1", tcp_port, ssl_context=None)
    tls_ctx = build_server_ssl_context("certs/ca.crt", "certs/server.crt", "certs/server.key")
    tls_srv = SecureLabServer("127.0.0.1", tls_port, ssl_context=tls_ctx, allowed_clients=allowed)

    t1 = asyncio.create_task(tcp_srv.serve())
    t2 = asyncio.create_task(tls_srv.serve())
    await asyncio.sleep(0.1)

    cli_ssl = build_client_ssl_context("certs/ca.crt", "certs/writer.crt", "certs/writer.key")

    metrics = {}
    try:
        for mode, port, ctx in [("Plain TCP", tcp_port, None), ("TLS 1.3 mTLS", tls_port, cli_ssl)]:
            hs_times_ms = []
            for _ in range(n_runs):
                c = SecureLabClient("127.0.0.1", port, tcp_nodelay=True, ssl_context=ctx)
                start_ns = time.perf_counter_ns()
                await c.connect()
                hs_ms = (time.perf_counter_ns() - start_ns) / 1e6
                hs_times_ms.append(hs_ms)
                await c.close()

            # Замер RTT echo внутри готового канала
            c_rtt = SecureLabClient("127.0.0.1", port, tcp_nodelay=True, ssl_context=ctx)
            await c_rtt.connect()
            # Прогрев
            for i in range(5):
                await c_rtt.request(9000 + i, OP_ECHO, payload)

            rtt_times_ms = []
            for i in range(n_runs):
                resp, m = await c_rtt.request(i + 1, OP_ECHO, payload)
                assert resp.code == STATUS_OK
                rtt_times_ms.append(m.rtt_ns / 1e6)
            await c_rtt.close()

            metrics[mode] = {"hs": hs_times_ms, "rtt": rtt_times_ms}
            print(
                f"{mode:<14} | Handshake: p50={statistics.median(hs_times_ms):.3f} мс, p95={percentile_95(hs_times_ms):.3f} мс | "
                f"Echo RTT (1 КиБ): p50={statistics.median(rtt_times_ms):.3f} мс, p95={percentile_95(rtt_times_ms):.3f} мс"
            )
    finally:
        await tcp_srv.shutdown()
        await tls_srv.shutdown()
        t1.cancel()
        t2.cancel()
        await asyncio.gather(t1, t2, return_exceptions=True)

    return metrics


def save_plots(aead_res, net_res):
    if not HAS_MPL:
        print("\n[INFO] matplotlib не установлен, графики пропущены (таблицы выше готовы для отчёта).")
        return

    os.makedirs("results", exist_ok=True)
    labels = ["64 Б", "1 КиБ", "64 КиБ", "1 МиБ"]
    x = range(len(labels))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))
    for algo, data in aead_res.items():
        ax1.plot(x, data["enc_mbps"], marker="o", label=f"{algo} (Encrypt)")
        ax1.plot(x, data["dec_mbps"], marker="s", linestyle="--", label=f"{algo} (Decrypt)")
    ax1.set_xticks(list(x))
    ax1.set_xticklabels(labels)
    ax1.set_ylabel("Скорость, МиБ/с")
    ax1.set_title("Пропускная способность AEAD")
    ax1.grid(True, alpha=0.3)
    ax1.legend()

    modes = list(net_res.keys())
    hs_p50 = [statistics.median(net_res[m]["hs"]) for m in modes]
    rtt_p50 = [statistics.median(net_res[m]["rtt"]) for m in modes]
    ax2.bar([0, 1], hs_p50, width=0.35, label="Handshake p50 (мс)")
    ax2.bar([0.38, 1.38], rtt_p50, width=0.35, label="Echo RTT 1 КиБ p50 (мс)")
    ax2.set_xticks([0.19, 1.19])
    ax2.set_xticklabels(modes)
    ax2.set_ylabel("Время, мс")
    ax2.set_title("Задержки TCP vs TLS 1.3 mTLS")
    ax2.grid(True, alpha=0.3)
    ax2.legend()

    plt.tight_layout()
    plt.savefig("results/lab5_benchmarks.png", dpi=150)
    print("\n[OK] Графики сохранены в results/lab5_benchmarks.png")


async def main():
    aead_res = bench_aead()
    net_res = await bench_network()
    save_plots(aead_res, net_res)


if __name__ == "__main__":
    asyncio.run(main())
