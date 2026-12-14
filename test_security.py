import asyncio
import json
import socket
import ssl
import unittest

from crypto_primitives import run_aead_experiments, run_kex_and_signatures
from tcp_client import SecureLabClient, build_client_ssl_context
from tcp_protocol import (
    OP_ECHO, OP_READ, OP_WRITE,
    STATUS_CONFLICT, STATUS_FORBIDDEN, STATUS_INTEGRITY_ERROR, STATUS_OK,
)
from tcp_server import SecureLabServer, build_server_ssl_context


def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestLab5Security(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.port = get_free_port()
        with open("certs/allowed_clients.json", "r", encoding="utf-8") as f:
            self.allowed = json.load(f)

        # Добавим второго writer для проверки независимости одинаковых request_id у разных клиентов
        with open("certs/reader.crt", "rb") as f:
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            import hashlib
            cert = x509.load_pem_x509_certificate(f.read())
            self.reader_fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

        srv_ctx = build_server_ssl_context("certs/ca.crt", "certs/server.crt", "certs/server.key")
        self.server = SecureLabServer(
            host="127.0.0.1",
            port=self.port,
            timeout=5.0,
            ssl_context=srv_ctx,
            allowed_clients=dict(self.allowed),
        )
        self.srv_task = asyncio.create_task(self.server.serve())
        await asyncio.sleep(0.1)

    async def asyncTearDown(self):
        await self.server.shutdown()
        self.srv_task.cancel()
        await asyncio.gather(self.srv_task, return_exceptions=True)

    def test_01_crypto_primitives(self):
        run_aead_experiments()
        run_kex_and_signatures()

    async def test_02_mtls_valid_handshake(self):
        ctx = build_client_ssl_context("certs/ca.crt", "certs/writer.crt", "certs/writer.key")
        cli = SecureLabClient("127.0.0.1", self.port, ssl_context=ctx)
        tls_ver, _ = await cli.connect()
        self.assertEqual(tls_ver, "TLSv1.3")
        resp, _ = await cli.request(1, OP_ECHO, b"ping")
        self.assertEqual(resp.code, STATUS_OK)
        self.assertEqual(resp.payload, b"ping")
        await cli.close()

    async def test_03_invalid_client_certs_rejected(self):
        bad_cases = [
            ("no_cert", None, None),
            ("untrusted_ca", "certs/untrusted_client.crt", "certs/untrusted_client.key"),
            ("expired_cert", "certs/expired_client.crt", "certs/expired_client.key"),
        ]
        for name, cert_path, key_path in bad_cases:
            with self.subTest(case=name):
                ctx = build_client_ssl_context("certs/ca.crt", cert_path, key_path)
                cli = SecureLabClient("127.0.0.1", self.port, timeout=2.0, ssl_context=ctx)
                with self.assertRaises((ssl.SSLError, ConnectionResetError, ConnectionAbortedError, OSError)):
                    await cli.connect()
                    await cli.request(1, OP_ECHO, b"test")
                await cli.close()
    async def test_04_invalid_server_certs_rejected(self):
        bad_san_port = get_free_port()
        bad_srv_ctx = build_server_ssl_context("certs/ca.crt", "certs/bad_san_server.crt", "certs/bad_san_server.key")
        bad_srv = SecureLabServer("127.0.0.1", bad_san_port, ssl_context=bad_srv_ctx)
        t = asyncio.create_task(bad_srv.serve())
        await asyncio.sleep(0.1)

        try:
            ctx = build_client_ssl_context("certs/ca.crt", "certs/writer.crt", "certs/writer.key")
            cli = SecureLabClient("127.0.0.1", bad_san_port, timeout=2.0, ssl_context=ctx)
            with self.assertRaises(ssl.SSLCertVerificationError):
                await cli.connect()
            await cli.close()
        finally:
            await bad_srv.shutdown()
            t.cancel()
            await asyncio.gather(t, return_exceptions=True)

    async def test_05_authorization_and_unknown_client(self):
        # 1. reader пытается записать
        r_ctx = build_client_ssl_context("certs/ca.crt", "certs/reader.crt", "certs/reader.key")
        r_cli = SecureLabClient("127.0.0.1", self.port, ssl_context=r_ctx)
        await r_cli.connect()
        resp, _ = await r_cli.request(10, OP_WRITE, b"forbidden_data")
        self.assertEqual(resp.code, STATUS_FORBIDDEN)
        self.assertEqual(self.server.write_counters.get("client-reader", 0), 0)
        await r_cli.close()

        # 2. Незарегистрированный клиент с валидным сертификатом от CA
        u_ctx = build_client_ssl_context("certs/ca.crt", "certs/unregistered.crt", "certs/unregistered.key")
        u_cli = SecureLabClient("127.0.0.1", self.port, ssl_context=u_ctx)
        await u_cli.connect()
        resp_u, _ = await u_cli.request(11, OP_ECHO, b"hello")
        self.assertEqual(resp_u.code, STATUS_FORBIDDEN)
        await u_cli.close()

    async def test_06_idempotency_parallel_and_reconnect(self):
        ctx = build_client_ssl_context("certs/ca.crt", "certs/writer.crt", "certs/writer.key")
        payload = b"idempotent_payload_v1"

        # Параллельные повторы в двух соединениях с одним request_id=77
        c1 = SecureLabClient("127.0.0.1", self.port, ssl_context=ctx)
        c2 = SecureLabClient("127.0.0.1", self.port, ssl_context=ctx)
        await c1.connect()
        await c2.connect()

        (r1, _), (r2, _) = await asyncio.gather(
            c1.request(77, OP_WRITE, payload),
            c2.request(77, OP_WRITE, payload),
        )
        self.assertEqual(r1.code, STATUS_OK)
        self.assertEqual(r2.code, STATUS_OK)
        self.assertEqual(self.server.write_counters["client-writer"], 1)
        await c1.close()
        await c2.close()

        # Повтор после переподключения
        c3 = SecureLabClient("127.0.0.1", self.port, ssl_context=ctx)
        await c3.connect()
        r3, _ = await c3.request(77, OP_WRITE, payload)
        self.assertEqual(r3.code, STATUS_OK)
        self.assertEqual(self.server.write_counters["client-writer"], 1)

        # Тот же ID=77, но другое содержимое -> конфликт
        r_conf, _ = await c3.request(77, OP_WRITE, b"mutated_payload")
        self.assertEqual(r_conf.code, STATUS_CONFLICT)
        self.assertEqual(self.server.write_counters["client-writer"], 1)
        await c3.close()

    async def test_07_different_clients_same_request_id(self):
        # Временно дадим reader роль writer в памяти сервера для проверки изоляции ключей (client_id, request_id)
        self.server.allowed_clients[self.reader_fp]["role"] = "writer"

        w_ctx = build_client_ssl_context("certs/ca.crt", "certs/writer.crt", "certs/writer.key")
        r_ctx = build_client_ssl_context("certs/ca.crt", "certs/reader.crt", "certs/reader.key")

        c_w = SecureLabClient("127.0.0.1", self.port, ssl_context=w_ctx)
        c_r = SecureLabClient("127.0.0.1", self.port, ssl_context=r_ctx)
        await c_w.connect()
        await c_r.connect()

        rw, _ = await c_w.request(100, OP_WRITE, b"data_from_writer")
        rr, _ = await c_r.request(100, OP_WRITE, b"data_from_reader")
        self.assertEqual(rw.code, STATUS_OK)
        self.assertEqual(rr.code, STATUS_OK)
        self.assertEqual(self.server.storage["client-writer"].data, b"data_from_writer")
        self.assertEqual(self.server.storage["client-reader"].data, b"data_from_reader")

        await c_w.close()
        await c_r.close()

    async def test_08_storage_corruption_detected(self):
        ctx = build_client_ssl_context("certs/ca.crt", "certs/writer.crt", "certs/writer.key")
        cli = SecureLabClient("127.0.0.1", self.port, ssl_context=ctx)
        await cli.connect()

        await cli.request(200, OP_WRITE, b"clean_data")
        # Имитируем повреждение байтов в хранилище сервера
        self.server.storage["client-writer"].data = b"corrupted_data"

        resp, _ = await cli.request(201, OP_READ)
        self.assertEqual(resp.code, STATUS_INTEGRITY_ERROR)
        self.assertEqual(resp.payload, b"")
        await cli.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
