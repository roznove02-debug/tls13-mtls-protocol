import argparse
import asyncio
import hashlib
import json
import socket
import ssl
import time
from dataclasses import dataclass

from tcp_protocol import (
    Frame, MAX_BODY_LENGTH, MIN_BODY_LENGTH,
    OP_ECHO, OP_READ, OP_SHA256, OP_STATS, OP_WRITE,
    ProtocolError, STATUS_CONFLICT, STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_OK,
    read_frame,
)


@dataclass
class RequestMetrics:
    request_id: int
    payload_size: int
    rtt_ns: int
    status: int


def build_client_ssl_context(ca_cert: str, client_cert: str | None = None, client_key: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_cert)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    if client_cert and client_key:
        ctx.load_cert_chain(certfile=client_cert, keyfile=client_key)
    return ctx


class SecureLabClient:
    def __init__(self, host="127.0.0.1", port=5100, timeout=10.0, tcp_nodelay=False, ssl_context=None, server_hostname=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.tcp_nodelay = tcp_nodelay
        self.ssl_context = ssl_context
        self.server_hostname = server_hostname if server_hostname is not None else host
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self._pending: dict[int, tuple[asyncio.Future, int, int]] = {}
        self._reader_task: asyncio.Task | None = None
        self._closed_exc: Exception | None = None

    async def connect(self) -> tuple[str | None, tuple | None]:
        self.reader, self.writer = await asyncio.wait_for(
            asyncio.open_connection(
                self.host,
                self.port,
                ssl=self.ssl_context,
                server_hostname=self.server_hostname if self.ssl_context else None,
            ),
            timeout=self.timeout,
        )
        sock: socket.socket | None = self.writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1 if self.tcp_nodelay else 0)

        tls_ver, cipher = None, None
        ssl_obj = self.writer.get_extra_info("ssl_object")
        if ssl_obj is not None:
            tls_ver = ssl_obj.version()
            cipher = ssl_obj.cipher()

        self._reader_task = asyncio.create_task(self._read_loop())
        return tls_ver, cipher

    async def _read_loop(self) -> None:
        assert self.reader is not None
        try:
            while True:
                frame = await read_frame(self.reader)
                recv_ns = time.perf_counter_ns()
                if frame is None:
                    self._closed_exc = ConnectionResetError("Сервер закрыл соединение")
                    break
                entry = self._pending.pop(frame.request_id, None)
                if entry is not None:
                    fut, send_ns, p_len = entry
                    if not fut.done():
                        fut.set_result((frame, recv_ns - send_ns, p_len))
        except Exception as exc:
            self._closed_exc = exc
        finally:
            err = self._closed_exc or ProtocolError("Соединение закрыто")
            for fut, _, _ in self._pending.values():
                if not fut.done():
                    fut.set_exception(err)
            self._pending.clear()
    async def send_request(self, request_id: int, operation: int, payload: bytes = b"", chunk_size: int | None = None) -> asyncio.Future:
        if self.writer is None:
            raise RuntimeError("Клиент не подключён")
        if request_id in self._pending:
            raise ValueError(f"Повтор request_id={request_id} среди ожидающих запросов")

        raw = Frame(request_id=request_id, code=operation, flags=0, payload=payload).encode()
        fut = asyncio.get_running_loop().create_future()
        self._pending[request_id] = (fut, time.perf_counter_ns(), len(payload))

        if chunk_size and chunk_size > 0:
            for offset in range(0, len(raw), chunk_size):
                self.writer.write(raw[offset : offset + chunk_size])
                await self.writer.drain()
        else:
            self.writer.write(raw)
            await self.writer.drain()
        return fut

    async def request(self, request_id: int, operation: int, payload: bytes = b"", chunk_size: int | None = None) -> tuple[Frame, RequestMetrics]:
        fut = await self.send_request(request_id, operation, payload, chunk_size=chunk_size)
        resp_frame, rtt_ns, p_len = await asyncio.wait_for(fut, timeout=self.timeout)
        return resp_frame, RequestMetrics(request_id, p_len, rtt_ns, resp_frame.code)

    async def close(self) -> None:
        if self.writer is not None:
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass
        if self._reader_task is not None:
            self._reader_task.cancel()
            await asyncio.gather(self._reader_task, return_exceptions=True)


async def run_verification_suite(host: str, port: int, ca_cert: str) -> None:
    print("=== 1. Проверка mTLS (TLS 1.3) и базовых операций writer ===")
    writer_ctx = build_client_ssl_context(ca_cert, "certs/writer.crt", "certs/writer.key")
    client = SecureLabClient(host, port, ssl_context=writer_ctx)
    tls_ver, cipher = await client.connect()
    print(f"  Подключено: {tls_ver}, шифр {cipher}")

    max_payload = MAX_BODY_LENGTH - MIN_BODY_LENGTH
    for idx, size in enumerate([0, 1, 7, 1024, max_payload], start=1):
        data = (b"\x00\xff\x7f\x80\x01\xfe" * ((size // 6) + 1))[:size]
        resp, _ = await client.request(request_id=idx, operation=OP_ECHO, payload=data)
        assert resp.code == STATUS_OK and resp.payload == data
        resp_sha, _ = await client.request(request_id=100 + idx, operation=OP_SHA256, payload=data)
        assert resp_sha.code == STATUS_OK and resp_sha.payload == hashlib.sha256(data).digest()
    print("  [OK] Операции ECHO и SHA256 работают поверх TLS 1.3")

    print("=== 2. Проверка OP_WRITE, OP_READ и защиты от повторов (writer) ===")
    secret_record = b"Lab5 writer state payload #1"
    r_write1, _ = await client.request(request_id=501, operation=OP_WRITE, payload=secret_record)
    assert r_write1.code == STATUS_OK and json.loads(r_write1.payload.decode())["write_count"] == 1

    r_write_dup, _ = await client.request(request_id=501, operation=OP_WRITE, payload=secret_record)
    assert r_write_dup.code == STATUS_OK and json.loads(r_write_dup.payload.decode())["write_count"] == 1
    print("  [OK] Повтор OP_WRITE с тем же request_id вернул кэшированный ответ (write_count=1)")

    r_write_conf, _ = await client.request(request_id=501, operation=OP_WRITE, payload=b"different")
    assert r_write_conf.code == STATUS_CONFLICT
    print("  [OK] Повтор OP_WRITE с иным содержимым отклонён (STATUS_CONFLICT)")

    r_read, _ = await client.request(request_id=502, operation=OP_READ)
    assert r_read.code == STATUS_OK and r_read.payload == secret_record
    print("  [OK] Операция OP_READ вернула сохранённую запись")

    resp_stats, _ = await client.request(request_id=503, operation=OP_STATS)
    print(f"  [OK] Статистика сеанса: {resp_stats.payload.decode('utf-8')}")
    await client.close()

    print("=== 3. Проверка ролей (reader не может писать, читает только своё) ===")
    reader_ctx = build_client_ssl_context(ca_cert, "certs/reader.crt", "certs/reader.key")
    reader_cli = SecureLabClient(host, port, ssl_context=reader_ctx)
    await reader_cli.connect()

    r_forbid, _ = await reader_cli.request(request_id=601, operation=OP_WRITE, payload=b"hack")
    assert r_forbid.code == STATUS_FORBIDDEN
    print("  [OK] Попытка OP_WRITE от reader отклонена (STATUS_FORBIDDEN)")

    r_empty, _ = await reader_cli.request(request_id=602, operation=OP_READ)
    assert r_empty.code == STATUS_NOT_FOUND
    print("  [OK] Операция OP_READ у reader изолирована от данных writer (STATUS_NOT_FOUND)")
    await reader_cli.close()


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5100)
    parser.add_argument("--ca", default="certs/ca.crt")
    args = parser.parse_args()
    await run_verification_suite(args.host, args.port, args.ca)


if __name__ == "__main__":
    asyncio.run(main())
