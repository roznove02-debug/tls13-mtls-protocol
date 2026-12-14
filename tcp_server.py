import argparse
import asyncio
import hashlib
import json
import logging
import signal
import ssl
import time
from dataclasses import dataclass

from tcp_protocol import (
    Frame, FrameSizeError, InvalidFlagsError, MAX_RECORD_SIZE,
    OP_ECHO, OP_READ, OP_SHA256, OP_STATS, OP_WRITE, ProtocolError,
    STATUS_BAD_OP, STATUS_CONFLICT, STATUS_FORBIDDEN, STATUS_FORMAT_ERROR,
    STATUS_INTEGRITY_ERROR, STATUS_NOT_FOUND, STATUS_OK, STATUS_OVERFLOW,
    read_frame,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("tls_server")

ROLE_PERMISSIONS = {
    "reader": {OP_ECHO, OP_SHA256, OP_STATS, OP_READ},
    "writer": {OP_ECHO, OP_SHA256, OP_STATS, OP_WRITE, OP_READ},
}
IDEMPOTENCY_TTL_SEC = 120.0
IDEMPOTENCY_MAX_ENTRIES = 10_000


@dataclass
class IdempotencyEntry:
    op_digest: bytes
    status: str
    response: Frame | None
    expires_at: float
    done_event: asyncio.Event


@dataclass
class StoredRecord:
    data: bytes
    sha256_hex: str


def build_server_ssl_context(ca_cert: str, server_cert: str, server_key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=server_cert, keyfile=server_key)
    ctx.load_verify_locations(cafile=ca_cert)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class SecureLabServer:
    def __init__(self, host="127.0.0.1", port=5100, timeout=30.0, ssl_context=None, allowed_clients=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.ssl_context = ssl_context
        self.allowed_clients = allowed_clients or {}
        self._server = None
        self._active_tasks = set()
        self.storage: dict[str, StoredRecord] = {}
        self.write_counters: dict[str, int] = {}
        self._idempotency: dict[tuple[str, int], IdempotencyEntry] = {}
        self._state_lock = asyncio.Lock()

    def _cleanup_expired_idempotency(self, now: float) -> None:
        expired = [k for k, v in self._idempotency.items() if v.status == "done" and v.expires_at <= now]
        for k in expired:
            del self._idempotency[k]

    def _identify_client(self, writer: asyncio.StreamWriter) -> tuple[str, str | None, str]:
        if self.ssl_context is None:
            return "plain-tcp", "plain", "TCP (unencrypted)"
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            return "unknown", None, "no-ssl"
        der_cert = ssl_obj.getpeercert(binary_form=True)
        if not der_cert:
            return "unknown", None, "no-cert"
        fp = hashlib.sha256(der_cert).hexdigest()
        tls_ver = ssl_obj.version()
        cipher = ssl_obj.cipher()
        c_name = cipher[0] if cipher else "unknown"
        rec = self.allowed_clients.get(fp)
        if rec is None:
            return f"unregistered:{fp[:12]}", None, f"{tls_ver} ({c_name})"
        return rec["client_id"], rec["role"], f"{tls_ver} ({c_name})"
    async def _handle_write_op(self, client_id: str, frame: Frame) -> Frame:
        if len(frame.payload) > MAX_RECORD_SIZE:
            logger.warning("Превышен размер записи (%d Б) от %s", len(frame.payload), client_id)
            return Frame(request_id=frame.request_id, code=STATUS_FORMAT_ERROR)

        op_digest = hashlib.sha256(frame.code.to_bytes(1, "big") + frame.payload).digest()
        reg_key = (client_id, frame.request_id)

        async with self._state_lock:
            now = time.monotonic()
            self._cleanup_expired_idempotency(now)
            existing = self._idempotency.get(reg_key)
            if existing is not None:
                if existing.op_digest != op_digest:
                    logger.warning("Конфликт повтора request_id=%d от %s", frame.request_id, client_id)
                    return Frame(request_id=frame.request_id, code=STATUS_CONFLICT)
                if existing.status == "done" and existing.response is not None:
                    logger.info("Идемпотентный повтор request_id=%d от %s", frame.request_id, client_id)
                    return existing.response
                wait_entry = existing
            else:
                if len(self._idempotency) >= IDEMPOTENCY_MAX_ENTRIES:
                    logger.warning("Отказ OP_WRITE от %s: реестр повторов заполнен", client_id)
                    return Frame(request_id=frame.request_id, code=STATUS_OVERFLOW)
                wait_entry = IdempotencyEntry(
                    op_digest=op_digest, status="in_progress", response=None,
                    expires_at=now + IDEMPOTENCY_TTL_SEC, done_event=asyncio.Event()
                )
                self._idempotency[reg_key] = wait_entry
                existing = None

        if existing is not None:
            await wait_entry.done_event.wait()
            return wait_entry.response or Frame(request_id=frame.request_id, code=STATUS_FORMAT_ERROR)

        async with self._state_lock:
            data_hash = hashlib.sha256(frame.payload).hexdigest()
            self.storage[client_id] = StoredRecord(data=frame.payload, sha256_hex=data_hash)
            new_count = self.write_counters.get(client_id, 0) + 1
            self.write_counters[client_id] = new_count
            resp_payload = json.dumps({"status": "saved", "write_count": new_count, "sha256": data_hash}).encode("utf-8")
            resp = Frame(request_id=frame.request_id, code=STATUS_OK, payload=resp_payload)
            wait_entry.status = "done"
            wait_entry.response = resp
            wait_entry.expires_at = time.monotonic() + IDEMPOTENCY_TTL_SEC
            wait_entry.done_event.set()

        logger.info("OP_WRITE выполнен для %s (req_id=%d, size=%d, count=%d)", client_id, frame.request_id, len(frame.payload), new_count)
        return resp

    async def _handle_read_op(self, client_id: str, frame: Frame) -> Frame:
        if len(frame.payload) != 0:
            return Frame(request_id=frame.request_id, code=STATUS_FORMAT_ERROR)
        async with self._state_lock:
            rec = self.storage.get(client_id)
        if rec is None:
            return Frame(request_id=frame.request_id, code=STATUS_NOT_FOUND)
        if hashlib.sha256(rec.data).hexdigest() != rec.sha256_hex:
            logger.error("Нарушена целостность записи в хранилище для %s!", client_id)
            return Frame(request_id=frame.request_id, code=STATUS_INTEGRITY_ERROR)
        return Frame(request_id=frame.request_id, code=STATUS_OK, payload=rec.data)
    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        client_id, role, conn_info = self._identify_client(writer)
        logger.info("Подключение: peer=%s | id=%s | role=%s | %s", peer, client_id, role, conn_info)
        processed_requests = 0
        received_payload_bytes = 0

        try:
            while True:
                try:
                    frame = await asyncio.wait_for(read_frame(reader), timeout=self.timeout)
                except asyncio.TimeoutError:
                    logger.warning("Таймаут от %s (%s)", client_id, peer)
                    break
                except InvalidFlagsError as exc:
                    writer.write(Frame(request_id=exc.request_id, code=STATUS_FORMAT_ERROR).encode())
                    await writer.drain()
                    continue
                except (FrameSizeError, ProtocolError) as exc:
                    logger.warning("Ошибка протокола от %s: %s", client_id, exc)
                    break

                if frame is None:
                    break

                if frame.code not in {OP_ECHO, OP_SHA256, OP_STATS, OP_WRITE, OP_READ}:
                    writer.write(Frame(request_id=frame.request_id, code=STATUS_BAD_OP).encode())
                    await writer.drain()
                    continue

                allowed_ops = {OP_ECHO, OP_SHA256, OP_STATS} if role == "plain" else ROLE_PERMISSIONS.get(role or "", set())
                if frame.code not in allowed_ops:
                    logger.warning("Отказ авторизации: id=%s, role=%s, op=%d, req_id=%d", client_id, role, frame.code, frame.request_id)
                    writer.write(Frame(request_id=frame.request_id, code=STATUS_FORBIDDEN).encode())
                    await writer.drain()
                    continue

                if frame.code == OP_ECHO:
                    resp = Frame(request_id=frame.request_id, code=STATUS_OK, payload=frame.payload)
                    processed_requests += 1
                    received_payload_bytes += len(frame.payload)
                elif frame.code == OP_SHA256:
                    resp = Frame(request_id=frame.request_id, code=STATUS_OK, payload=hashlib.sha256(frame.payload).digest())
                    processed_requests += 1
                    received_payload_bytes += len(frame.payload)
                elif frame.code == OP_STATS:
                    stats_obj = {"processed_requests": processed_requests, "received_payload_bytes": received_payload_bytes, "client_id": client_id, "role": role}
                    resp = Frame(request_id=frame.request_id, code=STATUS_OK, payload=json.dumps(stats_obj).encode("utf-8"))
                    processed_requests += 1
                    received_payload_bytes += len(frame.payload)
                elif frame.code == OP_WRITE:
                    resp = await self._handle_write_op(client_id, frame)
                    if resp.code == STATUS_OK:
                        processed_requests += 1
                        received_payload_bytes += len(frame.payload)
                elif frame.code == OP_READ:
                    resp = await self._handle_read_op(client_id, frame)
                    if resp.code == STATUS_OK:
                        processed_requests += 1

                writer.write(resp.encode())
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError, ssl.SSLError) as exc:
            logger.warning("Ошибка канала %s (%s): %s", client_id, peer, exc)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            logger.info("Сеанс %s завершён (запросов: %d, байт: %d)", client_id, processed_requests, received_payload_bytes)

    def _on_client_connected(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self.handle_client(reader, writer))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def serve(self) -> None:
        self._server = await asyncio.start_server(self._on_client_connected, self.host, self.port, ssl=self.ssl_context)
        addrs = ", ".join(str(sock.getsockname()) for sock in self._server.sockets)
        logger.info("Сервер [%s] запущен на %s", "TLS 1.3 (mTLS)" if self.ssl_context else "PLAIN TCP", addrs)
        async with self._server:
            await self._server.serve_forever()

    async def shutdown(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        for task in list(self._active_tasks):
            task.cancel()
        if self._active_tasks:
            await asyncio.gather(*self._active_tasks, return_exceptions=True)


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5100)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--no-tls", action="store_true")
    parser.add_argument("--ca", default="certs/ca.crt")
    parser.add_argument("--cert", default="certs/server.crt")
    parser.add_argument("--key", default="certs/server.key")
    parser.add_argument("--registry", default="certs/allowed_clients.json")
    args = parser.parse_args()

    ssl_ctx = None
    allowed = {}
    if not args.no_tls:
        ssl_ctx = build_server_ssl_context(args.ca, args.cert, args.key)
        with open(args.registry, "r", encoding="utf-8") as f:
            allowed = json.load(f)

    srv = SecureLabServer(host=args.host, port=args.port, timeout=args.timeout, ssl_context=ssl_ctx, allowed_clients=allowed)
    try:
        await srv.serve()
    except asyncio.CancelledError:
        pass


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
