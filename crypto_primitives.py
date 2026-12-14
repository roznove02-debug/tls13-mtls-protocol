import os
import hmac
import hashlib
from cryptography.exceptions import InvalidTag, InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def flip_byte(data: bytes, index: int = 0) -> bytes:
    if not data:
        return b"\x01"
    buf = bytearray(data)
    buf[index % len(buf)] ^= 0xFF
    return bytes(buf)


def run_aead_experiments():
    print("--- Задание 1: AEAD (AES-GCM и ChaCha20-Poly1305) ---")
    
    messages = {
        "empty": b"",
        "utf8": "Тестовое сообщение для проверки целостности и шифрования".encode("utf-8"),
        "binary": os.urandom(256)
    }

    ciphers = {
        "AES-256-GCM": AESGCM(AESGCM.generate_key(bit_length=256)),
        "ChaCha20-Poly1305": ChaCha20Poly1305(ChaCha20Poly1305.generate_key())
    }

    for algo_name, cipher in ciphers.items():
        print(f"\nАлгоритм: {algo_name}")
        for msg_id, plaintext in messages.items():
            nonce = os.urandom(12)
            aad = f"msg_id:{msg_id}".encode("ascii")

            ciphertext = cipher.encrypt(nonce, plaintext, aad)
            decrypted = cipher.decrypt(nonce, ciphertext, aad)

            assert decrypted == plaintext, "Ошибка расшифрования исходного текста"
            assert len(ciphertext) - len(plaintext) == 16, "Длина тега должна быть 16 байт"
            print(f"  [{msg_id}] OK | len(M)={len(plaintext)}, len(C+T)={len(ciphertext)}")

            # Негативные проверки (на непустом сообщении)
            if msg_id == "utf8":
                # 1. Порча байта шифртекста
                try:
                    cipher.decrypt(nonce, flip_byte(ciphertext, 0), aad)
                    raise AssertionError("Должно упасть при изменении шифртекста")
                except InvalidTag:
                    pass

                # 2. Порча последнего байта (тега)
                try:
                    cipher.decrypt(nonce, flip_byte(ciphertext, -1), aad)
                    raise AssertionError("Должно упасть при изменении тега")
                except InvalidTag:
                    pass

                # 3. Изменение AAD
                try:
                    cipher.decrypt(nonce, ciphertext, aad + b"_bad")
                    raise AssertionError("Должно упасть при изменении AAD")
                except InvalidTag:
                    pass

                # 4. Неверный nonce
                try:
                    cipher.decrypt(flip_byte(nonce, 0), ciphertext, aad)
                    raise AssertionError("Должно упасть при неверном nonce")
                except InvalidTag:
                    pass

                # 5. Неверный ключ
                wrong_cipher = AESGCM(AESGCM.generate_key(256)) if "AES" in algo_name else ChaCha20Poly1305(ChaCha20Poly1305.generate_key())
                try:
                    wrong_cipher.decrypt(nonce, ciphertext, aad)
                    raise AssertionError("Должно упасть при неверном ключе")
                except InvalidTag:
                    pass

        print(f"  Негативные проверки {algo_name} пройдены: неподтвержденные данные отклонены.")


def run_kex_and_signatures():
    print("\n--- Задание 2: X25519, HKDF, HMAC-SHA256 и Ed25519 ---")

    # 1. Согласование ключей X25519
    alice_priv = x25519.X25519PrivateKey.generate()
    bob_priv = x25519.X25519PrivateKey.generate()

    alice_shared = alice_priv.exchange(bob_priv.public_key())
    bob_shared = bob_priv.exchange(alice_priv.public_key())
    assert alice_shared == bob_shared, "Общие секреты X25519 не совпали"
    print("1. X25519: общие секреты совпали.")

    # 2. Вывод ключей через HKDF-SHA256 с разделением по info
    salt = os.urandom(16)

    def derive_keys(shared_secret: bytes):
        k_aead = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"lab5-aead-key"
        ).derive(shared_secret)

        k_hmac = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"lab5-hmac-key"
        ).derive(shared_secret)
        return k_aead, k_hmac

    alice_aead, alice_hmac = derive_keys(alice_shared)
    bob_aead, bob_hmac = derive_keys(bob_shared)

    assert alice_aead == bob_aead and alice_hmac == bob_hmac, "Ключи одного назначения должны совпадать"
    assert alice_aead != alice_hmac, "Ключи разных назначений не должны совпадать"
    print("2. HKDF-SHA256: ключи разделены по контексту (info) и совпали у обеих сторон.")

    # 3. HMAC-SHA256
    payload = b"important control command"
    tag = hmac.new(alice_hmac, payload, hashlib.sha256).digest()

    # Проверка корректного тега
    expected_tag = hmac.new(bob_hmac, payload, hashlib.sha256).digest()
    assert hmac.compare_digest(tag, expected_tag), "HMAC должен пройти проверку"

    # Отказ при изменении сообщения и неверном ключе
    bad_msg_tag = hmac.new(bob_hmac, flip_byte(payload, 2), hashlib.sha256).digest()
    assert not hmac.compare_digest(tag, bad_msg_tag), "HMAC не должен проходить при изменении текста"

    bad_key_tag = hmac.new(os.urandom(32), payload, hashlib.sha256).digest()
    assert not hmac.compare_digest(tag, bad_key_tag), "HMAC не должен проходить при неверном ключе"
    print("3. HMAC-SHA256: проверка и отказы при подмене отработали штатно.")

    # 4. Цифровая подпись Ed25519
    sign_priv = ed25519.Ed25519PrivateKey.generate()
    sign_pub = sign_priv.public_key()

    signature = sign_priv.sign(payload)
    sign_pub.verify(signature, payload)  # Не бросает исключение, если всё ок

    try:
        sign_pub.verify(signature, flip_byte(payload, 0))
        raise AssertionError("Подпись не должна проходить на измененном сообщении")
    except InvalidSignature:
        pass

    other_pub = ed25519.Ed25519PrivateKey.generate().public_key()
    try:
        other_pub.verify(signature, payload)
        raise AssertionError("Подпись не должна проходить с чужим открытым ключом")
    except InvalidSignature:
        pass

    print("4. Ed25519: подпись подтверждена, подмена сообщения и ключа отклонены.")


if __name__ == "__main__":
    run_aead_experiments()
    run_kex_and_signatures()
