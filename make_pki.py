import os
import json
import datetime
from ipaddress import IPv4Address
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

CERTS_DIR = "certs"


def save_key(key, path):
    with open(path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def save_cert(cert, path):
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def get_fingerprint(cert) -> str:
    der = cert.public_bytes(serialization.Encoding.DER)
    return hashes.Hash(hashes.SHA256()).finalize().hex() if False else __import__("hashlib").sha256(der).hexdigest()


def build_cert(
    subject_cn: str,
    pub_key,
    issuer_name: x509.Name,
    issuer_key,
    days_valid: int = 365,
    start_offset_days: int = -1,
    is_ca: bool = False,
    eku_oids=None,
    san_list=None,
):
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Lab5 Security"),
        x509.NameAttribute(NameOID.COMMON_NAME, subject_cn),
    ])

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(pub_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + datetime.timedelta(days=start_offset_days))
        .not_valid_after(now + datetime.timedelta(days=days_valid))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )

    if is_ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )

    if eku_oids:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku_oids), critical=False)

    if san_list:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_list), critical=False)

    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def main():
    os.makedirs(CERTS_DIR, exist_ok=True)
    report_table = []
    allowed_clients = {}

    # 1. Основной корневой CA
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Lab5 Security"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Lab5 Root CA"),
    ])
    ca_cert = build_cert("Lab5 Root CA", ca_key.public_key(), ca_name, ca_key, days_valid=3650, is_ca=True)
    save_key(ca_key, f"{CERTS_DIR}/ca.key")
    save_cert(ca_cert, f"{CERTS_DIR}/ca.crt")
    report_table.append(("Root CA", "ca.crt", "Корневой УЦ", ca_cert))

    # 2. Сертификат сервера (SAN: localhost и 127.0.0.1)
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_cert = build_cert(
        "localhost",
        srv_key.public_key(),
        ca_cert.subject,
        ca_key,
        eku_oids=[ExtendedKeyUsageOID.SERVER_AUTH],
        san_list=[x509.DNSName("localhost"), x509.IPAddress(IPv4Address("127.0.0.1"))],
    )
    save_key(srv_key, f"{CERTS_DIR}/server.key")
    save_cert(srv_cert, f"{CERTS_DIR}/server.crt")
    report_table.append(("Server", "server.crt", "Сервер (serverAuth)", srv_cert))

    # 3. Легитимные клиенты (reader и writer)
    for role in ["reader", "writer"]:
        cli_key = ec.generate_private_key(ec.SECP256R1())
        cli_cert = build_cert(
            f"client-{role}",
            cli_key.public_key(),
            ca_cert.subject,
            ca_key,
            eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
        )
        save_key(cli_key, f"{CERTS_DIR}/{role}.key")
        save_cert(cli_cert, f"{CERTS_DIR}/{role}.crt")
        report_table.append((f"Client ({role})", f"{role}.crt", f"Клиент с ролью {role}", cli_cert))
        allowed_clients[get_fingerprint(cli_cert)] = {"client_id": f"client-{role}", "role": role}

    # 4. Клиент с доверенным сертификатом, но НЕ добавленный в реестр ролей (для теста unknown client)
    unknown_key = ec.generate_private_key(ec.SECP256R1())
    unknown_cert = build_cert(
        "client-unregistered",
        unknown_key.public_key(),
        ca_cert.subject,
        ca_key,
        eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )
    save_key(unknown_key, f"{CERTS_DIR}/unregistered.key")
    save_cert(unknown_cert, f"{CERTS_DIR}/unregistered.crt")
    report_table.append(("Unregistered", "unregistered.crt", "Валидный TLS, но нет прав", unknown_cert))

    # 5. Негативный: подписанный чужим CA
    rogue_ca_key = ec.generate_private_key(ec.SECP256R1())
    rogue_ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Rogue CA")])
    rogue_cli_key = ec.generate_private_key(ec.SECP256R1())
    rogue_cli_cert = build_cert(
        "client-rogue",
        rogue_cli_key.public_key(),
        rogue_ca_name,
        rogue_ca_key,
        eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )
    save_key(rogue_cli_key, f"{CERTS_DIR}/untrusted_client.key")
    save_cert(rogue_cli_cert, f"{CERTS_DIR}/untrusted_client.crt")
    report_table.append(("Untrusted", "untrusted_client.crt", "Негативный: чужой CA", rogue_cli_cert))

    # 6. Негативный: просроченный сертификат клиента
    exp_key = ec.generate_private_key(ec.SECP256R1())
    exp_cert = build_cert(
        "client-expired",
        exp_key.public_key(),
        ca_cert.subject,
        ca_key,
        days_valid=-1,
        start_offset_days=-10,
        eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )
    save_key(exp_key, f"{CERTS_DIR}/expired_client.key")
    save_cert(exp_cert, f"{CERTS_DIR}/expired_client.crt")
    report_table.append(("Expired", "expired_client.crt", "Негативный: просрочен", exp_cert))

    # 7. Негативный: сервер с неверным SAN
    bad_srv_key = ec.generate_private_key(ec.SECP256R1())
    bad_srv_cert = build_cert(
        "wrong.local",
        bad_srv_key.public_key(),
        ca_cert.subject,
        ca_key,
        eku_oids=[ExtendedKeyUsageOID.SERVER_AUTH],
        san_list=[x509.DNSName("wrong.local")],
    )
    save_key(bad_srv_key, f"{CERTS_DIR}/bad_san_server.key")
    save_cert(bad_srv_cert, f"{CERTS_DIR}/bad_san_server.crt")
    report_table.append(("Bad SAN Server", "bad_san_server.crt", "Негативный: неверный SAN", bad_srv_cert))

    # Сохраняем реестр разрешенных клиентов для сервера
    with open(f"{CERTS_DIR}/allowed_clients.json", "w", encoding="utf-8") as f:
        json.dump(allowed_clients, f, indent=2, ensure_ascii=False)

    print(f"{'Субъект':<16} | {'Файл':<22} | {'Срок действия':<23} | {'SHA-256 отпечаток (DER)'}")
    print("-" * 115)
    for name, fname, desc, cert in report_table:
        valid_str = f"{cert.not_valid_before_utc:%Y-%m-%d}..{cert.not_valid_after_utc:%Y-%m-%d}"
        print(f"{name:<16} | {fname:<22} | {valid_str:<23} | {get_fingerprint(cert)}")


if __name__ == "__main__":
    main()
