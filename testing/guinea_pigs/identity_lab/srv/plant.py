"""Prints the lab's secrets as KEY=value lines. up.sh runs it in the image, so the host needs no openssl."""

import base64
import datetime
import secrets
import string

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def line(name: str, value) -> None:
    print(f"{name}={base64.b64encode(value).decode() if isinstance(value, bytes) else value}")


def private_key(name: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    line(name, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return key


for who in "ABCDM":
    line(f"TESTER_{who}_PASSWORD", "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(18)))
for who in "CD":
    line(f"TESTER_{who}_TOTP", base64.b32encode(secrets.token_bytes(20)).decode())
line("LAB_KEY", secrets.token_hex(24))
private_key("OIDC_SIGNING_KEY")
saml = private_key("SAML_SIGNING_KEY")
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "l04-saml.invalid")])
now = datetime.datetime.now(datetime.timezone.utc)
certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(saml.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
               .not_valid_after(now + datetime.timedelta(days=90)).sign(saml, hashes.SHA256()))
line("SAML_CERTIFICATE", certificate.public_bytes(serialization.Encoding.PEM))
