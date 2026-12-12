"""Generate a self-signed X.509 certificate for local classroom demos."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

DEFAULT_OUTPUT = Path("demo_certificate.pem")


def build_demo_certificate(
    common_name: str = "demo.seng421.local",
    organization: str = "SENG421 Classroom Demo",
    days_valid: int = 90,
) -> x509.Certificate:
    """Create an in-memory self-signed X.509 certificate for testing/demos."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days_valid))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(common_name)]),
            critical=False,
        )
    )
    return builder.sign(private_key, hashes.SHA256())


def save_demo_certificate(output_path: Path = DEFAULT_OUTPUT) -> Path:
    """Write the demo certificate in PEM format to disk."""
    cert = build_demo_certificate()
    pem_bytes = cert.public_bytes(serialization.Encoding.PEM)
    output_path.write_bytes(pem_bytes)
    return output_path


if __name__ == "__main__":
    saved = save_demo_certificate()
    print(
        f"Created {saved} (self-signed classroom sample; not intended for production trust)."
    )