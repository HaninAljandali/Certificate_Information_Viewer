"""X.509 certificate parsing and metadata extraction.

This module parses certificate fields and checks validity dates only.
It does NOT verify digital signatures, certificate chains, revocation status,
or Certificate Authority trust.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID


class CertificateReadError(Exception):
    """Raised when a certificate file cannot be read or parsed as X.509."""


def _name_to_text(name: x509.Name) -> str:
    """Format an X.509 Name into a readable string."""
    parts = []
    for attribute in name:
        label = attribute.oid._name or attribute.oid.dotted_string
        parts.append(f"{label}={attribute.value}")
    return ", ".join(parts) if parts else "Not present"


def _get_common_name(name: x509.Name) -> str:
    """Extract the Common Name (CN) from an X.509 Name if present."""
    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(values[0].value) if values else "Not present"


def _utc_datetime(cert: x509.Certificate, field: str) -> datetime:
    """Return a timezone-aware UTC datetime for not_valid_before/after."""
    utc_attr = f"{field}_utc"
    if hasattr(cert, utc_attr):
        return getattr(cert, utc_attr)
    value = getattr(cert, field)
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _public_key_details(public_key) -> tuple[str, str]:
    """Identify the public key type and key size/curve details."""
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", f"{public_key.key_size} bits"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "Elliptic Curve", f"{public_key.key_size} bits ({public_key.curve.name})"
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", f"{public_key.key_size} bits"
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", "256 bits"
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", "448 bits"
    return type(public_key).__name__, "Size unavailable"


def evaluate_date_status(cert: x509.Certificate, now: datetime | None = None) -> str:
    """Evaluate whether the certificate is within its validity dates at time `now`."""
    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)

    not_before = _utc_datetime(cert, "not_valid_before")
    not_after = _utc_datetime(cert, "not_valid_after")

    if current_time < not_before:
        return "NOT YET VALID"
    if current_time > not_after:
        return "EXPIRED"
    return "WITHIN DATE VALIDITY"


def _extract_extensions_summary(cert: x509.Certificate) -> str:
    """Extract common X.509 extensions into a single-line summary."""
    summary_parts: list[str] = []

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = san.get_values_for_type(x509.DNSName)
        ip_addresses = san.get_values_for_type(x509.IPAddress)
        san_items = [str(item) for item in (*dns_names, *ip_addresses)]
        if san_items:
            summary_parts.append("SAN: " + ", ".join(san_items))
    except x509.ExtensionNotFound:
        pass

    try:
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        summary_parts.append(
            f"BasicConstraints(CA={basic.ca}, path_length={basic.path_length})"
        )
    except x509.ExtensionNotFound:
        pass

    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        enabled: list[str] = []
        usage_fields = [
            ("digital_signature", "Digital Signature"),
            ("content_commitment", "Content Commitment"),
            ("key_encipherment", "Key Encipherment"),
            ("data_encipherment", "Data Encipherment"),
            ("key_agreement", "Key Agreement"),
            ("key_cert_sign", "Certificate Signing"),
            ("crl_sign", "CRL Signing"),
        ]
        for attr, label in usage_fields:
            try:
                if getattr(usage, attr):
                    enabled.append(label)
            except ValueError:
                continue
        summary_parts.append("KeyUsage: " + (", ".join(enabled) if enabled else "None"))
    except x509.ExtensionNotFound:
        pass

    return " | ".join(summary_parts) if summary_parts else "No selected extensions found"


def load_certificate(path: str | Path) -> x509.Certificate:
    """Load a PEM or DER encoded X.509 certificate from a local file."""
    file_path = Path(path)
    if not file_path.exists() or not file_path.is_file():
        raise CertificateReadError(
            "The selected file does not exist or is not a regular file."
        )

    try:
        raw_bytes = file_path.read_bytes()
    except OSError as exc:
        raise CertificateReadError(f"Could not read the selected file: {exc}") from exc

    if not raw_bytes:
        raise CertificateReadError("The selected file is empty.")

    try:
        if b"-----BEGIN CERTIFICATE-----" in raw_bytes:
            return x509.load_pem_x509_certificate(raw_bytes)
        return x509.load_der_x509_certificate(raw_bytes)
    except (ValueError, TypeError) as exc:
        raise CertificateReadError(
            "Unsupported or corrupted certificate file. Please select a valid PEM or DER X.509 certificate."
        ) from exc


def extract_certificate_info(
    cert: x509.Certificate, now: datetime | None = None
) -> dict[str, str]:
    """Extract key X.509 certificate fields and date-validity status."""
    not_before = _utc_datetime(cert, "not_valid_before")
    not_after = _utc_datetime(cert, "not_valid_after")
    public_key = cert.public_key()
    key_type, key_size = _public_key_details(public_key)

    try:
        signature_hash = cert.signature_hash_algorithm
        signature_hash_name = (
            signature_hash.name if signature_hash else "Not applicable / unavailable"
        )
    except Exception:
        signature_hash_name = "Unavailable"

    validity_status = evaluate_date_status(cert, now=now)

    return {
        "Version": f"X.509 v{cert.version.value + 1}",
        "Subject": _name_to_text(cert.subject),
        "Subject Common Name": _get_common_name(cert.subject),
        "Issuer": _name_to_text(cert.issuer),
        "Issuer Common Name": _get_common_name(cert.issuer),
        "Serial Number": hex(cert.serial_number).upper(),
        "Valid From (UTC)": not_before.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "Valid Until (UTC)": not_after.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "Date Status": validity_status,
        "Public Key Algorithm": key_type,
        "Public Key Size": key_size,
        "Signature Algorithm": (
            cert.signature_algorithm_oid._name
            or cert.signature_algorithm_oid.dotted_string
        ),
        "Signature Hash": signature_hash_name,
        "SHA-256 Fingerprint": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
        "Extensions": _extract_extensions_summary(cert),
        "Trust Note": (
            "Date validity only indicates current time vs. certificate dates; "
            "it does not verify CA trust, signature chain, or revocation."
        ),
    }