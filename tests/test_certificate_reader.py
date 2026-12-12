import datetime
from pathlib import Path
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from certificate_reader import (
    CertificateReadError,
    extract_certificate_info,
    load_certificate,
)


def make_test_certificate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Course Demo"),
        x509.NameAttribute(NameOID.COMMON_NAME, "viewer-test.local"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert


class CertificateReaderTests(unittest.TestCase):
    def test_load_pem_certificate(self):
        cert = make_test_certificate()
        pem = cert.public_bytes(serialization.Encoding.PEM)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.pem"
            path.write_bytes(pem)
            loaded = load_certificate(path)
            self.assertEqual(loaded.serial_number, cert.serial_number)

    def test_load_der_certificate(self):
        cert = make_test_certificate()
        der = cert.public_bytes(serialization.Encoding.DER)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.der"
            path.write_bytes(der)
            loaded = load_certificate(path)
            self.assertEqual(loaded.serial_number, cert.serial_number)

    def test_sha256_fingerprint_is_present(self):
        info = extract_certificate_info(make_test_certificate())
        self.assertEqual(len(info["SHA-256 Fingerprint"].split(":")), 32)

    def test_rsa_key_details(self):
        info = extract_certificate_info(make_test_certificate())
        self.assertEqual(info["Public Key Algorithm"], "RSA")
        self.assertEqual(info["Public Key Size"], "2048 bits")

    def test_current_date_status(self):
        info = extract_certificate_info(make_test_certificate())
        self.assertEqual(info["Date Status"], "WITHIN DATE VALIDITY")

    def test_empty_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "empty.pem"
            path.write_bytes(b"")
            with self.assertRaises(CertificateReadError):
                load_certificate(path)

    def test_invalid_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "invalid.pem"
            path.write_text("this is not a certificate", encoding="utf-8")
            with self.assertRaises(CertificateReadError):
                load_certificate(path)

    def test_missing_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "missing.pem"
            with self.assertRaises(CertificateReadError):
                load_certificate(path)

    def test_expired_certificate_status(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired.local")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=30))
            .not_valid_after(now - datetime.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        info = extract_certificate_info(cert, now=now)
        self.assertEqual(info["Date Status"], "EXPIRED")

    def test_self_signed_subject_matches_issuer(self):
        cert = make_test_certificate()
        self.assertEqual(cert.subject, cert.issuer)


if __name__ == "__main__":
    unittest.main()