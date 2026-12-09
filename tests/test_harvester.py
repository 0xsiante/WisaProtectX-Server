import os
import sys
import json
import base64
import tempfile
import unittest
import datetime
from unittest.mock import patch, MagicMock

# Ensure repo root is on sys.path
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import harvester
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec


class TestHarvester(unittest.TestCase):

    def setUp(self):
        # Read current valid key payload if available
        self.key_path = os.path.join(REPO_ROOT, "key")
        self.valid_xml = None
        if os.path.exists(self.key_path):
            with open(self.key_path, "r") as f:
                content = f.read().strip()
                if content:
                    self.valid_xml = base64.b64decode(content).decode("utf-8")

    def test_crl_cache_save_and_load(self):
        """Test persisting and recovering revoked serials to/from disk cache."""
        test_serials = {0x12345678, 0xABCDEF, 12345}
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_file = os.path.join(tmpdir, "test_crl.json")
            with patch("harvester.CRL_CACHE_PATH", cache_file):
                harvester.save_crl_cache(test_serials)
                self.assertTrue(os.path.exists(cache_file))
                loaded = harvester.load_crl_cache()
                self.assertEqual(loaded, test_serials)

    def test_parse_cert_serial(self):
        """Test ASN.1 DER certificate serial parsing."""
        if not self.valid_xml:
            self.skipTest("No active key payload available to test serial extraction")

        serials = harvester.extract_certificate_serials(self.valid_xml)
        self.assertGreater(len(serials), 0)
        for s in serials:
            self.assertIsInstance(s, int)
            self.assertGreater(s, 0)

    def test_validate_keybox_with_valid_key(self):
        """Test validation on genuine unrevoked keybox."""
        if not self.valid_xml:
            self.skipTest("No active key payload available")

        # Empty CRL - key should pass
        valid, result = harvester.validate_keybox(self.valid_xml, crl=set(), require_crl=True)
        self.assertTrue(valid, f"Expected valid keybox, got error: {result}")

    def test_validate_keybox_detects_revocation(self):
        """Test that keybox is rejected if any cert serial is in the CRL."""
        if not self.valid_xml:
            self.skipTest("No active key payload available")

        serials = harvester.extract_certificate_serials(self.valid_xml)
        revoked_serial = serials[0]

        valid, reason = harvester.validate_keybox(self.valid_xml, crl={revoked_serial}, require_crl=True)
        self.assertFalse(valid)
        self.assertIn("Revoked by Google CRL", reason)

    def test_validate_keybox_fail_closed_when_crl_none(self):
        """Test fail-closed policy: candidate keybox is rejected if CRL is None and require_crl=True."""
        if not self.valid_xml:
            self.skipTest("No active key payload available")

        valid, reason = harvester.validate_keybox(self.valid_xml, crl=None, require_crl=True)
        self.assertFalse(valid)
        self.assertIn("CRL is unavailable", reason)

    def test_validate_keybox_detects_expired_cert(self):
        """Test that certificate expiration in the chain triggers validation failure."""
        # Generate an expired certificate
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        expired_date = now - datetime.timedelta(days=10)
        past_start = now - datetime.timedelta(days=100)

        subject = issuer = x509.Name([
            x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "Expired Test Cert"),
        ])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(9999999)
            .not_valid_before(past_start)
            .not_valid_after(expired_date)
            .sign(key, hashes.SHA256())
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        priv_pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

        expired_xml = f"""<?xml version="1.0"?>
<Keybox DeviceID="TestDevice">
  <Key algorithm="ecdsa">
    <PrivateKey format="pem">{priv_pem}</PrivateKey>
    <Certificate format="pem">{cert_pem}</Certificate>
  </Key>
</Keybox>"""

        valid, reason = harvester.validate_keybox(expired_xml, crl=set(), require_crl=False)
        self.assertFalse(valid)
        self.assertIn("expired", reason.lower())

    def test_validate_keybox_detects_mismatched_private_key(self):
        """Test that mismatched private key / leaf cert public key triggers failure."""
        key1 = ec.generate_private_key(ec.SECP256R1())
        key2 = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)

        subject = issuer = x509.Name([
            x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "Key1 Cert"),
        ])
        cert1 = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key1.public_key())
            .serial_number(12345)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .sign(key1, hashes.SHA256())
        )
        cert1_pem = cert1.public_bytes(serialization.Encoding.PEM).decode("utf-8")

        # Use key2's private key with cert1 (mismatch)
        mismatched_priv_pem = key2.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

        mismatched_xml = f"""<?xml version="1.0"?>
<Keybox DeviceID="TestDevice">
  <Key algorithm="ecdsa">
    <PrivateKey format="pem">{mismatched_priv_pem}</PrivateKey>
    <Certificate format="pem">{cert1_pem}</Certificate>
  </Key>
</Keybox>"""

        valid, reason = harvester.validate_keybox(mismatched_xml, crl=set(), require_crl=False)
        self.assertFalse(valid)
        self.assertIn("private key does not match leaf certificate public key", reason)

    def test_clean_scraped_xml(self):
        """Test unescaping HTML entities, stripping markdown code fences, and isolating <Keybox> elements."""
        raw_html = '<div>&lt;Keybox DeviceID="123"&gt;&lt;Key algorithm="rsa"&gt;test&lt;/Key&gt;&lt;/Keybox&gt;</div>'
        cleaned = harvester._clean_scraped_xml(raw_html)
        self.assertEqual(cleaned, '<Keybox DeviceID="123"><Key algorithm="rsa">test</Key></Keybox>')

        # Test markdown code fences
        fenced = "Here is the key:\n```xml\n<Keybox DeviceID=\"abc\">\n<Key algorithm=\"rsa\">test</Key>\n</Keybox>\n```"
        cleaned_fenced = harvester._clean_scraped_xml(fenced)
        self.assertEqual(cleaned_fenced, '<Keybox DeviceID="abc">\n<Key algorithm="rsa">test</Key>\n</Keybox>')

    def test_vault_save_and_failover(self):
        """Test persisting unrevoked keyboxes to vault.json and activating standby failover."""
        if not self.valid_xml:
            self.skipTest("No active key payload available")

        with tempfile.TemporaryDirectory() as tmpdir:
            test_vault = os.path.join(tmpdir, "vault.json")
            test_key = os.path.join(tmpdir, "key")
            test_status = os.path.join(tmpdir, "status")
            test_meta = os.path.join(tmpdir, "meta.json")

            with patch("harvester.VAULT_PATH", test_vault), \
                 patch("harvester.KEY_PATH", test_key), \
                 patch("harvester.STATUS_PATH", test_status), \
                 patch("harvester.META_PATH", test_meta):

                # 1. Save valid key to vault
                saved = harvester.save_to_vault(self.valid_xml, "Test Source")
                self.assertTrue(saved)
                vault_data = harvester.load_vault()
                self.assertEqual(len(vault_data), 1)

                # Duplicate should return False
                self.assertFalse(harvester.save_to_vault(self.valid_xml, "Duplicate"))

                # 2. Simulate active keybox failure and trigger failover from vault
                with open(test_status, "w") as f:
                    f.write("🔴🔴🔴")

                up, ok = harvester.failover_from_vault(crl=set())
                self.assertTrue(ok)
                self.assertTrue(os.path.exists(test_key))
                with open(test_key, "r") as f:
                    payload = f.read().strip()
                self.assertEqual(base64.b64decode(payload).decode("utf-8"), self.valid_xml)

    def test_tombstone_active_keybox(self):
        """Test tombstoning empties key file and updates meta.json."""
        with tempfile.TemporaryDirectory() as tmpdir:
            test_key = os.path.join(tmpdir, "key")
            test_meta = os.path.join(tmpdir, "meta.json")
            with open(test_key, "w") as f:
                f.write("initial_payload")

            with patch("harvester.KEY_PATH", test_key), patch("harvester.META_PATH", test_meta):
                harvester.tombstone_active_keybox("Testing CRL revocation")

                # Key must be empty
                with open(test_key, "r") as f:
                    self.assertEqual(f.read(), "")

                # Meta must have revoked: true
                with open(test_meta, "r") as f:
                    meta = json.load(f)
                    self.assertTrue(meta.get("revoked"))
                    self.assertEqual(meta.get("reason"), "Testing CRL revocation")


if __name__ == "__main__":
    unittest.main()
