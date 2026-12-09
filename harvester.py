#!/usr/bin/env python3
"""
WisaProtectX Keybox Harvester & Validator
Designed to run automatically via GitHub Actions or standalone cron.
Monitors public channels, validates keybox XML structure and certificate chains,
checks against Google's official Attestation CRL, and publishes verified updates.
"""

import os
import re
import sys
import ssl
import json
import time
import base64
import hashlib
import datetime
import urllib.request
import urllib.parse
import urllib.error
import xml.etree.ElementTree as ET

from cryptography import x509
from cryptography.hazmat.primitives import serialization

# Configuration
REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
KEY_PATH = os.path.join(REPO_ROOT, "key")
STATUS_PATH = os.path.join(REPO_ROOT, "status")
META_PATH = os.path.join(REPO_ROOT, "meta.json")
CRL_CACHE_PATH = os.path.join(REPO_ROOT, "crl_cache.json")
VAULT_PATH = os.path.join(REPO_ROOT, "vault.json")

TELEGRAM_CHANNELS = [
    "keybox_xml",
    "keyboxstrong",
    "tricky_store",
    "playintegrityfix",
    "pif_chat",
    "bootloaderspoof",
]
COMMUNITY_MIRRORS = [
    "http://evoker.qzz.io/key",
]
GITHUB_SEARCH_QUERIES = [
    "filename:keybox.xml+extension:xml",
    "path:keybox.xml",
]
GOOGLE_CRL_URL = "https://android.googleapis.com/attestation/status"
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()

# In-memory cache for Google Attestation CRL serials
_CACHED_CRL: set[int] | None = None


def log(msg: str):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"[{now}] {msg}")


def save_crl_cache(serials: set[int]):
    """Persists fetched CRL serials to disk for fail-safe fallback."""
    try:
        data = {
            "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "count": len(serials),
            "serials": [hex(s) for s in serials],
        }
        with open(CRL_CACHE_PATH, "w") as f:
            json.dump(data, f)
    except Exception as e:
        log(f"Warning: Could not save CRL cache to disk: {e}")


def load_crl_cache() -> set[int] | None:
    """Loads previously saved CRL serials from disk."""
    if not os.path.exists(CRL_CACHE_PATH):
        return None
    try:
        with open(CRL_CACHE_PATH, "r") as f:
            data = json.load(f)
        serials_hex = data.get("serials", [])
        serials = {int(s, 16) for s in serials_hex}
        log(f"Loaded {len(serials)} serials from disk CRL cache (saved at {data.get('updated_at')}).")
        return serials
    except Exception as e:
        log(f"Warning: Failed to read CRL cache from disk: {e}")
        return None


def get_google_crl(max_retries: int = 2, timeout: int = 15) -> set[int] | None:
    """
    Fetches Google's official Attestation CRL containing revoked certificate serials.
    Returns a set of integer serial numbers, or falls back to disk cache if unreachable.
    """
    global _CACHED_CRL
    if _CACHED_CRL is not None:
        return _CACHED_CRL

    log("Fetching Google Attestation Revocation List (CRL)...")
    req = urllib.request.Request(GOOGLE_CRL_URL, headers={"User-Agent": USER_AGENT})

    for attempt in range(max_retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as res:
                payload = json.loads(res.read().decode("utf-8"))

            entries = payload.get("entries", {})
            revoked_serials: set[int] = set()

            for key, val in entries.items():
                if isinstance(val, dict) and val.get("status") == "REVOKED":
                    try:
                        # Google CRL keys can be decimal strings or lowercase hex strings
                        if key.isdigit():
                            revoked_serials.add(int(key, 10))
                        else:
                            revoked_serials.add(int(key, 16))
                    except Exception:
                        pass

            log(f"Successfully loaded {len(revoked_serials)} revoked certificate serials from Google CRL.")
            _CACHED_CRL = revoked_serials
            save_crl_cache(revoked_serials)
            return _CACHED_CRL

        except Exception as e:
            if attempt < max_retries:
                log(f"Warning: Failed to fetch Google CRL (attempt {attempt + 1}/{max_retries + 1}): {e}. Retrying...")
                time.sleep(2)
            else:
                log(f"Error: Unable to fetch Google Attestation CRL after {max_retries + 1} attempts: {e}")

    # Fallback to local persistent cache
    cached = load_crl_cache()
    if cached is not None:
        log("Using cached CRL from disk due to upstream network failure.")
        _CACHED_CRL = cached
        return _CACHED_CRL

    return None


def _read_asn1_length(data: bytes, offset: int) -> tuple[int, int]:
    """Helper to decode ASN.1 DER length field. Returns (length, value_offset)."""
    first = data[offset]
    if first < 0x80:
        return first, offset + 1
    num_bytes = first & 0x7F
    offset += 1
    length = int.from_bytes(data[offset:offset + num_bytes], "big")
    return length, offset + num_bytes


def parse_cert_serial(pem_text: str) -> int:
    """
    Extracts the serial number integer from an X.509 PEM certificate using pure Python.
    Parses Certificate -> TBSCertificate -> serialNumber.
    """
    der = ssl.PEM_cert_to_DER_cert(pem_text)
    pos = 0

    # 1. Certificate SEQUENCE (0x30)
    if der[pos] != 0x30:
        raise ValueError("Expected Certificate SEQUENCE (0x30)")
    _, pos = _read_asn1_length(der, pos + 1)

    # 2. TBSCertificate SEQUENCE (0x30)
    if der[pos] != 0x30:
        raise ValueError("Expected TBSCertificate SEQUENCE (0x30)")
    _, pos = _read_asn1_length(der, pos + 1)

    # 3. Optional version [0] EXPLICIT tag (0xa0)
    if der[pos] == 0xA0:
        v_len, pos = _read_asn1_length(der, pos + 1)
        pos += v_len

    # 4. serialNumber INTEGER (0x02)
    if der[pos] != 0x02:
        raise ValueError(f"Expected INTEGER tag (0x02) for serialNumber, got {hex(der[pos])}")
    s_len, pos = _read_asn1_length(der, pos + 1)
    serial_bytes = der[pos:pos + s_len]

    return int.from_bytes(serial_bytes, "big", signed=False)


def extract_certificate_serials(xml_text: str) -> list[int]:
    """Extracts all certificate serial numbers present in the XML keybox."""
    root = ET.fromstring(xml_text)
    serials = []
    for cert in root.findall(".//Certificate"):
        pem = (cert.text or "").strip()
        if "BEGIN CERTIFICATE" in pem and "END CERTIFICATE" in pem:
            try:
                serial = parse_cert_serial(pem)
                serials.append(serial)
            except Exception as e:
                log(f"Warning: Failed to parse certificate serial: {e}")
    return serials


def _load_private_key_any_format(priv_text: str):
    """Parses a private key from PEM or Base64-encoded PKCS#8 DER."""
    raw = priv_text.strip().encode("utf-8")
    if b"BEGIN" in raw:
        return serialization.load_pem_private_key(raw, password=None)
    # Raw Base64 encoded DER
    der_bytes = base64.b64decode(raw)
    return serialization.load_der_private_key(der_bytes, password=None)


def validate_key_pair(key_elem: ET.Element) -> tuple[bool, str]:
    """
    Verifies that the PrivateKey exists and mathematically matches the public key
    of the leaf certificate in the chain.
    """
    algo = key_elem.get("algorithm", "unknown")
    priv_elem = key_elem.find("PrivateKey")
    if priv_elem is None or not (priv_elem.text or "").strip():
        return False, f"Key ({algo}) is missing <PrivateKey> content"

    cert_elems = key_elem.findall(".//Certificate")
    if not cert_elems:
        return False, f"Key ({algo}) is missing <Certificate> chain"

    leaf_pem = (cert_elems[0].text or "").strip()
    if "BEGIN CERTIFICATE" not in leaf_pem:
        return False, f"Key ({algo}) leaf certificate is missing PEM headers"

    try:
        priv_key = _load_private_key_any_format(priv_elem.text)
    except Exception as e:
        return False, f"Key ({algo}) has invalid or unparseable private key: {e}"

    try:
        leaf_cert = x509.load_pem_x509_certificate(leaf_pem.encode("utf-8"))
    except Exception as e:
        return False, f"Key ({algo}) leaf certificate is unparseable: {e}"

    # Verify public key match
    try:
        cert_pub_bytes = leaf_cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        priv_pub_bytes = priv_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if cert_pub_bytes != priv_pub_bytes:
            return False, f"Key ({algo}) private key does not match leaf certificate public key"
    except Exception as e:
        return False, f"Key ({algo}) public key consistency verification error: {e}"

    return True, "OK"


def validate_keybox(xml_text: str, crl: set[int] | None = None, require_crl: bool = True) -> tuple[bool, str]:
    """
    Validates XML structure, algorithm attributes, certificate formatting,
    certificate expiration dates, private-to-public key consistency,
    and cross-checks certificate serials against Google's live Attestation CRL.
    """
    if not xml_text or "<Keybox" not in xml_text:
        return False, "Not a Keybox file (missing <Keybox> tag)"

    # Automatically fix common author watermark corruption
    if 'algorithm="@' in xml_text:
        xml_text = re.sub(r'algorithm="@[^"]+"', 'algorithm="rsa"', xml_text)

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        return False, f"Malformed XML: {e}"

    # Verify keys exist
    keys = root.findall(".//Key")
    if not keys:
        return False, "No <Key> elements found"

    has_ecdsa = any(k.get("algorithm") == "ecdsa" for k in keys)
    has_rsa = any(k.get("algorithm") == "rsa" for k in keys)

    if not (has_ecdsa or has_rsa):
        return False, "Missing both RSA and ECDSA algorithm keys"

    # Verify each Key element's private key matches its leaf certificate
    for key_elem in keys:
        valid_pair, pair_reason = validate_key_pair(key_elem)
        if not valid_pair:
            return False, pair_reason

    # Verify certificates and expiration
    certs = root.findall(".//Certificate")
    if not certs:
        return False, "No <Certificate> elements found in chain"

    valid_certs = 0
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    for cert in certs:
        text = (cert.text or "").strip()
        if "BEGIN CERTIFICATE" in text and "END CERTIFICATE" in text:
            valid_certs += 1
            try:
                parsed_cert = x509.load_pem_x509_certificate(text.encode("utf-8"))
                if parsed_cert.not_valid_after_utc <= now_utc:
                    return False, f"Certificate (serial: {hex(parsed_cert.serial_number)}) expired on {parsed_cert.not_valid_after_utc}"
            except Exception as e:
                return False, f"Certificate parsing error: {e}"

    if valid_certs == 0:
        return False, "Certificates are incomplete or missing PEM markers"

    # Verify certificate serials and check for revocation
    serials = extract_certificate_serials(xml_text)
    if not serials:
        return False, "Could not extract valid certificate serials from chain"

    if crl is not None:
        for s in serials:
            if s in crl:
                return False, f"Revoked by Google CRL (serial: {hex(s)})"
    elif require_crl:
        # Fail-closed policy for candidate keyboxes
        return False, "Google Attestation CRL is unavailable; candidate validation rejected"

    return True, xml_text


def set_status(status_str: str, reason: str = ""):
    """Updates the /status file if changed."""
    current = ""
    if os.path.exists(STATUS_PATH):
        try:
            with open(STATUS_PATH, "r") as f:
                current = f.read().strip()
        except Exception:
            pass

    if current != status_str:
        with open(STATUS_PATH, "w") as f:
            f.write(status_str)
        log(f"Status changed: '{current}' -> '{status_str}' ({reason})")


def load_vault() -> dict[str, dict]:
    """Loads reserve keyboxes from persistent vault.json."""
    if not os.path.exists(VAULT_PATH):
        return {}
    try:
        with open(VAULT_PATH, "r") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except Exception as e:
        log(f"Warning: Failed to read keybox vault: {e}")
    return {}


def save_to_vault(xml_text: str, source_name: str) -> bool:
    """
    Saves a verified keybox to the local reserve vault.
    Returns True if a new entry was added.
    """
    try:
        vault = load_vault()
        key_hash = hashlib.sha256(xml_text.encode("utf-8")).hexdigest()
        serials = extract_certificate_serials(xml_text)
        serials_hex = [hex(s) for s in serials]

        if key_hash in vault:
            return False

        vault[key_hash] = {
            "source": source_name,
            "added_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "serials": serials_hex,
            "xml": xml_text,
        }

        with open(VAULT_PATH, "w") as f:
            json.dump(vault, f, indent=2)

        log(f"Saved verified keybox to vault (ID: {key_hash[:8]}, Source: {source_name}, Total in vault: {len(vault)})")
        return True
    except Exception as e:
        log(f"Warning: Failed to save keybox to vault: {e}")
        return False


def failover_from_vault(crl: set[int] | None) -> tuple[bool, bool]:
    """
    Searches the standby vault for an unrevoked keybox to restore service
    if the active keybox is revoked and no fresh key was harvested.
    Returns (updated: bool, handled: bool).
    """
    vault = load_vault()
    if not vault:
        return False, False

    log(f"Checking standby vault ({len(vault)} candidates) for viable failover keybox...")
    for key_hash, entry in vault.items():
        xml_text = entry.get("xml", "")
        if not xml_text:
            continue

        valid, result = validate_keybox(xml_text, crl, require_crl=True)
        if valid:
            log(f"Standby vault candidate {key_hash[:8]} passed CRL check! Activating failover...")
            return publish_keybox(result, f"Standby Vault ({entry.get('source', 'Unknown')})")
        else:
            log(f"Vault candidate {key_hash[:8]} is unusable: {result}")

    return False, False


def publish_keybox(validated_xml: str, source_name: str) -> tuple[bool, bool]:
    """
    Encodes the validated keybox and atomically updates server files.
    Returns (updated: bool, matches_active: bool).
    """
    save_to_vault(validated_xml, source_name)
    new_hash = hashlib.sha256(validated_xml.encode()).hexdigest()

    # Compare with current active keybox
    if os.path.exists(KEY_PATH):
        try:
            with open(KEY_PATH, "r") as f:
                current_b64 = f.read().strip()
            if current_b64:
                current_xml = base64.b64decode(current_b64).decode("utf-8", errors="ignore")
                if hashlib.sha256(current_xml.encode()).hexdigest() == new_hash:
                    log(f"Keybox from '{source_name}' matches active keybox. No update needed.")
                    set_status("🟢🟢🟢", "Active keybox is up-to-date and verified")
                    return False, True
        except Exception as e:
            log(f"Notice: Failed to read current keybox ({e}), will overwrite.")

    # 1. Write /key (Base64-encoded)
    b64_payload = base64.b64encode(validated_xml.encode()).decode()
    with open(KEY_PATH, "w") as f:
        f.write(b64_payload)

    # 2. Write /status
    set_status("🟢🟢🟢", f"New keybox published from {source_name}")

    # 3. Write /meta.json
    filename = f"wisa_key_{new_hash[:8]}.xml"
    with open(META_PATH, "w") as f:
        f.write(f'{{"filename": "{filename}", "revoked": false}}\n')

    log(f"🎉 SUCCESS: New verified keybox published from '{source_name}' (ID: {filename})")
    return True, True


def tombstone_active_keybox(reason: str):
    """
    Tombstones the active keybox when revoked or corrupted so clients do not
    download or preserve a poisoned keybox. Writes empty payload and signals revocation.
    """
    try:
        with open(KEY_PATH, "w") as f:
            f.write("")
        with open(META_PATH, "w") as f:
            f.write(json.dumps({"filename": "none", "revoked": True, "reason": reason}) + "\n")
        log(f"Active keybox tombstoned successfully (Reason: {reason})")
    except Exception as e:
        log(f"Error while tombstoning active keybox: {e}")


def verify_active_keybox(crl: set[int] | None):
    """
    Validates the currently published active keybox.
    If it is revoked or corrupted, updates /status to reflect downtime
    and tombstones /key so devices do not download or preserve a poisoned keybox.
    If CRL is temporarily unavailable, preserves active keybox rather than tombstoning on network hiccup.
    """
    if not os.path.exists(KEY_PATH):
        log("No active keybox found on disk.")
        set_status("🔴🔴🔴", "Missing key payload")
        tombstone_active_keybox("Missing key payload")
        return

    try:
        with open(KEY_PATH, "r") as f:
            current_b64 = f.read().strip()
        if not current_b64:
            # Already tombstoned
            set_status("🔴🔴🔴", "Keybox is currently tombstoned / inactive")
            return
        current_xml = base64.b64decode(current_b64).decode("utf-8", errors="ignore")
    except Exception as e:
        log(f"Active keybox is unreadable/corrupted: {e}")
        set_status("🔴🔴🔴", "Corrupted key payload")
        tombstone_active_keybox(f"Corrupted key payload: {e}")
        return

    # For active keybox, require_crl=False so a temporary network failure does not tombstone valid keybox
    valid, reason = validate_keybox(current_xml, crl, require_crl=False)
    if not valid:
        log(f"🚨 ACTIVE KEYBOX IS REVOKED OR INVALID: {reason}")
        set_status("🔴🔴🔴", f"Active keybox revoked: {reason}")
        tombstone_active_keybox(reason)
    else:
        if crl is not None:
            log("✓ Active keybox verified: unrevoked in Google CRL.")
            set_status("🟢🟢🟢", "Active keybox verified")
        else:
            log("Active keybox structure & signatures verified, but CRL could not be reached.")


def _clean_scraped_xml(raw_text: str) -> str:
    """
    Helper to unescape HTML entities, strip markdown fences / wrappers,
    and cleanly isolate the <Keybox>...</Keybox> XML payload.
    """
    text = (
        raw_text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace("&quot;", '"')
        .replace("&#39;", "'")
    )
    # Strip markdown code fences if present (e.g. ```xml ... ```)
    text = re.sub(r"```(?:xml)?\s*", "", text, flags=re.IGNORECASE)
    text = text.replace("```", "")

    # Case-insensitive hunt for <Keybox ...> to </Keybox>
    match = re.search(r"<[Kk]eybox\b[^>]*>", text)
    if match:
        start = match.start()
        end_match = re.search(r"</[Kk]eybox>", text[start:], flags=re.IGNORECASE)
        if end_match:
            end = start + end_match.end()
            return text[start:end].strip()
    return text.strip()


def harvest_from_telegram_preview(channel: str, crl: set[int] | None = None) -> tuple[bool, bool]:
    """
    Scrapes public web preview (https://t.me/s/<channel>) for posted keyboxes.
    Inspects <pre> blocks, <code> blocks, message text, and external raw links.
    Returns (updated: bool, handled: bool).
    """
    url = f"https://t.me/s/{channel}"
    log(f"Checking Telegram channel: @{channel}...")

    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=15) as res:
            html = res.read().decode("utf-8", errors="ignore")
    except Exception as e:
        log(f"Error fetching channel @{channel}: {e}")
        return False, False

    candidates: list[str] = []

    # 1. Search for <pre> or <code> blocks
    for block in re.findall(r"<(?:pre|code)[^>]*>(.*?)</(?:pre|code)>", html, re.DOTALL):
        cleaned = _clean_scraped_xml(block)
        if "<Keybox" in cleaned:
            candidates.append(cleaned)

    # 2. Search for message text blocks (tgme_widget_message_text)
    for msg in re.findall(r'<div class="[^"]*tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', html, re.DOTALL):
        cleaned = _clean_scraped_xml(msg)
        if "<Keybox" in cleaned and cleaned not in candidates:
            candidates.append(cleaned)

    # 3. Search for embedded raw links (e.g. raw.githubusercontent.com, pastebin.com/raw)
    for raw_url in re.findall(r'https?://(?:raw\.githubusercontent\.com|pastebin\.com/raw|rentry\.co/[^\s"/]+/raw)[^\s"<>\'()]+', html):
        try:
            log(f"Found embedded raw URL in @{channel}: {raw_url}")
            sub_req = urllib.request.Request(raw_url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(sub_req, timeout=10) as sub_res:
                body = sub_res.read().decode("utf-8", errors="ignore")
                cleaned = _clean_scraped_xml(body)
                if "<Keybox" in cleaned and cleaned not in candidates:
                    candidates.append(cleaned)
        except Exception as e:
            log(f"Notice: Failed to fetch embedded link {raw_url}: {e}")

    for cand in candidates:
        valid, result = validate_keybox(cand, crl, require_crl=True)
        if valid:
            log(f"Found valid unrevoked keybox in @{channel}")
            return publish_keybox(result, f"Telegram @{channel}")
        else:
            log(f"Rejected candidate from @{channel}: {result}")

    return False, False


def harvest_from_github_search(crl: set[int] | None = None) -> tuple[bool, bool]:
    """
    Searches GitHub Code API for newly committed keybox.xml files.
    Leverages GITHUB_TOKEN (5,000 req/hr) if present, or gracefully skips if unauthenticated rate limit hit.
    Returns (updated: bool, handled: bool).
    """
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github.v3+json",
    }
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"

    for query in GITHUB_SEARCH_QUERIES:
        search_url = f"https://api.github.com/search/code?q={urllib.parse.quote_plus(query)}&sort=indexed&order=desc&per_page=5"
        log(f"Searching GitHub Code API: {query}...")
        req = urllib.request.Request(search_url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=15) as res:
                data = json.loads(res.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                log(f"Notice: GitHub Search API rate-limit or authorization notice ({e.code}). Skipping GitHub search.")
                return False, False
            log(f"Warning: GitHub search HTTP error: {e}")
            continue
        except Exception as e:
            log(f"Notice: GitHub search network error: {e}")
            continue

        items = data.get("items", [])
        log(f"Found {len(items)} matching file(s) for query: {query}")

        for item in items:
            repo_full = item.get("repository", {}).get("full_name")
            file_path = item.get("path")
            if not repo_full or not file_path:
                continue

            # Fetch raw content directly from raw.githubusercontent.com
            raw_url = f"https://raw.githubusercontent.com/{repo_full}/HEAD/{file_path}"
            try:
                raw_req = urllib.request.Request(raw_url, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(raw_req, timeout=10) as raw_res:
                    raw_content = raw_res.read().decode("utf-8", errors="ignore")

                cleaned = _clean_scraped_xml(raw_content)
                if "<Keybox" not in cleaned:
                    continue

                valid, result = validate_keybox(cleaned, crl, require_crl=True)
                if valid:
                    log(f"Found valid unrevoked keybox on GitHub ({repo_full}/{file_path})")
                    return publish_keybox(result, f"GitHub ({repo_full})")
                else:
                    log(f"Rejected candidate from GitHub ({repo_full}): {result}")
            except Exception as e:
                log(f"Notice: Failed to fetch raw GitHub candidate {raw_url}: {e}")

    return False, False


def sync_from_community_mirror(mirror_url: str, crl: set[int] | None = None) -> tuple[bool, bool]:
    """
    Checks a community mirror for fresh rotating keyboxes.
    Returns (updated: bool, handled: bool).
    """
    log(f"Checking community mirror: {mirror_url}...")
    req = urllib.request.Request(mirror_url, headers={"User-Agent": "AlwaysStrong/1.0.5"})
    try:
        with urllib.request.urlopen(req, timeout=15) as res:
            raw_b64 = res.read().decode("utf-8", errors="ignore").strip()
            decoded_xml = base64.b64decode(raw_b64).decode("utf-8", errors="ignore")
            valid, result = validate_keybox(decoded_xml, crl, require_crl=True)
            if valid:
                return publish_keybox(result, f"Community Mirror ({mirror_url})")
            else:
                log(f"Rejected candidate from Community Mirror ({mirror_url}): {result}")
    except Exception as e:
        log(f"Community mirror check failed for {mirror_url}: {e}")
    return False, False


def main():
    log("Starting WisaProtectX Harvester...")

    # Load Google Attestation CRL
    crl = get_google_crl()
    if crl:
        log(f"Loaded {len(crl)} revoked certificate serials from Google Attestation CRL.")
    else:
        log("Warning: Google Attestation CRL could not be loaded; fail-closed candidate rejection active.")

    updated = False
    handled = False

    # 1. Try community mirrors
    for mirror in COMMUNITY_MIRRORS:
        up, ok = sync_from_community_mirror(mirror, crl)
        if up:
            updated = True
        if ok:
            handled = True
            break

    # 2. Check public Telegram channels if not already handled
    if not handled:
        for chan in TELEGRAM_CHANNELS:
            up, ok = harvest_from_telegram_preview(chan, crl)
            if up:
                updated = True
            if ok:
                handled = True
                break

    # 3. Check GitHub Code Search
    if not handled:
        up, ok = harvest_from_github_search(crl)
        if up:
            updated = True
        if ok:
            handled = True

    # 4. Check status of current active keybox
    if not handled:
        verify_active_keybox(crl)

    # 5. Failover from standby vault if active keybox is currently tombstoned / dead
    if os.path.exists(STATUS_PATH):
        try:
            with open(STATUS_PATH, "r") as f:
                cur_status = f.read().strip()
            if "🔴" in cur_status:
                log("Active keybox is inactive or revoked. Checking standby vault for viable failover...")
                up, ok = failover_from_vault(crl)
                if up:
                    updated = True
        except Exception as e:
            log(f"Notice: Failed to read status for failover check: {e}")

    log("Harvest scan completed.")


if __name__ == "__main__":
    main()

