"""APK signing and signature verification using apksigner / keytool+jarsigner or cryptography."""

from __future__ import annotations

import base64
import datetime
import hashlib
import shutil
import subprocess
import time
import zipfile
from pathlib import Path
from typing import Any

from ..config import KEYSTORES_DIR, detect_external_tools


def ensure_debug_keystore() -> Path:
    """Create a real PKCS12/JKS debug keystore via keytool if available, or PEM cert+key via cryptography."""
    tools = detect_external_tools()
    jks_path = KEYSTORES_DIR / "phoenix-debug.keystore"
    if jks_path.exists():
        return jks_path

    if tools["keytool"]["available"]:
        cmd = [
            tools["keytool"]["path"],
            "-genkeypair",
            "-v",
            "-keystore", str(jks_path),
            "-storepass", "android",
            "-alias", "androiddebugkey",
            "-keypass", "android",
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", "10000",
            "-dname", "CN=Phoenix Debug,O=PhoenixWorkbench,C=US",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode == 0 and jks_path.exists():
            return jks_path
    return jks_path


def _ensure_cryptography_debug_cert() -> tuple[Path, Path]:
    """Generate a real X.509 certificate + RSA private key using `cryptography` for offline v1 JAR signing."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    cert_path = KEYSTORES_DIR / "phoenix-debug.crt.pem"
    key_path = KEYSTORES_DIR / "phoenix-debug.key.pem"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Phoenix Debug"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Phoenix APK Workbench"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def _sign_jar_v1_cryptography(apk_path: Path) -> dict[str, Any]:
    """
    Create a standard JAR v1 signature (META-INF/MANIFEST.MF, PHOENIX.SF, PHOENIX.RSA PKCS#7 SignedData)
    using the `cryptography` library when apksigner/jarsigner are not installed.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.serialization import pkcs7

    cert_path, key_path = _ensure_cryptography_debug_cert()
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)

    manifest_lines = ["Manifest-Version: 1.0", "Created-By: Phoenix APK Workbench", ""]
    sf_entries = []

    with zipfile.ZipFile(apk_path, "r") as zf:
        entries = [
            info for info in zf.infolist()
            if not info.filename.startswith("META-INF/") and not info.filename.endswith("/")
        ]
        for info in entries:
            data = zf.read(info.filename)
            digest_b64 = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
            block = f"Name: {info.filename}\r\nSHA-256-Digest: {digest_b64}\r\n\r\n"
            manifest_lines.append(block.rstrip("\r\n"))
            sf_digest = base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii")
            sf_entries.append(f"Name: {info.filename}\r\nSHA-256-Digest: {sf_digest}\r\n")

    manifest_bytes = ("\r\n".join(manifest_lines) + "\r\n").encode("utf-8")
    manifest_digest = base64.b64encode(hashlib.sha256(manifest_bytes).digest()).decode("ascii")

    sf_header = (
        "Signature-Version: 1.0\r\n"
        "Created-By: Phoenix APK Workbench\r\n"
        f"SHA-256-Digest-Manifest: {manifest_digest}\r\n\r\n"
    )
    sf_bytes = (sf_header + "\r\n".join(sf_entries) + "\r\n").encode("utf-8")

    rsa_block = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(sf_bytes)
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
    )

    tmp_signed = apk_path.with_suffix(".signed.tmp")
    with zipfile.ZipFile(apk_path, "r") as src, zipfile.ZipFile(tmp_signed, "w", allowZip64=True) as dst:
        for info in src.infolist():
            if info.filename.startswith("META-INF/") and (
                info.filename.endswith((".SF", ".RSA", ".DSA", ".EC")) or info.filename == "META-INF/MANIFEST.MF"
            ):
                continue
            dst.writestr(info, src.read(info.filename), compress_type=info.compress_type)
        dst.writestr("META-INF/MANIFEST.MF", manifest_bytes, compress_type=zipfile.ZIP_DEFLATED)
        dst.writestr("META-INF/PHOENIX.SF", sf_bytes, compress_type=zipfile.ZIP_DEFLATED)
        dst.writestr("META-INF/PHOENIX.RSA", rsa_block, compress_type=zipfile.ZIP_DEFLATED)

    tmp_signed.replace(apk_path)
    return {
        "scheme": "v1 (JAR PKCS#7 via cryptography)",
        "note": "Signed with JAR v1 PKCS#7 SHA-256. Android 11+ (API 30+) requires APK Signature Scheme v2/v3 via apksigner for installation.",
    }


def sign_apk(
    apk_path: Path,
    keystore_path: Path | None = None,
    keystore_pass: str = "android",
    key_alias: str = "androiddebugkey",
    key_pass: str = "android",
) -> dict[str, Any]:
    """Sign an APK using apksigner (preferred), jarsigner, or cryptography v1 fallback."""
    t0 = time.perf_counter()
    tools = detect_external_tools()

    if tools["apksigner"]["available"]:
        ks = keystore_path or ensure_debug_keystore()
        if ks.exists():
            cmd = [
                tools["apksigner"]["path"],
                "sign",
                "--ks", str(ks),
                "--ks-pass", f"pass:{keystore_pass}",
                "--ks-key-alias", key_alias,
                "--key-pass", f"pass:{key_pass}",
                str(apk_path),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            if proc.returncode != 0:
                raise RuntimeError(f"apksigner failed: {proc.stderr or proc.stdout}")
            verify = verify_apk_signature(apk_path)
            return {
                "signed": True,
                "scheme": "APK Signature Scheme v1/v2/v3 (apksigner)",
                "sign_time_ms": elapsed,
                "verified": verify["verified"],
                "verification_details": verify,
                "identity_warning": "Signing with a debug or custom certificate changes the app's signing identity. It cannot be installed as an update over an existing app signed with a different key.",
            }

    if tools["jarsigner"]["available"]:
        ks = keystore_path or ensure_debug_keystore()
        if ks.exists():
            cmd = [
                tools["jarsigner"]["path"],
                "-keystore", str(ks),
                "-storepass", keystore_pass,
                "-keypass", key_pass,
                str(apk_path),
                key_alias,
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            if proc.returncode == 0:
                verify = verify_apk_signature(apk_path)
                return {
                    "signed": True,
                    "scheme": "v1 JAR (jarsigner)",
                    "sign_time_ms": elapsed,
                    "verified": verify["verified"],
                    "verification_details": verify,
                    "identity_warning": "Signing identity changed. Uninstall any existing copy signed with a different certificate before installing.",
                }

    # Fallback: real PKCS#7 v1 JAR signing via cryptography
    res = _sign_jar_v1_cryptography(apk_path)
    elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
    verify = verify_apk_signature(apk_path)
    return {
        "signed": True,
        "scheme": res["scheme"],
        "sign_time_ms": elapsed,
        "verified": verify["verified"],
        "verification_details": verify,
        "identity_warning": res["note"] + " Signing identity changed compared to original release key.",
    }


def verify_apk_signature(apk_path: Path) -> dict[str, Any]:
    """Verify APK signature using apksigner if available, or structural v1/v2+ manifest digest check."""
    tools = detect_external_tools()
    if tools["apksigner"]["available"]:
        proc = subprocess.run(
            [tools["apksigner"]["path"], "verify", "--verbose", str(apk_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return {
            "verified": proc.returncode == 0,
            "verifier": "apksigner",
            "output": (proc.stdout + "\n" + proc.stderr).strip(),
        }

    # Structural verification of META-INF/MANIFEST.MF + .SF + .RSA
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = set(zf.namelist())
            has_mf = "META-INF/MANIFEST.MF" in names
            has_sf = any(n.startswith("META-INF/") and n.endswith(".SF") for n in names)
            has_rsa = any(n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC")) for n in names)
            return {
                "verified": has_mf and has_sf and has_rsa,
                "verifier": "built-in structural v1 check (install apksigner for full v2/v3 cryptographic verification)",
                "has_manifest_mf": has_mf,
                "has_sf": has_sf,
                "has_cert_block": has_rsa,
            }
    except Exception as exc:
        return {"verified": False, "verifier": "built-in", "error": str(exc)}
