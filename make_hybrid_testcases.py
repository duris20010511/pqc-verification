# make_hybrid_testcases.py
#
# 실무형에 최대한 근접한 체인 스토어 + 테스트 케이스 생성
#
# 체인 구조
#   Root CA
#     -> Classic Intermediate CA
#         -> classic leaf, catalyst leaf, bound leaf, chameleon base leaf
#     -> PQC Intermediate CA  PQC SPKI, classic signature by Root
#         -> chameleon delta leaf  PQC signature by PQC Intermediate
#         -> bound peer PQC leaf   PQC signature by PQC Intermediate
#
# 추가 생성 케이스
#   oqsprovider가 제공하는 hybrid 알고리즘 이름으로 OpenSSL이 직접 key, csr, cert를 생성
#   rsa 모드: rsa3072_mldsa44 leaf
#   ecdsa 모드: p256_mldsa44 leaf
#
# 실행 예시
#   python .\make_hybrid_testcases.py --mode rsa  --out .\testcases_outer_classic\case_rsa `
#     --openssl "C:\msys64\ucrt64\bin\openssl.exe" --openssl-modules-dir "C:\msys64\ucrt64\lib\ossl-modules" `
#     --openssl-extra-path "C:\msys64\ucrt64\bin"
#
#   python .\make_hybrid_testcases.py --mode ecdsa --out .\testcases_outer_classic\case_ecdsa `
#     --openssl "C:\msys64\ucrt64\bin\openssl.exe" --openssl-modules-dir "C:\msys64\ucrt64\lib\ossl-modules" `
#     --openssl-extra-path "C:\msys64\ucrt64\bin"

from __future__ import annotations

import os
import argparse
import hashlib
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple, List, Dict, Any

from asn1crypto import core, x509, algos, pem

from cryptography import x509 as cx509
from cryptography.x509.oid import NameOID, ObjectIdentifier
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding


# ===== OID 상수 =====
OID_CHAMELEON_DCD = "2.16.840.1.114027.80.6.1"

OID_CAT_ALT_SPKI = "2.5.29.72"
OID_CAT_ALT_SIGALG = "2.5.29.73"
OID_CAT_ALT_SIGVAL = "2.5.29.74"

OID_BOUND_RELATED_CERT = "1.3.6.1.5.5.7.1.36"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"

OID_MLDSA44 = "2.16.840.1.101.3.4.3.17"
OPENSSL_PQC_ALG_NAME = "ML-DSA-44"

OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
OID_ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2"

OID_EXT_SKI = "2.5.29.14"
OID_EXT_AKI = "2.5.29.35"


# ===== OpenSSL 실행 컨텍스트 =====
class OpenSSLContext:
    def __init__(self, openssl_path: str, modules_dir: Optional[str], extra_path: Optional[str]):
        self.openssl = openssl_path
        self.modules_dir = modules_dir
        self.extra_path = extra_path

    def env(self) -> Dict[str, str]:
        e = dict(os.environ)
        if self.extra_path:
            e["PATH"] = self.extra_path + os.pathsep + e.get("PATH", "")
        if self.modules_dir:
            e["OPENSSL_MODULES"] = self.modules_dir
        return e

    def provider_args(self) -> List[str]:
        if not self.modules_dir:
            return []
        return [
            "-provider-path", self.modules_dir,
            "-provider", "default",
            "-provider", "oqsprovider",
        ]

    def run(self, args: List[str], input_bytes: Optional[bytes] = None) -> Tuple[int, bytes, bytes]:
        cmd = [self.openssl] + args
        p = subprocess.run(cmd, input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env())
        return p.returncode, p.stdout, p.stderr

    def require(self) -> str:
        rc, out, err = self.run(["version"])
        if rc != 0:
            raise RuntimeError(f"openssl 실행 실패: {(err or b'').decode('utf-8', 'replace').strip()}")
        return out.decode("utf-8", errors="replace").strip()


# ===== DER 유틸 =====
def _enc_len(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    out = []
    v = n
    while v > 0:
        out.append(v & 0xFF)
        v >>= 8
    out.reverse()
    return bytes([0x80 | len(out)]) + bytes(out)


def bitstring_der_from_payload(payload: bytes) -> bytes:
    content = b"\x00" + payload
    return b"\x03" + _enc_len(len(content)) + content


def _bitstring_payload(bitstr: core.BitString) -> bytes:
    raw = bitstr.contents
    if not raw:
        return b""
    return raw[1:]


def save(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def der_to_pem_cert(der: bytes) -> bytes:
    return pem.armor("CERTIFICATE", der)


def save_cert_der_and_pem(base_path_no_ext: str, cert_der: bytes) -> None:
    save(base_path_no_ext + ".der", cert_der)
    save(base_path_no_ext + ".pem", der_to_pem_cert(cert_der))


# ===== Loose SPKI: PQC OID도 파싱 가능하도록 강제 구조 =====
class AlgorithmIdentifierLoose(core.Sequence):
    _fields = [
        ("algorithm", core.ObjectIdentifier),
        ("parameters", core.Any, {"optional": True}),
    ]


class SubjectPublicKeyInfoLoose(core.Sequence):
    _fields = [
        ("algorithm", AlgorithmIdentifierLoose),
        ("subjectPublicKey", core.BitString),
    ]


# ===== PQC 생성: oqsprovider 필요 =====
def openssl_gen_pqc_key_and_spki(ossl: OpenSSLContext, tmpdir: str, prefix: str) -> Tuple[str, bytes]:
    key_path = os.path.join(tmpdir, f"{prefix}.key")
    spki_path = os.path.join(tmpdir, f"{prefix}_spki.der")

    rc, _, err = ossl.run(["genpkey", "-algorithm", OPENSSL_PQC_ALG_NAME] + ossl.provider_args() + ["-out", key_path])
    if rc != 0:
        raise RuntimeError(f"ML-DSA 키 생성 실패: {err.decode('utf-8','replace').strip()}")

    rc, _, err = ossl.run(
        ["pkey"] + ossl.provider_args()
        + ["-in", key_path, "-pubout", "-outform", "DER", "-out", spki_path]
    )
    if rc != 0:
        raise RuntimeError(f"ML-DSA SPKI 추출 실패: {err.decode('utf-8','replace').strip()}")

    with open(spki_path, "rb") as f:
        spki_der = f.read()
    return key_path, spki_der


def openssl_pqc_sign_raw(ossl: OpenSSLContext, pqc_key_path: str, msg: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="pqc_sig_") as td:
        in_path = os.path.join(td, "msg.bin")
        out_path = os.path.join(td, "sig.bin")

        with open(in_path, "wb") as f:
            f.write(msg)

        rc, _, err = ossl.run(
            ["pkeyutl"] + ossl.provider_args()
            + ["-sign", "-inkey", pqc_key_path, "-rawin", "-in", in_path, "-out", out_path]
        )
        if rc != 0:
            raise RuntimeError(f"PQC sign 실패: {err.decode('utf-8','replace').strip()}")

        with open(out_path, "rb") as f:
            return f.read()


# ===== Hybrid leaf 생성: oqsprovider 알고리즘 이름으로 OpenSSL이 직접 생성 =====
def openssl_gen_hybrid_key(ossl: OpenSSLContext, tmpdir: str, alg_name: str, prefix: str) -> str:
    key_path = os.path.join(tmpdir, f"{prefix}_{alg_name}.key.pem")
    rc, _, err = ossl.run(["genpkey", "-algorithm", alg_name] + ossl.provider_args() + ["-out", key_path])
    if rc != 0:
        raise RuntimeError(f"hybrid key 생성 실패 alg={alg_name}: {err.decode('utf-8','replace').strip()}")
    return key_path


def openssl_make_csr(ossl: OpenSSLContext, key_path: str, subj: str, csr_path: str) -> None:
    rc, _, err = ossl.run(
        ["req", "-new"] + ossl.provider_args()
        + ["-key", key_path, "-subj", subj, "-out", csr_path]
    )
    if rc != 0:
        raise RuntimeError(f"CSR 생성 실패: {err.decode('utf-8','replace').strip()}")


# 트랙 A: leaf 확장에 SKI, AKI 추가
def write_leaf_extfile(path: str) -> None:
    txt = "\n".join(
        [
            "[ v3_leaf ]",
            "basicConstraints = critical,CA:FALSE",
            "keyUsage = critical,digitalSignature,keyEncipherment",
            "extendedKeyUsage = serverAuth,clientAuth",
            "subjectKeyIdentifier = hash",
            "authorityKeyIdentifier = keyid,issuer",
            "",
        ]
    )
    with open(path, "w", encoding="ascii") as f:
        f.write(txt)

def write_ca_extfile(path: str) -> None:
    txt = "\n".join(
        [
            "[ v3_ca ]",
            "basicConstraints = critical,CA:TRUE",
            "keyUsage = critical,keyCertSign,cRLSign",
            "subjectKeyIdentifier = hash",
            "authorityKeyIdentifier = keyid,issuer",
            "",
        ]
    )
    with open(path, "w", encoding="ascii") as f:
        f.write(txt)

# 트랙 A: CA serial 파일을 명시적으로 사용
def openssl_sign_csr_by_classic_ca(
    ossl: OpenSSLContext,
    csr_path: str,
    ca_cert_pem: str,
    ca_key_pem: str,
    ca_serial_path: str,
    extfile_path: str,
    out_cert_pem: str,
) -> None:
    rc, _, err = ossl.run(
        ["x509", "-req", "-in", csr_path]
        + ossl.provider_args()
        + [
            "-CA", ca_cert_pem,
            "-CAkey", ca_key_pem,
            "-CAserial", ca_serial_path,
            "-days", "3650",
            "-sha256",
            "-extfile", extfile_path,
            "-extensions", "v3_leaf",
            "-out", out_cert_pem,
        ]
    )
    if rc != 0:
        raise RuntimeError(f"hybrid leaf 발급 실패: {err.decode('utf-8','replace').strip()}")


# ===== classic 키 =====
def gen_classic_key(mode: str):
    if mode == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if mode == "ecdsa":
        return ec.generate_private_key(ec.SECP256R1())
    raise ValueError("mode must be rsa or ecdsa")


def cx_name(cn: str) -> cx509.Name:
    return cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, cn)])


def write_private_key_pem(path: str, key) -> None:
    pem_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    save(path, pem_bytes)


# ===== SKI 계산: SHA-1 of subjectPublicKey BIT STRING payload =====
def compute_ski_from_spki_der(spki_der: bytes) -> bytes:
    spki = SubjectPublicKeyInfoLoose.load(spki_der, strict=False)
    raw = spki["subjectPublicKey"].contents
    payload = raw[1:] if raw else b""
    return hashlib.sha1(payload).digest()


# ===== asn1crypto로 classic-signed cert 생성 =====
def sign_tbs_with_classic_key(mode: str, issuer_key, tbs_der: bytes) -> bytes:
    if mode == "rsa":
        return issuer_key.sign(tbs_der, padding.PKCS1v15(), hashes.SHA256())
    return issuer_key.sign(tbs_der, ec.ECDSA(hashes.SHA256()))


def classic_sig_alg_asn1(mode: str) -> algos.SignedDigestAlgorithm:
    oid = OID_SHA256_WITH_RSA if mode == "rsa" else OID_ECDSA_WITH_SHA256
    return algos.SignedDigestAlgorithm({"algorithm": algos.SignedDigestAlgorithmId(oid)})


def build_asn1_cert_classic_signed(
    mode: str,
    issuer_name: x509.Name,
    issuer_key,
    subject_name: x509.Name,
    subject_spki_der: bytes,
    serial: int,
    not_before: datetime,
    not_after: datetime,
    extensions: List[x509.Extension],
) -> bytes:
    nb = x509.Time({"utc_time": x509.UTCTime(not_before.strftime("%y%m%d%H%M%SZ"))})
    na = x509.Time({"utc_time": x509.UTCTime(not_after.strftime("%y%m%d%H%M%SZ"))})
    validity = x509.Validity({"not_before": nb, "not_after": na})

    tbs = x509.TbsCertificate(
        {
            "version": "v3",
            "serial_number": x509.Integer(serial),
            "signature": classic_sig_alg_asn1(mode),
            "issuer": issuer_name,
            "validity": validity,
            "subject": subject_name,
            "subject_public_key_info": x509.PublicKeyInfo.load(subject_spki_der),
            "extensions": x509.Extensions(extensions),
        }
    )
    tbs_der = tbs.dump()
    sig = sign_tbs_with_classic_key(mode, issuer_key, tbs_der)

    cert = x509.Certificate(
        {
            "tbs_certificate": tbs,
            "signature_algorithm": classic_sig_alg_asn1(mode),
            "signature_value": core.OctetBitString(sig),
        }
    )
    return cert.dump()


# ===== cryptography로 classic cert 생성 =====
def build_classic_ca_cert_crypto(
    subject_cn: str,
    issuer_cn: str,
    subject_key,
    issuer_key,
    is_selfsigned: bool,
    serial: int,
    not_before: datetime,
    not_after: datetime,
) -> bytes:
    subject = cx_name(subject_cn)
    issuer = cx_name(issuer_cn)

    builder = (
        cx509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer if not is_selfsigned else subject)
        .public_key(subject_key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(cx509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            cx509.KeyUsage(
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
        .add_extension(cx509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()), critical=False)
    )

    if is_selfsigned:
        builder = builder.add_extension(
            cx509.AuthorityKeyIdentifier.from_issuer_public_key(subject_key.public_key()), critical=False
        )
        cert = builder.sign(private_key=subject_key, algorithm=hashes.SHA256())
    else:
        builder = builder.add_extension(
            cx509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False
        )
        cert = builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())

    return cert.public_bytes(serialization.Encoding.DER)


def build_classic_leaf_cert_crypto(
    subject_cn: str,
    subject_key,
    issuer_cert_der: bytes,
    issuer_key,
    serial: int,
    not_before: datetime,
    not_after: datetime,
    extra_exts: List[cx509.ExtensionType],
) -> bytes:
    issuer_cert = cx509.load_der_x509_certificate(issuer_cert_der)
    issuer_name = issuer_cert.subject

    builder = (
        cx509.CertificateBuilder()
        .subject_name(cx_name(subject_cn))
        .issuer_name(issuer_name)
        .public_key(subject_key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(cx509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            cx509.KeyUsage(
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
        .add_extension(cx509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()), critical=False)
        .add_extension(cx509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )

    for ext in extra_exts:
        builder = builder.add_extension(ext, critical=False)

    cert = builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


# ===== Catalyst =====
class PreTBSCertificateLoose(core.Sequence):
    # TBS structure for catalyst alt signature (includes signature algorithm field)
    _fields = [
        ("version", core.Integer, {"tag_type": "explicit", "tag": 0, "optional": True}),
        ("serialNumber", core.Integer),
        ("signature", AlgorithmIdentifierLoose),  # alternative signature algorithm
        ("issuer", core.Any),
        ("validity", core.Any),
        ("subject", core.Any),
        ("subjectPublicKeyInfo", core.Any),  # alternative public key
        ("issuerUniqueID", core.BitString, {"tag_type": "implicit", "tag": 1, "optional": True}),
        ("subjectUniqueID", core.BitString, {"tag_type": "implicit", "tag": 2, "optional": True}),
        ("extensions", x509.Extensions, {"tag_type": "explicit", "tag": 3, "optional": True}),
    ]


def make_algid_der(oid: str, params_der: Optional[bytes] = None) -> bytes:
    obj = AlgorithmIdentifierLoose()
    obj["algorithm"] = core.ObjectIdentifier(oid)
    if params_der is not None:
        obj["parameters"] = core.Any.load(params_der)
    return obj.dump()


def build_pre_tbs_der_for_alt_signature(
    cert_der: bytes,
    alt_sigalg_der: bytes,
    alt_spki_der: bytes,
) -> bytes:
    """
    Build TBS for catalyst alt signature computation (RFC 9763).
    The TBS contains:
    - Alternative signature algorithm in the 'signature' field
    - Alternative public key in the 'subjectPublicKeyInfo' field
    - All extensions except altSignatureValue
    """
    cert = x509.Certificate.load(cert_der)
    tbs = cert["tbs_certificate"]

    pre = PreTBSCertificateLoose()
    try:
        v = tbs["version"]
        if v is not core.VOID:
            pre["version"] = v
    except Exception:
        pass

    pre["serialNumber"] = tbs["serial_number"]
    pre["signature"] = AlgorithmIdentifierLoose.load(alt_sigalg_der)
    pre["issuer"] = tbs["issuer"]
    pre["validity"] = tbs["validity"]
    pre["subject"] = tbs["subject"]
    pre["subjectPublicKeyInfo"] = core.Any.load(alt_spki_der)

    try:
        exts = tbs["extensions"]
        if exts is not core.VOID:
            pre["extensions"] = exts
    except Exception:
        pass

    return pre.dump()


def build_catalyst_leaf(
    ossl: OpenSSLContext,
    issuer_cert_der: bytes,
    issuer_key,
    classic_leaf_key,
    pqc_issuer_key_path: str,
    pqc_leaf_spki_der: bytes,
    cn: str,
    not_before: datetime,
    not_after: datetime,
) -> bytes:
    serial = cx509.random_serial_number()

    alt_spki_ext = cx509.UnrecognizedExtension(ObjectIdentifier(OID_CAT_ALT_SPKI), bytes(pqc_leaf_spki_der))
    alt_sigalg_der = make_algid_der(OID_MLDSA44, None)
    alt_sigalg_ext = cx509.UnrecognizedExtension(ObjectIdentifier(OID_CAT_ALT_SIGALG), bytes(alt_sigalg_der))

    pre_cert_der = build_classic_leaf_cert_crypto(
        subject_cn=cn,
        subject_key=classic_leaf_key,
        issuer_cert_der=issuer_cert_der,
        issuer_key=issuer_key,
        serial=serial,
        not_before=not_before,
        not_after=not_after,
        extra_exts=[alt_spki_ext, alt_sigalg_ext],
    )

    pre_tbs_der = build_pre_tbs_der_for_alt_signature(pre_cert_der, alt_sigalg_der, pqc_leaf_spki_der)
    pqc_sig = openssl_pqc_sign_raw(ossl, pqc_issuer_key_path, pre_tbs_der)

    alt_sigval_der = bitstring_der_from_payload(pqc_sig)
    alt_sigval_ext = cx509.UnrecognizedExtension(ObjectIdentifier(OID_CAT_ALT_SIGVAL), bytes(alt_sigval_der))

    final_cert_der = build_classic_leaf_cert_crypto(
        subject_cn=cn,
        subject_key=classic_leaf_key,
        issuer_cert_der=issuer_cert_der,
        issuer_key=issuer_key,
        serial=serial,
        not_before=not_before,
        not_after=not_after,
        extra_exts=[alt_spki_ext, alt_sigalg_ext, alt_sigval_ext],
    )
    return final_cert_der


# ===== Bound =====
class RelatedCertificateValueLoose(core.Sequence):
    _fields = [
        ("hashAlgorithm", AlgorithmIdentifierLoose),
        ("hashValue", core.OctetString),
    ]


def make_related_certificate_value(peer_cert_der: bytes) -> bytes:
    digest = hashlib.sha256(peer_cert_der).digest()
    alg = AlgorithmIdentifierLoose()
    alg["algorithm"] = core.ObjectIdentifier(OID_SHA256)

    rc = RelatedCertificateValueLoose()
    rc["hashAlgorithm"] = alg
    rc["hashValue"] = core.OctetString(digest)
    return rc.dump()


def build_bound_leaf(
    issuer_cert_der: bytes,
    issuer_key,
    classic_leaf_key,
    cn: str,
    peer_pqc_der: bytes,
    not_before: datetime,
    not_after: datetime,
) -> bytes:
    serial = cx509.random_serial_number()
    rc_value_der = make_related_certificate_value(peer_pqc_der)
    rc_ext = cx509.UnrecognizedExtension(ObjectIdentifier(OID_BOUND_RELATED_CERT), bytes(rc_value_der))

    return build_classic_leaf_cert_crypto(
        subject_cn=cn,
        subject_key=classic_leaf_key,
        issuer_cert_der=issuer_cert_der,
        issuer_key=issuer_key,
        serial=serial,
        not_before=not_before,
        not_after=not_after,
        extra_exts=[rc_ext],
    )


# ===== Chameleon DCD 및 PQC leaf용 ASN.1 =====
class TBSCertificateLoose(core.Sequence):
    _fields = [
        ("version", core.Integer, {"tag_type": "explicit", "tag": 0, "optional": True}),
        ("serialNumber", core.Integer),
        ("signature", AlgorithmIdentifierLoose),
        ("issuer", core.Any),
        ("validity", core.Any),
        ("subject", core.Any),
        ("subjectPublicKeyInfo", x509.PublicKeyInfo),
        ("issuerUniqueID", core.BitString, {"tag_type": "implicit", "tag": 1, "optional": True}),
        ("subjectUniqueID", core.BitString, {"tag_type": "implicit", "tag": 2, "optional": True}),
        ("extensions", x509.Extensions, {"tag_type": "explicit", "tag": 3, "optional": True}),
    ]


class CertificateLoose(core.Sequence):
    _fields = [
        ("tbsCertificate", core.Any),
        ("signatureAlgorithm", AlgorithmIdentifierLoose),
        ("signatureValue", core.BitString),
    ]


class DeltaCertificateDescriptorLoose(core.Sequence):
    _fields = [
        ("serialNumber", core.Integer),
        ("signature", AlgorithmIdentifierLoose, {"tag_type": "explicit", "tag": 0, "optional": True}),
        ("issuer", x509.Name, {"tag_type": "explicit", "tag": 1, "optional": True}),
        ("validity", x509.Validity, {"tag_type": "explicit", "tag": 2, "optional": True}),
        ("subject", x509.Name, {"tag_type": "explicit", "tag": 3, "optional": True}),
        ("subjectPublicKeyInfo", x509.PublicKeyInfo),
        ("extensions", x509.Extensions, {"tag_type": "explicit", "tag": 4, "optional": True}),
        ("signatureValue", core.BitString),
    ]


def _asn1_time_utc(dt: datetime) -> x509.Time:
    return x509.Time({"utc_time": x509.UTCTime(dt.strftime("%y%m%d%H%M%SZ"))})


def _asn1_validity(not_before: datetime, not_after: datetime) -> x509.Validity:
    return x509.Validity({"not_before": _asn1_time_utc(not_before), "not_after": _asn1_time_utc(not_after)})


def build_pqc_leaf_tbs(
    subject_cn: str,
    issuer_cn: str,
    spki_der: bytes,
    serial: int,
    not_before: datetime,
    not_after: datetime,
    include_basic_exts: bool = True,
) -> bytes:
    alg = AlgorithmIdentifierLoose()
    alg["algorithm"] = core.ObjectIdentifier(OID_MLDSA44)

    issuer_name = x509.Name.build({"common_name": issuer_cn})
    subject_name = x509.Name.build({"common_name": subject_cn})

    tbs_map: Dict[str, Any] = {}
    tbs_map["version"] = core.Integer(2)
    tbs_map["serialNumber"] = core.Integer(serial)
    tbs_map["signature"] = alg
    tbs_map["issuer"] = issuer_name
    tbs_map["validity"] = _asn1_validity(not_before, not_after)
    tbs_map["subject"] = subject_name
    tbs_map["subjectPublicKeyInfo"] = x509.PublicKeyInfo.load(spki_der)

    if include_basic_exts:
        ext_basic = x509.Extension(
            {
                "extn_id": "basic_constraints",
                "critical": True,
                "extn_value": x509.BasicConstraints({"ca": False, "path_len_constraint": None}),
            }
        )
        ext_ku = x509.Extension(
            {
                "extn_id": "key_usage",
                "critical": True,
                "extn_value": x509.KeyUsage({"digital_signature"}),
            }
        )
        tbs_map["extensions"] = x509.Extensions([ext_basic, ext_ku])

    tbs = TBSCertificateLoose(tbs_map)
    return tbs.dump()


def build_pqc_leaf_cert_signed_by_pqc_issuer(ossl: OpenSSLContext, pqc_issuer_key_path: str, leaf_tbs_der: bytes) -> bytes:
    sig_raw = openssl_pqc_sign_raw(ossl, pqc_issuer_key_path, leaf_tbs_der)

    alg = AlgorithmIdentifierLoose()
    alg["algorithm"] = core.ObjectIdentifier(OID_MLDSA44)

    cert = CertificateLoose()
    cert["tbsCertificate"] = core.Any.load(leaf_tbs_der)
    cert["signatureAlgorithm"] = alg
    cert["signatureValue"] = core.BitString.load(bitstring_der_from_payload(sig_raw))
    return cert.dump()


def _make_delta_extensions_for_pqc_leaf(
    pqc_leaf_spki_der: bytes,
    pqc_issuer_ski: bytes,
) -> x509.Extensions:
    delta_ski = compute_ski_from_spki_der(pqc_leaf_spki_der)

    ext_basic = x509.Extension(
        {
            "extn_id": "basic_constraints",
            "critical": True,
            "extn_value": x509.BasicConstraints({"ca": False, "path_len_constraint": None}),
        }
    )
    ext_ku = x509.Extension(
        {
            "extn_id": "key_usage",
            "critical": True,
            "extn_value": x509.KeyUsage({"digital_signature"}),
        }
    )

    ext_ski = x509.Extension(
        {
            "extn_id": OID_EXT_SKI,
            "critical": False,
            "extn_value": core.OctetString(delta_ski),
        }
    )

    ext_aki = x509.Extension(
        {
            "extn_id": OID_EXT_AKI,
            "critical": False,
            "extn_value": x509.AuthorityKeyIdentifier(
                {
                    "key_identifier": pqc_issuer_ski,
                    "authority_cert_issuer": None,
                    "authority_cert_serial_number": None,
                }
            ),
        }
    )

    return x509.Extensions([ext_basic, ext_ku, ext_ski, ext_aki])


def build_delta_tbs_like_base(
    base_pre_der: bytes,
    delta_serial: int,
    pqc_leaf_spki_der: bytes,
    delta_issuer_name: x509.Name,
    pqc_issuer_ski: bytes,
) -> bytes:
    base_cert = x509.Certificate.load(base_pre_der)
    base_tbs = base_cert["tbs_certificate"]

    alg = AlgorithmIdentifierLoose()
    alg["algorithm"] = core.ObjectIdentifier(OID_MLDSA44)

    tbs_map: Dict[str, Any] = {}
    tbs_map["version"] = core.Integer(2)
    tbs_map["serialNumber"] = core.Integer(delta_serial)
    tbs_map["signature"] = alg
    tbs_map["issuer"] = delta_issuer_name
    tbs_map["validity"] = base_tbs["validity"]
    tbs_map["subject"] = base_tbs["subject"]
    tbs_map["subjectPublicKeyInfo"] = x509.PublicKeyInfo.load(pqc_leaf_spki_der)

    tbs_map["extensions"] = _make_delta_extensions_for_pqc_leaf(
        pqc_leaf_spki_der=pqc_leaf_spki_der,
        pqc_issuer_ski=pqc_issuer_ski,
    )

    tbs = TBSCertificateLoose(tbs_map)
    return tbs.dump()


def build_delta_cert_signed_by_pqc_issuer(ossl: OpenSSLContext, pqc_issuer_key_path: str, delta_tbs_der: bytes) -> bytes:
    sig_raw = openssl_pqc_sign_raw(ossl, pqc_issuer_key_path, delta_tbs_der)
    alg = AlgorithmIdentifierLoose()
    alg["algorithm"] = core.ObjectIdentifier(OID_MLDSA44)

    cert = CertificateLoose()
    cert["tbsCertificate"] = core.Any.load(delta_tbs_der)
    cert["signatureAlgorithm"] = alg
    cert["signatureValue"] = core.BitString.load(bitstring_der_from_payload(sig_raw))
    return cert.dump()


def build_dcd_value_for_delta(delta_der: bytes) -> bytes:
    cert = x509.Certificate.load(delta_der)
    tbs = cert["tbs_certificate"]

    delta_serial = int(tbs["serial_number"].native)
    delta_sigalg_der = cert["signature_algorithm"].dump()
    delta_spki_der = tbs["subject_public_key_info"].dump()
    delta_sig_payload = _bitstring_payload(cert["signature_value"])
    delta_issuer = tbs["issuer"]

    dcd = DeltaCertificateDescriptorLoose()
    dcd["serialNumber"] = core.Integer(delta_serial)
    dcd["signature"] = AlgorithmIdentifierLoose.load(delta_sigalg_der)
    dcd["issuer"] = delta_issuer
    dcd["subjectPublicKeyInfo"] = x509.PublicKeyInfo.load(delta_spki_der)

    try:
        exts = tbs["extensions"]
        if exts is not core.VOID:
            dcd["extensions"] = exts
    except Exception:
        pass

    dcd["signatureValue"] = core.BitString.load(bitstring_der_from_payload(delta_sig_payload))
    return dcd.dump()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True, choices=["rsa", "ecdsa"])
    ap.add_argument("--out", required=True)

    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--openssl-modules-dir", default=None)
    ap.add_argument("--openssl-extra-path", default=None)

    args = ap.parse_args()

    ossl = OpenSSLContext(
        openssl_path=args.openssl,
        modules_dir=args.openssl_modules_dir,
        extra_path=args.openssl_extra_path,
    )

    print(ossl.require())

    out_dir = args.out
    os.makedirs(out_dir, exist_ok=True)
    base_cn = os.path.basename(os.path.abspath(out_dir)) or "CASE"

    now = datetime.now(timezone.utc)
    not_before = now - timedelta(days=1)
    not_after = now + timedelta(days=3650)

    store_dir = os.path.join(out_dir, "chain_store")
    key_dir = os.path.join(store_dir, "keys")
    os.makedirs(key_dir, exist_ok=True)

    # 1) Root CA
    root_key = gen_classic_key(args.mode)
    root_cn = f"{base_cn}-ROOT"
    root_der = build_classic_ca_cert_crypto(
        subject_cn=root_cn,
        issuer_cn=root_cn,
        subject_key=root_key,
        issuer_key=root_key,
        is_selfsigned=True,
        serial=cx509.random_serial_number(),
        not_before=not_before,
        not_after=not_after,
    )
    save_cert_der_and_pem(os.path.join(store_dir, "00_root_ca"), root_der)
    write_private_key_pem(os.path.join(key_dir, "00_root_ca_key.pem"), root_key)

    # 2) Classic Intermediate CA
    classic_int_key = gen_classic_key(args.mode)
    classic_int_cn = f"{base_cn}-CLASSIC-INT"
    classic_int_der = build_classic_ca_cert_crypto(
        subject_cn=classic_int_cn,
        issuer_cn=root_cn,
        subject_key=classic_int_key,
        issuer_key=root_key,
        is_selfsigned=False,
        serial=cx509.random_serial_number(),
        not_before=not_before,
        not_after=not_after,
    )
    save_cert_der_and_pem(os.path.join(store_dir, "01_classic_intermediate"), classic_int_der)
    write_private_key_pem(os.path.join(key_dir, "01_classic_intermediate_key.pem"), classic_int_key)

    # 2.5) PQC-capable Classic Intermediate CA (same Subject as classic intermediate)
    # - 목적: Catalyst altSignatureValue는 issuer의 PQC SPKI로 검증되어야 하므로,
    #         classic intermediate와 동일한 Subject DN을 가지되 PQC SPKI를 가진 intermediate를 추가 생성한다.
    # - 주의: Subject가 동일하므로 chain-store에 issuer가 2개 존재한다.
    #         체인 검증 로직에서 leaf의 signatureAlgorithm에 맞춰 issuer 후보를 선택해야 한다.
    classic_int_pqc_key_path = os.path.join(key_dir, "01_classic_intermediate_pqc_key.pem")
    with tempfile.TemporaryDirectory(prefix="pqc_chain_") as td:
        classic_int_pqc_key_tmp, classic_int_pqc_spki_der = openssl_gen_pqc_key_and_spki(ossl, td, "classic_int_pqc")
        # persist PQC private key into chain_store/keys
        with open(classic_int_pqc_key_tmp, "rb") as fsrc:
            save(classic_int_pqc_key_path, fsrc.read())

        root_cert = cx509.load_der_x509_certificate(root_der)
        root_ski = root_cert.extensions.get_extension_for_class(cx509.SubjectKeyIdentifier).value.digest
        # PQC intermediate should use the SAME SKI as classic intermediate
        # so that AKI in leaf certs (pointing to classic int's SKI) can match
        classic_int_cert = cx509.load_der_x509_certificate(classic_int_der)
        classic_int_pqc_ski = classic_int_cert.extensions.get_extension_for_class(cx509.SubjectKeyIdentifier).value.digest

        ext_basic_pqc = x509.Extension({
            "extn_id": "basic_constraints",
            "critical": True,
            "extn_value": x509.BasicConstraints({"ca": True, "path_len_constraint": 0}),
        })
        ext_ku_pqc = x509.Extension({
            "extn_id": "key_usage",
            "critical": True,
            "extn_value": x509.KeyUsage({"digital_signature", "key_cert_sign", "crl_sign"}),
        })
        ext_ski_pqc = x509.Extension({
            "extn_id": OID_EXT_SKI,
            "critical": False,
            "extn_value": core.OctetString(classic_int_pqc_ski),
        })
        ext_aki_pqc = x509.Extension({
            "extn_id": OID_EXT_AKI,
            "critical": False,
            "extn_value": x509.AuthorityKeyIdentifier({
                "key_identifier": root_ski,
                "authority_cert_issuer": None,
                "authority_cert_serial_number": None,
            }),
        })

        classic_int_pqc_der = build_asn1_cert_classic_signed(
            mode=args.mode,
            issuer_name=x509.Name.build({"common_name": root_cn}),
            issuer_key=root_key,
            subject_name=x509.Name.build({"common_name": classic_int_cn}),
            subject_spki_der=classic_int_pqc_spki_der,
            serial=int.from_bytes(os.urandom(16), "big") >> 1,
            not_before=not_before,
            not_after=not_after,
            extensions=[ext_basic_pqc, ext_ku_pqc, ext_ski_pqc, ext_aki_pqc],
        )
        save_cert_der_and_pem(os.path.join(store_dir, "01_classic_intermediate_pqc"), classic_int_pqc_der)


    # 3) PQC Intermediate CA
    with tempfile.TemporaryDirectory(prefix="pqc_chain_") as td:
        pqc_int_key_path, pqc_int_spki_der = openssl_gen_pqc_key_and_spki(ossl, td, "pqc_int")
        pqc_int_cn = f"{base_cn}-PQC-INT"

        root_cert = cx509.load_der_x509_certificate(root_der)
        root_ski = root_cert.extensions.get_extension_for_class(cx509.SubjectKeyIdentifier).value.digest

        pqc_int_ski = compute_ski_from_spki_der(pqc_int_spki_der)

        ext_basic = x509.Extension(
            {
                "extn_id": "basic_constraints",
                "critical": True,
                "extn_value": x509.BasicConstraints({"ca": True, "path_len_constraint": None}),
            }
        )
        ext_ku = x509.Extension(
            {
                "extn_id": "key_usage",
                "critical": True,
                "extn_value": x509.KeyUsage({"digital_signature", "key_cert_sign", "crl_sign"}),
            }
        )
        ext_ski = x509.Extension(
            {
                "extn_id": OID_EXT_SKI,
                "critical": False,
                "extn_value": core.OctetString(pqc_int_ski),
            }
        )
        ext_aki = x509.Extension(
            {
                "extn_id": OID_EXT_AKI,
                "critical": False,
                "extn_value": x509.AuthorityKeyIdentifier(
                    {
                        "key_identifier": root_ski,
                        "authority_cert_issuer": None,
                        "authority_cert_serial_number": None,
                    }
                ),
            }
        )

        issuer_name_asn1 = x509.Name.build({"common_name": root_cn})
        subject_name_asn1 = x509.Name.build({"common_name": pqc_int_cn})

        pqc_int_der = build_asn1_cert_classic_signed(
            mode=args.mode,
            issuer_name=issuer_name_asn1,
            issuer_key=root_key,
            subject_name=subject_name_asn1,
            subject_spki_der=pqc_int_spki_der,
            serial=int.from_bytes(os.urandom(16), "big") >> 1,
            not_before=not_before,
            not_after=not_after,
            extensions=[ext_basic, ext_ku, ext_ski, ext_aki],
        )
        save_cert_der_and_pem(os.path.join(store_dir, "02_pqc_intermediate"), pqc_int_der)

        with open(pqc_int_key_path, "rb") as f:
            save(os.path.join(key_dir, "02_pqc_intermediate_key.pem"), f.read())

        # 4) Leaf classic 키, classic leaf
        leaf_key = gen_classic_key(args.mode)
        write_private_key_pem(os.path.join(out_dir, "00_outer_classic_key.pem"), leaf_key)

        outer_der = build_classic_leaf_cert_crypto(
            subject_cn=f"{base_cn}-OUTER",
            subject_key=leaf_key,
            issuer_cert_der=classic_int_der,
            issuer_key=classic_int_key,
            serial=cx509.random_serial_number(),
            not_before=not_before,
            not_after=not_after,
            extra_exts=[],
        )
        save_cert_der_and_pem(os.path.join(out_dir, "00_outer_classic"), outer_der)

        # 5) PQC leaf key, chameleon, catalyst용
        pqc_issuer_key_path, pqc_leaf_spki_der = openssl_gen_pqc_key_and_spki(ossl, td, "pqc_leaf")

        # 6) Bound peer PQC leaf, PQC Intermediate가 발급
        pqc_peer_key_path, pqc_peer_spki_der = openssl_gen_pqc_key_and_spki(ossl, td, "pqc_peer")

        peer_subject_cn = f"{base_cn}-PEER-PQC"
        peer_serial = int.from_bytes(os.urandom(16), "big") >> 1

        peer_tbs_der = build_pqc_leaf_tbs(
            subject_cn=peer_subject_cn,
            issuer_cn=pqc_int_cn,
            spki_der=pqc_peer_spki_der,
            serial=peer_serial,
            not_before=not_before,
            not_after=not_after,
            include_basic_exts=True,
        )

        peer_pqc_der = build_pqc_leaf_cert_signed_by_pqc_issuer(ossl, pqc_int_key_path, peer_tbs_der)
        save_cert_der_and_pem(os.path.join(out_dir, "31_peer_pqc"), peer_pqc_der)

        with open(pqc_peer_key_path, "rb") as f:
            save(os.path.join(key_dir, "31_peer_pqc_key.pem"), f.read())

        # 7) Bound leaf
        bound_der = build_bound_leaf(
            issuer_cert_der=classic_int_der,
            issuer_key=classic_int_key,
            classic_leaf_key=leaf_key,
            cn=f"{base_cn}-BOUND-OUTER",
            peer_pqc_der=peer_pqc_der,
            not_before=not_before,
            not_after=not_after,
        )
        save_cert_der_and_pem(os.path.join(out_dir, "30_bound_outer_to_31_peer_pqc"), bound_der)

        # 8) Catalyst leaf
        cat_der = build_catalyst_leaf(
            ossl=ossl,
            issuer_cert_der=classic_int_der,
            issuer_key=classic_int_key,
            classic_leaf_key=leaf_key,
            pqc_issuer_key_path=classic_int_pqc_key_path,
            pqc_leaf_spki_der=pqc_leaf_spki_der,
            cn=f"{base_cn}-CAT",
            not_before=not_before,
            not_after=not_after,
        )
        save_cert_der_and_pem(os.path.join(out_dir, "20_catalyst_3ext"), cat_der)

        # 9) Chameleon base pre
        base_pre_der = build_classic_leaf_cert_crypto(
            subject_cn=f"{base_cn}-CHAM",
            subject_key=leaf_key,
            issuer_cert_der=classic_int_der,
            issuer_key=classic_int_key,
            serial=cx509.random_serial_number(),
            not_before=not_before,
            not_after=not_after,
            extra_exts=[],
        )

        # 10) Chameleon delta signed by PQC intermediate
        delta_issuer_name = x509.Name.build({"common_name": pqc_int_cn})
        delta_serial = int.from_bytes(os.urandom(16), "big") >> 1
        delta_tbs_der = build_delta_tbs_like_base(
            base_pre_der=base_pre_der,
            delta_serial=delta_serial,
            pqc_leaf_spki_der=pqc_leaf_spki_der,
            delta_issuer_name=delta_issuer_name,
            pqc_issuer_ski=pqc_int_ski,
        )
        delta_der = build_delta_cert_signed_by_pqc_issuer(ossl, pqc_int_key_path, delta_tbs_der)
        save_cert_der_and_pem(os.path.join(out_dir, "11_chameleon_delta"), delta_der)

        # 11) DCD value
        dcd_value_der = build_dcd_value_for_delta(delta_der)
        dcd_ext = cx509.UnrecognizedExtension(ObjectIdentifier(OID_CHAMELEON_DCD), bytes(dcd_value_der))

        base_der = build_classic_leaf_cert_crypto(
            subject_cn=f"{base_cn}-CHAM",
            subject_key=leaf_key,
            issuer_cert_der=classic_int_der,
            issuer_key=classic_int_key,
            serial=cx509.random_serial_number(),
            not_before=not_before,
            not_after=not_after,
            extra_exts=[dcd_ext],
        )
        save_cert_der_and_pem(os.path.join(out_dir, "10_chameleon_dcd"), base_der)

        # 12-0) Hybrid Intermediate CA 생성
        if args.mode == "rsa":
            hybrid_alg = "rsa3072_mldsa44"
        else:
            hybrid_alg = "p256_mldsa44"

        hybrid_int_cn = f"{base_cn}-HYBRID-INT"
        hybrid_int_key_path = openssl_gen_hybrid_key(ossl, td, hybrid_alg, "hybrid_int")

        hybrid_int_csr = os.path.join(td, f"{hybrid_alg}_int.csr.pem")
        openssl_make_csr(
            ossl=ossl,
            key_path=hybrid_int_key_path,
            subj=f"/CN={hybrid_int_cn}",
            csr_path=hybrid_int_csr,
        )

        ca_ext_path = os.path.join(td, "ca_ext.cnf")
        write_ca_extfile(ca_ext_path)

        root_pem = os.path.join(store_dir, "00_root_ca.pem")
        root_key_pem = os.path.join(key_dir, "00_root_ca_key.pem")
        root_serial_path = os.path.join(td, "root_ca.srl")
        if not os.path.exists(root_serial_path):
            with open(root_serial_path, "w", encoding="ascii") as f:
                f.write("2000")

        hybrid_int_pem = os.path.join(store_dir, "03_hybrid_intermediate.pem")
        rc, _, err = ossl.run(
            ["x509", "-req", "-in", hybrid_int_csr]
            + ossl.provider_args()
            + [
                "-CA", root_pem,
                "-CAkey", root_key_pem,
                "-CAserial", root_serial_path,
                "-days", "3650",
                "-sha256",
                "-extfile", ca_ext_path,
                "-extensions", "v3_ca",
                "-out", hybrid_int_pem,
            ]
        )
        if rc != 0:
            raise RuntimeError(f"hybrid intermediate 발급 실패: {err.decode('utf-8','replace').strip()}")

        hybrid_int_der = os.path.join(store_dir, "03_hybrid_intermediate.der")
        rc, _, err = ossl.run(["x509", "-in", hybrid_int_pem, "-outform", "DER", "-out", hybrid_int_der])
        if rc != 0:
            raise RuntimeError(f"hybrid intermediate DER 변환 실패: {err.decode('utf-8','replace').strip()}")

        with open(hybrid_int_key_path, "rb") as f:
            save(os.path.join(key_dir, f"03_hybrid_intermediate_key.pem"), f.read())

        # 12) Hybrid leaf by OpenSSL, oqsprovider algorithm name
        if args.mode == "rsa":
            hybrid_alg = "rsa3072_mldsa44"
        else:
            hybrid_alg = "p256_mldsa44"

        hybrid_key_path = openssl_gen_hybrid_key(ossl, td, hybrid_alg, "hybrid_leaf")
        csr_path = os.path.join(td, f"{hybrid_alg}.csr.pem")
        openssl_make_csr(
            ossl=ossl,
            key_path=hybrid_key_path,
            subj=f"/CN={base_cn}-{hybrid_alg}-LEAF",
            csr_path=csr_path,
        )

        ext_path = os.path.join(td, "leaf_ext.cnf")
        write_leaf_extfile(ext_path)

        ca_cert_pem = os.path.join(store_dir, "03_hybrid_intermediate.pem")
        ca_key_pem = os.path.join(key_dir, "03_hybrid_intermediate_key.pem")
        ca_serial_path = os.path.join(td, "hybrid_int.srl")


        # 최초 실행 시 CA serial 파일이 없으면 생성
        if not os.path.exists(ca_serial_path):
            with open(ca_serial_path, "w", encoding="ascii") as f:
                f.write("1000")

        out_cert_base = os.path.join(out_dir, f"40_{hybrid_alg}_leaf")
        out_cert_pem = out_cert_base + ".pem"
        out_cert_der = out_cert_base + ".der"

        openssl_sign_csr_by_classic_ca(
            ossl=ossl,
            csr_path=csr_path,
            ca_cert_pem=ca_cert_pem,
            ca_key_pem=ca_key_pem,
            ca_serial_path=ca_serial_path,
            extfile_path=ext_path,
            out_cert_pem=out_cert_pem,
        )

        rc, _, err = ossl.run(["x509", "-in", out_cert_pem, "-outform", "DER", "-out", out_cert_der])
        if rc != 0:
            raise RuntimeError(f"hybrid leaf DER 변환 실패: {err.decode('utf-8','replace').strip()}")

        with open(hybrid_key_path, "rb") as f:
            save(os.path.join(key_dir, f"40_{hybrid_alg}_leaf_key.pem"), f.read())

        # 트랙 A: 생성 직후 진단 출력
        rc, out, err = ossl.run(["x509"] + ossl.provider_args() + ["-in", out_cert_pem, "-noout", "-text"])
        if rc != 0:
            raise RuntimeError(f"hybrid leaf x509 -text 실패: {err.decode('utf-8','replace').strip()}")

        txt = out.decode("utf-8", "replace")
        for line in txt.splitlines():
            if "Public Key Algorithm" in line or "Signature Algorithm" in line:
                print(line.strip())

        # 트랙 A: 실무형 체인 검증
        root_pem = os.path.join(store_dir, "00_root_ca.pem")
        hybrid_int_pem = os.path.join(store_dir, "03_hybrid_intermediate.pem")

        rc, out, err = ossl.run(
            ["verify"]
            + ossl.provider_args()
            + ["-CAfile", root_pem, "-untrusted", hybrid_int_pem, out_cert_pem]
        )

        if rc != 0:
            raise RuntimeError(
                "hybrid leaf 체인 검증 실패:\n"
                + err.decode("utf-8", "replace").strip()
            )
        print(out.decode("utf-8", "replace").strip())

    print(f"Done: {out_dir}")
    print(f"Chain store: {store_dir}")


if __name__ == "__main__":
    main()