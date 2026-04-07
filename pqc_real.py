# pqc_real.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, List, Dict, Any, Tuple, Set
import os
import sys
import re
import base64
import hashlib
import argparse
import subprocess
import tempfile

from asn1crypto import core, pem, x509

# Chain verification module (separate file)
try:
    import pqc_chain_verify_openssl as pqc_chain_verify_openssl
except Exception:
    pqc_chain_verify_openssl = None


# ============================================================
# helper
# ============================================================
def _is_under_dir(path: str, parent: str) -> bool:
    try:
        p = os.path.abspath(path).lower()
        base = os.path.abspath(parent).lower()
        return p.startswith(base + os.sep)
    except Exception:
        return False


# ============================================================
# helper (OpenSSL-based)
# ============================================================
def run_chain_verify_openssl_if_enabled(
    det: List[str],
    leaf_cert_der: bytes,
    verify_label: str,
    chain_store_dir: Optional[str],
    allow_selfsigned_leaf: bool,
    max_depth: int,
    openssl_path: str,
    composite_sig_oids: Optional[Set[str]],
    composite_spki_oids: Optional[Set[str]],
    openssl_modules_dir: Optional[str],
    openssl_extra_path: Optional[str],
    disable_oqsprovider: bool,
    pqc_chain_policy: str,
    composite_chain_policy: str,
    pqc_sig_oids: Optional[Set[str]],
    pqc_spki_oids: Optional[Set[str]],
    selection_mode: str = "issuer-walk",
    show_chain: bool = False,
) -> bool:
    if not chain_store_dir:
        det.append(f"[CHAIN] {verify_label}: SKIP chain-store 미설정")
        return True

    if pqc_chain_verify_openssl is None:
        det.append(f"[CHAIN] {verify_label}: FAIL pqc_chain_verify_openssl import 실패")
        return False

    res = pqc_chain_verify_openssl.verify_chain_openssl(
        leaf_cert_der=leaf_cert_der,
        store_dir=chain_store_dir,
        openssl_bin=openssl_path or "openssl",
        allow_selfsigned_leaf=allow_selfsigned_leaf,
        max_depth=max_depth,
        composite_sig_oids=composite_sig_oids or set(),
        composite_spki_oids=composite_spki_oids or set(),
        composite_chain_policy=composite_chain_policy,
        pqc_sig_oids=pqc_sig_oids,
        pqc_spki_oids=pqc_spki_oids,
        pqc_chain_policy=pqc_chain_policy,
        openssl_modules_dir=openssl_modules_dir,
        extra_path=openssl_extra_path,
        use_oqsprovider=(not disable_oqsprovider),
        selection_mode=selection_mode,
    )

    # show_chain=False이면 CHAIN 디테일을 통째로 붙이지 않고 요약만 남긴다
    if show_chain:
        det.extend(res.details)
    else:
        det.append(
            f"[CHAIN] {verify_label}: status={res.status} ok={'YES' if res.ok else 'NO'} "
            f"provider={res.provider_used}"
        )

    return res.ok


# ============================================================
# PQC 길이 테이블
# ============================================================
ML_DSA_OIDS = {
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", 1312, 2420),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", 1952, 3309),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", 2592, 4627),
}
SLH_DSA_OIDS = {
    "2.16.840.1.101.3.4.3.20": ("SLH-DSA-SHA2-128s", 32, 7856),
    "2.16.840.1.101.3.4.3.21": ("SLH-DSA-SHA2-128f", 32, 17088),
    "2.16.840.1.101.3.4.3.22": ("SLH-DSA-SHA2-192s", 48, 16224),
    "2.16.840.1.101.3.4.3.23": ("SLH-DSA-SHA2-192f", 48, 35664),
    "2.16.840.1.101.3.4.3.24": ("SLH-DSA-SHA2-256s", 64, 29792),
    "2.16.840.1.101.3.4.3.25": ("SLH-DSA-SHA2-256f", 64, 49856),
    "2.16.840.1.101.3.4.3.26": ("SLH-DSA-SHAKE-128s", 32, 7856),
    "2.16.840.1.101.3.4.3.27": ("SLH-DSA-SHAKE-128f", 32, 17088),
    "2.16.840.1.101.3.4.3.28": ("SLH-DSA-SHAKE-192s", 48, 16224),
    "2.16.840.1.101.3.4.3.29": ("SLH-DSA-SHAKE-192f", 48, 35664),
    "2.16.840.1.101.3.4.3.30": ("SLH-DSA-SHAKE-256s", 64, 29792),
    "2.16.840.1.101.3.4.3.31": ("SLH-DSA-SHAKE-256f", 64, 49856),
}
ALL_PQC = {**ML_DSA_OIDS, **SLH_DSA_OIDS}


# ============================================================
# ASN.1 Loose 구조체
# ============================================================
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


class CertificateLoose(core.Sequence):
    _fields = [
        ("tbsCertificate", core.Any),
        ("signatureAlgorithm", AlgorithmIdentifierLoose),
        ("signatureValue", core.BitString),
    ]


# extensions 안정 추출용 TBS
class TBSCertificateForExtLoose(core.Sequence):
    _fields = [
        ("version", core.Integer, {"tag_type": "explicit", "tag": 0, "optional": True}),
        ("serialNumber", core.Integer),
        ("signature", AlgorithmIdentifierLoose),
        ("issuer", core.Any),
        ("validity", core.Any),
        ("subject", core.Any),
        ("subjectPublicKeyInfo", SubjectPublicKeyInfoLoose),
        ("issuerUniqueID", core.BitString, {"tag_type": "implicit", "tag": 1, "optional": True}),
        ("subjectUniqueID", core.BitString, {"tag_type": "implicit", "tag": 2, "optional": True}),
        ("extensions", x509.Extensions, {"tag_type": "explicit", "tag": 3, "optional": True}),
    ]


# DCD 재구성용 TBS
class TBSCertificateLoose(core.Sequence):
    _fields = [
        ("version", core.Integer, {"tag_type": "explicit", "tag": 0, "optional": True}),
        ("serialNumber", core.Integer),
        ("signature", AlgorithmIdentifierLoose),
        ("issuer", core.Any),
        ("validity", core.Any),
        ("subject", core.Any),
        ("subjectPublicKeyInfo", SubjectPublicKeyInfoLoose),
        ("issuerUniqueID", core.BitString, {"tag_type": "implicit", "tag": 1, "optional": True}),
        ("subjectUniqueID", core.BitString, {"tag_type": "implicit", "tag": 2, "optional": True}),
        ("extensions", x509.Extensions, {"tag_type": "explicit", "tag": 3, "optional": True}),
    ]


# draft-bonnell-lamps-chameleon-certs-07 기준 DCD (signatureValue=BIT STRING)
class DeltaCertificateDescriptorLoose(core.Sequence):
    _fields = [
        ("serialNumber", core.Integer),
        ("signature", AlgorithmIdentifierLoose, {"tag_type": "explicit", "tag": 0, "optional": True}),
        ("issuer", core.Any, {"tag_type": "explicit", "tag": 1, "optional": True}),
        ("validity", core.Any, {"tag_type": "explicit", "tag": 2, "optional": True}),
        ("subject", core.Any, {"tag_type": "explicit", "tag": 3, "optional": True}),
        ("subjectPublicKeyInfo", SubjectPublicKeyInfoLoose),
        ("extensions", x509.Extensions, {"tag_type": "explicit", "tag": 4, "optional": True}),
        ("signatureValue", core.BitString),
    ]


# 구버전 호환 (implicit)
class DeltaCertificateDescriptorLooseImplicit(core.Sequence):
    _fields = [
        ("serialNumber", core.Integer),
        ("signature", AlgorithmIdentifierLoose, {"tag_type": "implicit", "tag": 0, "optional": True}),
        ("issuer", core.Any, {"tag_type": "implicit", "tag": 1, "optional": True}),
        ("validity", core.Any, {"tag_type": "implicit", "tag": 2, "optional": True}),
        ("subject", core.Any, {"tag_type": "implicit", "tag": 3, "optional": True}),
        ("subjectPublicKeyInfo", SubjectPublicKeyInfoLoose),
        ("extensions", x509.Extensions, {"tag_type": "implicit", "tag": 4, "optional": True}),
        ("signatureValue", core.BitString),
    ]


# 변형: signatureValue=OCTET STRING인 구현 대비
class DeltaCertificateDescriptorLooseOctet(core.Sequence):
    _fields = [
        ("serialNumber", core.Integer),
        ("signature", AlgorithmIdentifierLoose, {"tag_type": "explicit", "tag": 0, "optional": True}),
        ("issuer", core.Any, {"tag_type": "explicit", "tag": 1, "optional": True}),
        ("validity", core.Any, {"tag_type": "explicit", "tag": 2, "optional": True}),
        ("subject", core.Any, {"tag_type": "explicit", "tag": 3, "optional": True}),
        ("subjectPublicKeyInfo", SubjectPublicKeyInfoLoose),
        ("extensions", x509.Extensions, {"tag_type": "explicit", "tag": 4, "optional": True}),
        ("signatureValue", core.OctetString),
    ]


@dataclass
class CheckResult:
    ok: bool
    details: List[str]


# ============================================================
# PEM or DER 입력
# ============================================================
BASE64_RE = re.compile(rb"[A-Za-z0-9+/=\r\n]")


def _robust_b64_to_der(b64_bytes: bytes) -> bytes:
    clean = bytes(ch for ch in b64_bytes if BASE64_RE.match(bytes([ch])))
    pad = (-len(clean)) % 4
    if pad:
        clean += b"=" * pad
    return base64.b64decode(clean, validate=False)


def read_blocks_as_der(path: str) -> List[Tuple[Optional[str], bytes]]:
    with open(path, "rb") as f:
        raw = f.read()

    if not pem.detect(raw):
        return [(None, raw)]

    out: List[Tuple[Optional[str], bytes]] = []
    rest = raw

    while True:
        if not pem.detect(rest):
            break
        try:
            typ, headers, der = pem.unarmor(rest)
            out.append((typ, der))
        except Exception:
            beg = rest.find(b"-----BEGIN ")
            if beg < 0:
                break
            end = rest.find(b"-----END ", beg)
            if end < 0:
                break
            line_end = rest.find(b"\n", beg)
            if line_end < 0:
                break
            payload = rest[line_end + 1: end]
            out.append(("UNKNOWN", _robust_b64_to_der(payload)))
            rest = rest[end:]
            continue

        end_marker = f"-----END {typ}-----".encode("ascii")
        end_pos = rest.find(end_marker)
        if end_pos == -1:
            break
        rest = rest[end_pos + len(end_marker):].lstrip()

    return out or [(None, raw)]


# ============================================================
# 보조 DER 정규화
# ============================================================
def _bitstring_payload(bitstr: core.BitString) -> bytes:
    raw = bitstr.contents
    if not raw:
        return b""
    return raw[1:]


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


def _bitstring_der_from_payload(payload: bytes) -> bytes:
    content = b"\x00" + payload
    return b"\x03" + _enc_len(len(content)) + content


def _maybe_unwrap_der_container(der: bytes) -> bytes:
    cur = der
    for _ in range(4):
        if not cur:
            return cur
        b0 = cur[0]
        if b0 == 0x04:
            try:
                inner = core.OctetString.load(cur).native
                if isinstance(inner, (bytes, bytearray)) and len(inner) >= 2:
                    cur = bytes(inner)
                    continue
            except Exception:
                pass
        if b0 == 0x03:
            try:
                bs = core.BitString.load(cur)
                payload = _bitstring_payload(bs)
                if payload and payload[0] in (0x30, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4):
                    cur = payload
                    continue
            except Exception:
                pass
        break
    return cur


def _get_optional(obj, field):
    try:
        val = obj[field]
        if val is core.VOID:
            return None
        return val
    except Exception:
        return None


def _param_canon(p):
    if p is None or p is core.VOID:
        return None
    if isinstance(p, core.Null):
        return "NULL"
    try:
        return p.dump()
    except Exception:
        return str(p)


def _params_absent_or_null(params) -> bool:
    if params is None or params is core.VOID:
        return True
    try:
        return isinstance(params, core.Null) or params.native in (None, "")
    except Exception:
        return False


def _maybe_put(d: Dict[str, Any], k: str, v) -> None:
    if v is None or v is core.VOID:
        return
    d[k] = v


# ============================================================
# profiles.yaml 로드
# ============================================================
@dataclass
class Profiles:
    ext_oids: Dict[str, List[str]]
    classic_oids: Dict[str, Dict[str, Any]]
    composite_oids: Dict[str, Dict[str, Any]]


def load_profiles(path: str) -> Profiles:
    try:
        import yaml
    except Exception:
        raise RuntimeError("PyYAML 필요. pip install pyyaml")

    with open(path, "r", encoding="utf-8") as f:
        y = yaml.safe_load(f)

    exts = y.get("extensions", {}) or {}
    algs = y.get("algorithms", {}) or {}

    classic = algs.get("pure", {}) or {}
    composite = algs.get("composite", {}) or {}

    ext_oids: Dict[str, List[str]] = {}
    for k, v in exts.items():
        ext_oids[k] = list(v or [])

    return Profiles(ext_oids=ext_oids, classic_oids=classic, composite_oids=composite)


# ============================================================
# cert or spki 판별
# ============================================================
def _try_load_cert_or_spki(der: bytes):
    der2 = _maybe_unwrap_der_container(der)

    try:
        cert = CertificateLoose.load(der2)
        _ = cert["tbsCertificate"]
        _ = cert["signatureAlgorithm"]
        _ = cert["signatureValue"]
        return ("cert", cert)
    except Exception:
        pass

    try:
        spki = x509.PublicKeyInfo.load(der2)
        _ = spki["algorithm"]
        _ = spki["public_key"]
        return ("spki", spki)
    except Exception:
        pass

    try:
        spki = SubjectPublicKeyInfoLoose.load(der2)
        _ = spki["algorithm"]["algorithm"]
        _ = spki["subjectPublicKey"]
        return ("spki", spki)
    except Exception:
        pass

    raise ValueError("입력 데이터가 유효한 Certificate 또는 SPKI 구조가 아님")


# ============================================================
# extensions 파싱
# ============================================================
@dataclass
class ExtItem:
    oid: str
    critical: bool
    value_octets: bytes


def _parse_extensions_from_cert(cert: CertificateLoose, det: List[str]) -> List[ExtItem]:
    try:
        tbs_der = cert["tbsCertificate"].dump()
        tbs = TBSCertificateForExtLoose.load(tbs_der)

        exts = tbs["extensions"]
        if exts is core.VOID or exts is None:
            return []

        out: List[ExtItem] = []
        for ext in exts:
            oid = ext["extn_id"].dotted
            critical = bool(ext["critical"].native) if "critical" in ext else False
            value_octets = ext["extn_value"].native
            out.append(ExtItem(oid=oid, critical=critical, value_octets=value_octets))
        return out
    except Exception as e:
        det.append(f"[STRUCT] WARN extensions 분석 생략: {e}")
        return []


def _find_ext_first(exts: List[ExtItem], oid_list: List[str]) -> Optional[ExtItem]:
    s = set(oid_list or [])
    for e in exts:
        if e.oid in s:
            return e
    return None


# ============================================================
# outside 분류 및 기본 정합
# ============================================================
def _classify_outside(outer_oid: str, prof: Profiles) -> str:
    if outer_oid in prof.composite_oids:
        return "composite"
    if outer_oid in ALL_PQC:
        return "pure_pqc"
    if outer_oid in prof.classic_oids:
        return "pure_classic"
    return "unknown"


def _check_outside_structure(
    cert: CertificateLoose,
    tbs: TBSCertificateForExtLoose,
    outer_oid: str,
    outer_params,
    prof: Profiles,
    det: List[str],
) -> bool:
    inner_alg = tbs["signature"]
    inner_oid = inner_alg["algorithm"].dotted
    inner_params = _get_optional(inner_alg, "parameters")

    det.append(f"[STRUCT] signatureAlgorithm OID: {outer_oid}")
    det.append(f"[STRUCT] tbs.signature.algorithm OID: {inner_oid}")
    if inner_oid != outer_oid:
        det.append("[STRUCT] FAIL outer OID와 inner OID 불일치")
        return False

    if _param_canon(inner_params) != _param_canon(outer_params):
        det.append("[STRUCT] FAIL outer parameters와 inner parameters 불일치")
        return False

    spki = tbs["subjectPublicKeyInfo"]
    spki_oid = spki["algorithm"]["algorithm"].dotted
    det.append(f"[STRUCT] subjectPublicKeyInfo.algorithm OID: {spki_oid}")

    kind = _classify_outside(outer_oid, prof)
    det.append(f"[STRUCT] outside 알고리즘 분류: {kind}")

    if kind == "pure_pqc":
        if spki_oid not in ALL_PQC:
            det.append("[STRUCT] FAIL outside는 PQC인데 SPKI는 PQC가 아님")
            return False

        _, expected_pk_len, expected_sig_len = ALL_PQC[outer_oid]

        if not _params_absent_or_null(_get_optional(spki["algorithm"], "parameters")):
            det.append("[STRUCT] FAIL SPKI parameters present. pure PQC는 absent 또는 NULL 권고")
            return False
        if not _params_absent_or_null(outer_params):
            det.append("[STRUCT] FAIL signatureAlgorithm parameters present. pure PQC는 absent 또는 NULL 권고")
            return False

        pk_len = len(_bitstring_payload(spki["subjectPublicKey"]))
        det.append(f"[STRUCT] subjectPublicKey 길이: {pk_len} bytes, 기대 {expected_pk_len}")
        if pk_len != expected_pk_len:
            det.append("[STRUCT] FAIL 공개키 길이 불일치")
            return False

        sig_len = len(_bitstring_payload(cert["signatureValue"]))
        det.append(f"[STRUCT] signatureValue 길이: {sig_len} bytes, 기대 {expected_sig_len}")
        if sig_len != expected_sig_len:
            det.append("[STRUCT] FAIL 서명 길이 불일치")
            return False

        det.append("[STRUCT] OK outside PQC 구조 정합")
        return True

    if kind == "pure_classic":
        det.append("[STRUCT] OK outside classic 구조 정합")
        return True

    if kind == "composite":
        det.append("[STRUCT] OK outside composite 구조 정합")
        return True

    det.append("[STRUCT] FAIL outside 알고리즘을 profiles와 PQC 테이블에서 인식하지 못함")
    return False


# ============================================================
# Catalyst (구조 검사만 유지)
# ============================================================
@dataclass
class CatalystInfo:
    present: bool
    complete: bool
    alt_spki_der: Optional[bytes]
    alt_alg: Optional[AlgorithmIdentifierLoose]
    alt_sig_payload: Optional[bytes]


def _unwrap_extn_bitstring_payload(value_octets: bytes) -> Optional[bytes]:
    try:
        bs = core.BitString.load(value_octets)
        return _bitstring_payload(bs)
    except Exception:
        return None


def _is_ca_certificate(exts: List[ExtItem]) -> bool:
    e_basic = _find_ext_first(exts, ["2.5.29.19"])
    if e_basic is None:
        return False
    if isinstance(e_basic.value_octets, dict):
        return bool(e_basic.value_octets.get("ca"))
    try:
        basic = x509.BasicConstraints.load(_maybe_unwrap_der_container(e_basic.value_octets), strict=False)
        native = basic.native or {}
        if isinstance(native, dict):
            return bool(native.get("ca"))
    except Exception:
        return False
    return False


def _extract_catalyst_info(exts: List[ExtItem], prof: Profiles, det: List[str]) -> Tuple[bool, CatalystInfo]:
    o_spki = prof.ext_oids.get("catalyst_alt_spki", [])
    o_alg = prof.ext_oids.get("catalyst_alt_sigalg", [])
    o_val = prof.ext_oids.get("catalyst_alt_sigval", [])

    e_spki = _find_ext_first(exts, o_spki)
    e_alg = _find_ext_first(exts, o_alg)
    e_val = _find_ext_first(exts, o_val)

    triggered = (e_spki is not None) or (e_alg is not None) or (e_val is not None)
    if not triggered:
        det.append("[FEAT] OK catalyst 미적용")
        return True, CatalystInfo(False, False, None, None, None)

    det.append("[FEAT] catalyst 감지")

    if e_alg is None or e_val is None:
        if e_spki is not None and e_alg is None and e_val is None and _is_ca_certificate(exts):
            try:
                alt_spki = SubjectPublicKeyInfoLoose.load(e_spki.value_octets, strict=False)
                det.append(f"[STRUCT] catalyst issuer alt SPKI.algorithm OID: {alt_spki['algorithm']['algorithm'].dotted}")
                det.append("[FEAT] OK catalyst issuer alt SPKI hint")
                return True, CatalystInfo(False, False, None, None, None)
            except Exception as ex:
                det.append(f"[STRUCT] FAIL catalyst issuer alt SPKI DER 파싱 실패: {ex}")
                return False, CatalystInfo(True, False, None, None, None)
        det.append("[STRUCT] FAIL catalyst malformed: 2.5.29.73 과 2.5.29.74가 쌍으로 필요")
        return False, CatalystInfo(True, False, None, None, None)

    if e_spki is None:
        det.append("[STRUCT] FAIL catalyst: 2.5.29.72 없음. 단독 검증 모드에서 대체 공개키를 얻을 수 없음")
        return False, CatalystInfo(True, False, None, None, None)

    try:
        alt_spki = SubjectPublicKeyInfoLoose.load(e_spki.value_octets)
        alt_spki_oid = alt_spki["algorithm"]["algorithm"].dotted
        det.append(f"[STRUCT] alt SPKI.algorithm OID: {alt_spki_oid}")
    except Exception as ex:
        det.append(f"[STRUCT] FAIL alt SPKI DER 파싱 실패: {ex}")
        return False, CatalystInfo(True, False, None, None, None)

    try:
        alt_alg = AlgorithmIdentifierLoose.load(_maybe_unwrap_der_container(e_alg.value_octets), strict=False)
        alt_alg_oid = alt_alg["algorithm"].dotted
        det.append(f"[STRUCT] alt signatureAlgorithm OID: {alt_alg_oid}")
    except Exception as ex:
        det.append(f"[STRUCT] FAIL alt signatureAlgorithm DER 파싱 실패: {ex}")
        return False, CatalystInfo(True, False, None, None, None)

    raw_alt_sigval = bytes(e_val.value_octets)
    det.append(f"[STRUCT] altSignatureValue raw extnValue len: {len(raw_alt_sigval)}")

    alt_sig_payload = _unwrap_extn_bitstring_payload(raw_alt_sigval)
    if alt_sig_payload is None:
        det.append("[STRUCT] FAIL altSignatureValue가 BIT STRING DER이 아님")
        return False, CatalystInfo(True, False, None, None, None)

    det.append(f"[STRUCT] altSignatureValue payload len: {len(alt_sig_payload)}")
    det.append("[FEAT] OK catalyst 구조/필드 정합 (issuer alt SPKI로 직접 검증 예정)")
    return True, CatalystInfo(True, True, e_spki.value_octets, alt_alg, alt_sig_payload)


def _filter_extensions_for_alt_tbs(exts_raw: Optional[Any]) -> Optional[Any]:
    """
    Filter out altSignatureValue extension from extensions for alt TBS reconstruction.
    Per RFC 9763, the alternative signature is computed over TBS without altSignatureValue.
    """
    if exts_raw is None:
        return None

    OID_ALT_SIGVAL = "2.5.29.74"  # altSignatureValue

    try:
        from asn1crypto import x509 as asn1_x509

        # exts_raw could be x509.Extensions or core.Any wrapping extensions
        if hasattr(exts_raw, '__iter__') and not isinstance(exts_raw, (bytes, str)):
            # It's an iterable (like x509.Extensions)
            filtered = []
            for ext in exts_raw:
                ext_oid = ext['extn_id'].dotted if hasattr(ext['extn_id'], 'dotted') else str(ext['extn_id'])
                if ext_oid != OID_ALT_SIGVAL:
                    filtered.append(ext)

            if not filtered:
                return None

            # Rebuild extensions
            new_exts = asn1_x509.Extensions()
            for ext in filtered:
                new_exts.append(ext)

            return new_exts
        else:
            # Try to parse as Extensions
            exts = asn1_x509.Extensions.load(exts_raw.dump())
            filtered = []
            for ext in exts:
                ext_oid = ext['extn_id'].dotted
                if ext_oid != OID_ALT_SIGVAL:
                    filtered.append(ext)

            if not filtered:
                return None

            new_exts = asn1_x509.Extensions()
            for ext in filtered:
                new_exts.append(ext)

            return new_exts
    except Exception:
        # If filtering fails, return original
        return exts_raw


def _build_catalyst_alt_tbs_der(
    base_cert_der: bytes,
    alt_alg: AlgorithmIdentifierLoose,
    alt_subject_spki_der: bytes,
    det: List[str],
) -> Tuple[bool, Optional[bytes]]:
    """
    Catalyst alternative signature 검증용 pre-TBS DER를 재구성한다.
    RFC 9763에 따라 altSignatureValue 확장은 서명 대상에서 제외한다.
    """
    try:
        base = CertificateLoose.load(_maybe_unwrap_der_container(base_cert_der))
        tbs_der = base["tbsCertificate"].dump()
        tbs = TBSCertificateForExtLoose.load(tbs_der)

        # subjectPublicKeyInfo는 altSubjectPublicKeyInfo로 교체
        alt_spki = SubjectPublicKeyInfoLoose.load(_maybe_unwrap_der_container(alt_subject_spki_der), strict=False)

        # Filter out altSignatureValue from extensions
        exts_raw = _get_optional(tbs, "extensions")
        filtered_exts = _filter_extensions_for_alt_tbs(exts_raw)

        tbs_map: Dict[str, Any] = {}
        _maybe_put(tbs_map, "version", _get_optional(tbs, "version"))
        tbs_map["serialNumber"] = tbs["serialNumber"]
        tbs_map["signature"] = alt_alg
        tbs_map["issuer"] = tbs["issuer"]
        tbs_map["validity"] = tbs["validity"]
        tbs_map["subject"] = tbs["subject"]
        tbs_map["subjectPublicKeyInfo"] = alt_spki
        _maybe_put(tbs_map, "issuerUniqueID", _get_optional(tbs, "issuerUniqueID"))
        _maybe_put(tbs_map, "subjectUniqueID", _get_optional(tbs, "subjectUniqueID"))
        _maybe_put(tbs_map, "extensions", filtered_exts)

        delta_tbs = TBSCertificateLoose(tbs_map)
        delta_tbs_der = delta_tbs.dump()
        det.append(f"[CAT] reconstructed alt TBS ready: alg={alt_alg['algorithm'].dotted}")
        return True, delta_tbs_der
    except Exception as e:
        det.append(f"[CAT] FAIL reconstruct alt TBS: {e}")
        return False, None


def _openssl_env_for_verify(openssl_modules_dir: Optional[str], openssl_extra_path: Optional[str]) -> Dict[str, str]:
    env = os.environ.copy()
    if openssl_extra_path:
        env["PATH"] = openssl_extra_path + os.pathsep + env.get("PATH", "")
    if openssl_modules_dir:
        env["OPENSSL_MODULES"] = openssl_modules_dir
    return env


def _run_openssl_pkeyutl_verify_raw(
    openssl_path: str,
    msg: bytes,
    sig: bytes,
    pubkey_der: bytes,
    openssl_modules_dir: Optional[str],
    openssl_extra_path: Optional[str],
    disable_oqsprovider: bool,
    det: List[str],
) -> Tuple[bool, str]:
    env = _openssl_env_for_verify(openssl_modules_dir, openssl_extra_path)

    attempts: List[Tuple[str, List[str]]] = [("default", [])]
    if openssl_modules_dir and not disable_oqsprovider:
        attempts.append(
            (
                "oqsprovider",
                [
                    "-provider-path", openssl_modules_dir,
                    "-provider", "default",
                    "-provider", "oqsprovider",
                ],
            )
        )

    with tempfile.TemporaryDirectory(prefix="cat_verify_") as td:
        msg_path = os.path.join(td, "msg.bin")
        sig_path = os.path.join(td, "sig.bin")
        pub_path = os.path.join(td, "pub.der")

        with open(msg_path, "wb") as f:
            f.write(msg)
        with open(sig_path, "wb") as f:
            f.write(sig)
        with open(pub_path, "wb") as f:
            f.write(pubkey_der)

        for label, provider_args in attempts:
            cmd = [
                openssl_path or "openssl",
                "pkeyutl",
                *provider_args,
                "-verify",
                "-pubin",
                "-inkey", pub_path,
                "-keyform", "DER",
                "-rawin",
                "-in", msg_path,
                "-sigfile", sig_path,
            ]
            cp = subprocess.run(cmd, capture_output=True, text=True, env=env)
            if cp.returncode == 0:
                det.append(f"[CAT] verify_attempt={label} result=OK")
                return True, label

            det.append(f"[CAT] verify_attempt={label} result=FAIL")
            if cp.stdout.strip():
                det.append(f"[CAT] openssl stdout: {cp.stdout.strip()}")
            if cp.stderr.strip():
                det.append(f"[CAT] openssl stderr: {cp.stderr.strip()}")

    return False, attempts[-1][0]


def _find_subject_matches_in_store(subject_any: core.Any, chain_store_dir: str) -> List[bytes]:
    target_key = _name_key_from_any(subject_any)
    if not target_key:
        return []

    out: List[bytes] = []
    for der in _load_all_der_certs_from_dir(chain_store_dir):
        try:
            cert = CertificateLoose.load(_maybe_unwrap_der_container(der))
            tbs = TBSCertificateForExtLoose.load(cert["tbsCertificate"].dump())
            if _name_key_from_any(tbs["subject"]) == target_key:
                out.append(der)
        except Exception:
            continue
    return out


def _verify_catalyst_alt_signature(
    base_cert_der: bytes,
    cat_info: CatalystInfo,
    chain_store_dir: str,
    prof: Profiles,
    openssl_path: str,
    openssl_modules_dir: Optional[str],
    openssl_extra_path: Optional[str],
    disable_oqsprovider: bool,
    pqc_chain_policy: str,
    det: List[str],
) -> bool:
    try:
        cert = CertificateLoose.load(_maybe_unwrap_der_container(base_cert_der))
        tbs = TBSCertificateForExtLoose.load(cert["tbsCertificate"].dump())
        issuer_any = tbs["issuer"]
    except Exception as ex:
        det.append(f"[CAT] FAIL leaf issuer 파싱 실패: {ex}")
        return False

    ok_tbs, alt_tbs_der = _build_catalyst_alt_tbs_der(
        base_cert_der=base_cert_der,
        alt_alg=cat_info.alt_alg,
        alt_subject_spki_der=cat_info.alt_spki_der,
        det=det,
    )
    if not ok_tbs or alt_tbs_der is None:
        return False

    issuer_candidates = _find_subject_matches_in_store(issuer_any, chain_store_dir)
    if not issuer_candidates:
        det.append("[CAT] FAIL catalyst issuer certificate not found in chain-store")
        if pqc_chain_policy.upper() == "SKIP":
            det.append("[CAT] SKIP pqc chain policy (issuer missing)")
            return True
        return False

    o_spki = prof.ext_oids.get("catalyst_alt_spki", [])
    chosen_issuer_der: Optional[bytes] = None
    if len(issuer_candidates) > 1:
        det.append(f"[CAT] WARN multiple issuer candidates in chain-store: {len(issuer_candidates)}")

    for cand_der in issuer_candidates:
        try:
            cand_cert = CertificateLoose.load(_maybe_unwrap_der_container(cand_der))
            cand_exts = _parse_extensions_from_cert(cand_cert, det=[])
            if _find_ext_first(cand_exts, o_spki) is not None:
                chosen_issuer_der = cand_der
                break
        except Exception:
            continue

    if chosen_issuer_der is None:
        chosen_issuer_der = issuer_candidates[0]

    issuer_cert = CertificateLoose.load(_maybe_unwrap_der_container(chosen_issuer_der))
    issuer_exts = _parse_extensions_from_cert(issuer_cert, det=[])
    issuer_alt_spki_ext = _find_ext_first(issuer_exts, o_spki)
    if issuer_alt_spki_ext is None:
        det.append("[CAT] FAIL issuer cert에 catalyst alt SPKI가 없음")
        return False

    try:
        issuer_alt_spki = SubjectPublicKeyInfoLoose.load(
            _maybe_unwrap_der_container(issuer_alt_spki_ext.value_octets),
            strict=False,
        )
        issuer_alt_spki_der = issuer_alt_spki.dump()
        det.append(f"[CAT] issuer alt SPKI.algorithm OID: {issuer_alt_spki['algorithm']['algorithm'].dotted}")
    except Exception as ex:
        det.append(f"[CAT] FAIL issuer alt SPKI DER 파싱 실패: {ex}")
        return False

    ok_verify, provider_used = _run_openssl_pkeyutl_verify_raw(
        openssl_path=openssl_path,
        msg=alt_tbs_der,
        sig=cat_info.alt_sig_payload,
        pubkey_der=issuer_alt_spki_der,
        openssl_modules_dir=openssl_modules_dir,
        openssl_extra_path=openssl_extra_path,
        disable_oqsprovider=disable_oqsprovider,
        det=det,
    )
    if ok_verify:
        det.append(f"[CAT] OK catalyst alt signature verified via issuer alt SPKI provider={provider_used}")
        det.append("[CAT] issuer alt SPKI authenticated by base certificate chain")
        return True

    if pqc_chain_policy.upper() == "SKIP":
        det.append("[CAT] SKIP pqc chain policy (alt signature verify fail)")
        return True

    det.append("[CAT] FAIL catalyst alt signature verification failed")
    return False



# ============================================================
# Bound
# - peer hash 매칭 + peer까지 체인검증(통합 정책)
# ============================================================
class RelatedCertificate(core.Sequence):
    _fields = [
        ("hashAlgorithm", AlgorithmIdentifierLoose),
        ("hashValue", core.OctetString),
    ]


def _sha256_file(path: str) -> bytes:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.digest()


def _find_bound_peer_path(
    exts: List[ExtItem],
    prof: Profiles,
    bound_dir: Optional[str],
    det: List[str],
) -> Tuple[bool, bool, Optional[str]]:
    oids = prof.ext_oids.get("bound_peer_hash", [])
    if not oids:
        det.append("[FEAT] OK bound 미적용")
        return True, True, None

    e = _find_ext_first(exts, oids)
    if e is None:
        det.append("[FEAT] OK bound 미적용")
        return True, True, None

    det.append("[FEAT] bound 감지")

    if not bound_dir:
        det.append("[FEAT] FAIL --bound-dir 필요")
        return True, False, None
    if not os.path.isdir(bound_dir):
        det.append(f"[FEAT] FAIL bound-dir가 디렉터리가 아님: {bound_dir}")
        return True, False, None

    try:
        rel = RelatedCertificate.load(e.value_octets)
        hash_value = rel["hashValue"].native
    except Exception as ex:
        det.append(f"[STRUCT] FAIL bound 확장 값 파싱 실패: {ex}")
        return False, False, None

    peer_path = None
    for root, _, files in os.walk(bound_dir):
        for fn in files:
            low = fn.lower()
            if not low.endswith((".der", ".cer", ".crt", ".pem")):
                continue
            p = os.path.join(root, fn)
            try:
                if _sha256_file(p) == hash_value:
                    peer_path = p
                    break
            except Exception:
                continue
        if peer_path:
            break

    if not peer_path:
        det.append("[FEAT] FAIL bound peer 인증서를 bound-dir에서 찾지 못함")
        return True, False, None

    det.append(f"[FEAT] OK bound peer 후보 발견: {peer_path}")
    return True, True, peer_path


# ============================================================
# Chain-store 인덱스 (기존 코드 유지)
# ============================================================
def _unwrap_explicit_ctx_bytes(der: bytes) -> bytes:
    if not der:
        return der
    if (der[0] & 0xE0) == 0xA0:
        try:
            return core.Any.load(der).contents
        except Exception:
            return der
    return der


def _name_key_from_der(name_der: bytes) -> Optional[str]:
    try:
        nm = x509.Name.load(name_der, strict=False)
        return repr(nm.native)
    except Exception:
        return None


def _name_key_from_any(anyv: core.Any) -> Optional[str]:
    try:
        b = anyv.dump()
    except Exception:
        return None
    b = _maybe_unwrap_der_container(b)
    b = _unwrap_explicit_ctx_bytes(b)
    return _name_key_from_der(b)


def _load_all_der_certs_from_dir(dir_path: str) -> List[bytes]:
    ders: List[bytes] = []
    seen: Set[bytes] = set()
    for root, _, files in os.walk(dir_path):
        for fn in files:
            if os.path.splitext(fn.lower())[1] not in (".der", ".crt", ".cer", ".pem"):
                continue
            p = os.path.join(root, fn)
            try:
                blocks = read_blocks_as_der(p)
            except Exception:
                continue
            for typ, der in blocks:
                if typ and "PRIVATE KEY" in typ.upper():
                    continue
                try:
                    _ = CertificateLoose.load(_maybe_unwrap_der_container(der))
                    norm = _maybe_unwrap_der_container(der)
                    if norm not in seen:
                        seen.add(norm)
                        ders.append(der)
                except Exception:
                    continue
    return ders


def build_chain_subject_to_spki_index(chain_store_dir: str) -> Dict[str, bytes]:
    out: Dict[str, bytes] = {}
    for der in _load_all_der_certs_from_dir(chain_store_dir):
        try:
            c = CertificateLoose.load(_maybe_unwrap_der_container(der))
            tbs_der = c["tbsCertificate"].dump()
            tbs = TBSCertificateForExtLoose.load(tbs_der)
            subj_any = tbs["subject"]
            spki_der = tbs["subjectPublicKeyInfo"].dump()
            key = _name_key_from_any(subj_any)
            if key:
                out[key] = spki_der
        except Exception:
            continue
    return out


# ============================================================
# Chameleon DCD (기존 코드 유지)
# ============================================================
@dataclass
class DcdParsed:
    serial: int
    sig_alg: Optional[AlgorithmIdentifierLoose]
    issuer_any: Optional[core.Any]
    validity_any: Optional[core.Any]
    subject_any: Optional[core.Any]
    spki: SubjectPublicKeyInfoLoose
    extensions: Optional[x509.Extensions]
    sig_value_payload: bytes


def _unwrap_explicit_ctx(der: bytes) -> bytes:
    if not der:
        return der
    if (der[0] & 0xE0) == 0xA0:
        try:
            return core.Any.load(der).contents
        except Exception:
            return der
    return der


def _algid_from_der_robust(der: bytes) -> AlgorithmIdentifierLoose:
    cur = _maybe_unwrap_der_container(der)
    cur = _unwrap_explicit_ctx(cur)

    try:
        return AlgorithmIdentifierLoose.load(cur, strict=False)
    except Exception:
        pass

    class _AnySeq(core.SequenceOf):
        _child_spec = core.Any

    seq = _AnySeq.load(cur, strict=False)
    if len(seq) < 1:
        raise ValueError("AlgorithmIdentifier empty sequence")

    oid_der = seq[0].dump()
    oid_der = _unwrap_explicit_ctx(_maybe_unwrap_der_container(oid_der))
    oid = core.ObjectIdentifier.load(oid_der)

    m: Dict[str, Any] = {"algorithm": oid}
    if len(seq) >= 2:
        m["parameters"] = seq[1]
    return AlgorithmIdentifierLoose(m)


# (중간 DCD 함수들은 네가 준 그대로라서 생략 없이 유지해야 함)
# ---- 너가 준 파일 그대로 붙여넣기 위해 아래부터는 원본 그대로 이어짐 ----

def _parse_dcd_value_fallback_anyseq(dcd_der: bytes, det: List[str]) -> Tuple[bool, Optional[DcdParsed]]:
    def _read_len(buf: bytes, off: int) -> Tuple[int, int]:
        if off >= len(buf):
            raise ValueError("truncated")
        b = buf[off]
        off += 1
        if b < 0x80:
            return b, off
        n = b & 0x7F
        if n == 0 or n > 4:
            raise ValueError("invalid length")
        if off + n > len(buf):
            raise ValueError("truncated length")
        v = 0
        for i in range(n):
            v = (v << 8) | buf[off + i]
        off += n
        return v, off

    def _read_tlv(buf: bytes, off: int) -> Tuple[int, bytes, int]:
        if off >= len(buf):
            raise ValueError("truncated")
        tag = buf[off]
        off0 = off
        off += 1
        ln, off = _read_len(buf, off)
        end = off + ln
        if end > len(buf):
            raise ValueError("truncated value")
        return tag, buf[off0:end], end

    def _unwrap_explicit(full_tlv: bytes) -> bytes:
        if not full_tlv:
            return full_tlv
        off = 1
        ln, off = _read_len(full_tlv, off)
        return full_tlv[off: off + ln]

    try:
        if not dcd_der or dcd_der[0] != 0x30:
            det.append("[DCD] fallback(anyseq): not a SEQUENCE")
            return False, None

        off = 1
        seq_len, off = _read_len(dcd_der, off)
        end = off + seq_len
        if end > len(dcd_der):
            det.append("[DCD] fallback(anyseq): truncated SEQUENCE")
            return False, None

        elems: List[bytes] = []
        cur = off
        while cur < end:
            tag, full, nxt = _read_tlv(dcd_der, cur)
            elems.append(full)
            cur = nxt

        tags = [f"0x{e[0]:02X}" for e in elems]
        det.append(f"[DCD] fallback(anyseq): element tags={','.join(tags)}")

        serial: Optional[int] = None
        spki_obj: Optional[SubjectPublicKeyInfoLoose] = None
        sig_payload: Optional[bytes] = None
        sig_alg: Optional[AlgorithmIdentifierLoose] = None
        issuer_any = None
        validity_any = None
        subject_any = None
        exts_norm: Optional[x509.Extensions] = None

        def _try_parse_spki(der0: bytes) -> Optional[SubjectPublicKeyInfoLoose]:
            try:
                sp = SubjectPublicKeyInfoLoose.load(der0, strict=False)
                _ = sp["algorithm"]["algorithm"].dotted
                _ = sp["subjectPublicKey"]
                return sp
            except Exception:
                return None

        def _try_parse_algid(der0: bytes) -> Optional[AlgorithmIdentifierLoose]:
            try:
                a = AlgorithmIdentifierLoose.load(der0, strict=False)
                _ = a["algorithm"].dotted
                return a
            except Exception:
                return None

        for full in elems:
            t = full[0]
            if t == 0x02 and serial is None:
                try:
                    serial = int(core.Integer.load(full).native)
                except Exception:
                    pass
            elif t == 0x03 and sig_payload is None:
                try:
                    bs = core.BitString.load(full, strict=False)
                    sig_payload = _bitstring_payload(bs)
                except Exception:
                    pass
            elif t == 0x04 and sig_payload is None:
                try:
                    sig_payload = bytes(core.OctetString.load(full, strict=False).native)
                except Exception:
                    pass
            elif t == 0x30 and spki_obj is None:
                sp = _try_parse_spki(full)
                if sp is not None:
                    spki_obj = sp
                else:
                    a = _try_parse_algid(full)
                    if a is not None and sig_alg is None:
                        sig_alg = a

        for full in elems:
            t = full[0]
            if (t & 0xE0) != 0xA0:
                continue
            inner = _unwrap_explicit(full)
            if not inner:
                continue

            tagno = t & 0x1F
            if tagno == 0 and sig_alg is None:
                a = _try_parse_algid(inner)
                if a is not None:
                    sig_alg = a
            elif tagno == 4 and exts_norm is None:
                try:
                    exts_norm = x509.Extensions.load(inner, strict=False)
                except Exception:
                    pass
            else:
                try:
                    anyv = core.Any.load(inner, strict=False)
                    if tagno == 1 and issuer_any is None:
                        issuer_any = anyv
                    elif tagno == 2 and validity_any is None:
                        validity_any = anyv
                    elif tagno == 3 and subject_any is None:
                        subject_any = anyv
                except Exception:
                    pass

            if spki_obj is None:
                sp = _try_parse_spki(inner)
                if sp is not None:
                    spki_obj = sp
            if sig_payload is None:
                try:
                    if inner and inner[0] == 0x03:
                        bs = core.BitString.load(inner, strict=False)
                        sig_payload = _bitstring_payload(bs)
                    elif inner and inner[0] == 0x04:
                        sig_payload = bytes(core.OctetString.load(inner, strict=False).native)
                except Exception:
                    pass

        if serial is None:
            det.append("[DCD] fallback(anyseq): serialNumber not found")
            return False, None
        if spki_obj is None:
            det.append("[DCD] fallback(anyseq): subjectPublicKeyInfo not found")
            return False, None
        if sig_payload is None:
            det.append("[DCD] fallback(anyseq): signatureValue not found")
            return False, None

        det.append("[DCD] parse variant: fallback tlv-scan")
        det.append(f"[DCD] serialNumber: {serial}")
        try:
            det.append(f"[DCD] subjectPublicKeyInfo.algorithm OID: {spki_obj['algorithm']['algorithm'].dotted}")
        except Exception:
            pass
        det.append(f"[DCD] signatureValue payload len: {len(sig_payload)}")

        return True, DcdParsed(
            serial=serial,
            sig_alg=sig_alg,
            issuer_any=issuer_any,
            validity_any=validity_any,
            subject_any=subject_any,
            spki=spki_obj,
            extensions=exts_norm,
            sig_value_payload=sig_payload,
        )

    except Exception as e:
        det.append(f"[DCD] fallback(anyseq) exception: {e}")
        return False, None


def _parse_dcd_value(dcd_der: bytes, det: List[str]) -> Tuple[bool, Optional[DcdParsed]]:
    dcd_der2 = _maybe_unwrap_der_container(dcd_der)

    candidates = [
        (DeltaCertificateDescriptorLoose, True, "EXPLICIT strict (BitString)"),
        (DeltaCertificateDescriptorLoose, False, "EXPLICIT loose (BitString)"),
        (DeltaCertificateDescriptorLooseImplicit, False, "IMPLICIT loose (BitString)"),
        (DeltaCertificateDescriptorLooseOctet, False, "EXPLICIT loose (OctetString)"),
    ]

    last_err: Optional[Exception] = None

    for spec, strict, label in candidates:
        try:
            dcd = spec.load(dcd_der2, strict=strict)
            serial = int(dcd["serialNumber"].native)

            sig_alg = None
            sig_raw = _get_optional(dcd, "signature")
            if sig_raw is not None:
                sig_alg = _algid_from_der_robust(sig_raw.dump())

            issuer_any = _get_optional(dcd, "issuer")
            validity_any = _get_optional(dcd, "validity")
            subject_any = _get_optional(dcd, "subject")

            spki = dcd["subjectPublicKeyInfo"]
            exts = _get_optional(dcd, "extensions")

            sig_value = dcd["signatureValue"]
            if isinstance(sig_value, core.BitString):
                sig_payload = _bitstring_payload(sig_value)
            elif isinstance(sig_value, core.OctetString):
                sig_payload = bytes(sig_value.native)
            else:
                sig_payload = bytes(sig_value.dump())

            det.append(f"[DCD] parse variant: {label}")
            det.append(f"[DCD] serialNumber: {serial}")
            det.append(f"[DCD] signature present: {'YES' if sig_alg is not None else 'NO'}")
            det.append(f"[DCD] issuer present: {'YES' if issuer_any is not None else 'NO'}")
            det.append(f"[DCD] signatureValue payload len: {len(sig_payload)}")

            exts_norm = None
            if exts is not None and exts is not core.VOID:
                if isinstance(exts, x509.Extensions):
                    exts_norm = exts
                else:
                    exts_norm = x509.Extensions.load(exts.dump(), strict=False)

            return True, DcdParsed(
                serial=serial,
                sig_alg=sig_alg,
                issuer_any=issuer_any,
                validity_any=validity_any,
                subject_any=subject_any,
                spki=spki,
                extensions=exts_norm,
                sig_value_payload=sig_payload,
            )
        except Exception as e:
            last_err = e
            continue

    ok2, parsed2 = _parse_dcd_value_fallback_anyseq(dcd_der2, det)
    if ok2:
        return True, parsed2

    det.append(f"[DCD] FAIL DCD 파싱 실패: {last_err}")
    return False, None


def _ext_equal(a: x509.Extension, b: x509.Extension) -> bool:
    try:
        if a["extn_id"].dotted != b["extn_id"].dotted:
            return False
        if bool(a["critical"].native) != bool(b["critical"].native):
            return False
        return bytes(a["extn_value"].native) == bytes(b["extn_value"].native)
    except Exception:
        return False


def _reconstruct_delta_from_base_and_dcd(
    base_cert_der: bytes,
    dcd_der: bytes,
    dcd_oid: str,
    det: List[str],
) -> Tuple[bool, Optional[bytes], Optional[DcdParsed]]:
    try:
        base_cert = CertificateLoose.load(_maybe_unwrap_der_container(base_cert_der))
        base_tbs_der = base_cert["tbsCertificate"].dump()
        base_tbs = TBSCertificateForExtLoose.load(base_tbs_der)
        base_exts = base_tbs["extensions"]
    except Exception as e:
        det.append(f"[DCD] FAIL base cert 파싱 실패: {e}")
        return False, None, None

    ok, parsed = _parse_dcd_value(dcd_der, det)
    if not ok or parsed is None:
        return False, None, None

    base_ext_list: List[x509.Extension] = []
    if base_exts is not None and base_exts is not core.VOID:
        try:
            for ext in base_exts:
                base_ext_list.append(ext)
        except Exception:
            base_ext_list = []

    base_exts_wo_dcd: List[x509.Extension] = []
    for ext in base_ext_list:
        if ext["extn_id"].dotted == dcd_oid:
            continue
        base_exts_wo_dcd.append(ext)

    patched_exts: List[x509.Extension] = base_exts_wo_dcd

    if parsed.extensions is not None and parsed.extensions is not core.VOID:
        dcd_ext_list: List[x509.Extension] = [ext for ext in parsed.extensions]

        for ext in dcd_ext_list:
            if ext["extn_id"].dotted == dcd_oid:
                det.append("[DCD] FAIL DCD.extensions에 DCD OID 포함")
                return False, None, None

        base_oid_set = {e["extn_id"].dotted for e in base_exts_wo_dcd}
        for ext in dcd_ext_list:
            oid = ext["extn_id"].dotted
            if oid not in base_oid_set:
                det.append(f"[DCD] FAIL DCD.extensions에 base에 없는 확장 타입 포함: {oid}")
                return False, None, None

        base_by_oid = {e["extn_id"].dotted: e for e in base_exts_wo_dcd}
        for ext in dcd_ext_list:
            oid = ext["extn_id"].dotted
            if oid in base_by_oid and _ext_equal(ext, base_by_oid[oid]):
                det.append(f"[DCD] FAIL DCD.extensions에 base와 동일한 확장 포함: {oid}")
                return False, None, None

        base_order = [e["extn_id"].dotted for e in base_exts_wo_dcd]
        dcd_order = [e["extn_id"].dotted for e in dcd_ext_list]
        base_pos = {oid: i for i, oid in enumerate(base_order)}

        last = -1
        for oid in dcd_order:
            pos = base_pos.get(oid, -1)
            if pos < last:
                det.append("[DCD] FAIL DCD.extensions 순서가 base 확장 순서와 불일치")
                return False, None, None
            last = pos

        patch_map = {e["extn_id"].dotted: e for e in dcd_ext_list}
        new_list: List[x509.Extension] = []
        for ext in base_exts_wo_dcd:
            oid = ext["extn_id"].dotted
            new_list.append(patch_map.get(oid, ext))
        patched_exts = new_list

    base_outer_algid = _algid_from_der_robust(base_cert["signatureAlgorithm"].dump())

    if parsed.sig_alg is not None:
        delta_algid = parsed.sig_alg
        det.append(f"[DCD] signatureAlgorithm from DCD: {delta_algid['algorithm'].dotted}")
    else:
        delta_algid = base_outer_algid
        det.append(f"[DCD] signatureAlgorithm from base: {delta_algid['algorithm'].dotted}")

    issuer_any = parsed.issuer_any if parsed.issuer_any is not None else base_tbs["issuer"]
    validity_any = parsed.validity_any if parsed.validity_any is not None else base_tbs["validity"]
    subject_any = parsed.subject_any if parsed.subject_any is not None else base_tbs["subject"]

    tbs_map: Dict[str, Any] = {}
    _maybe_put(tbs_map, "version", _get_optional(base_tbs, "version"))
    tbs_map["serialNumber"] = core.Integer(parsed.serial)
    tbs_map["signature"] = delta_algid
    tbs_map["issuer"] = issuer_any
    tbs_map["validity"] = validity_any
    tbs_map["subject"] = subject_any
    tbs_map["subjectPublicKeyInfo"] = parsed.spki
    _maybe_put(tbs_map, "issuerUniqueID", _get_optional(base_tbs, "issuerUniqueID"))
    _maybe_put(tbs_map, "subjectUniqueID", _get_optional(base_tbs, "subjectUniqueID"))

    try:
        tbs_map["extensions"] = x509.Extensions(patched_exts)
    except Exception:
        pass

    try:
        delta_tbs = TBSCertificateLoose(tbs_map)
        delta_tbs_der = delta_tbs.dump()
    except Exception as e:
        det.append(f"[DCD] FAIL delta TBS 재인코딩 실패: {e}")
        return False, None, None

    try:
        delta_cert = CertificateLoose()
        delta_cert["tbsCertificate"] = core.Any.load(delta_tbs_der)
        delta_cert["signatureAlgorithm"] = delta_algid
        delta_cert["signatureValue"] = core.BitString.load(_bitstring_der_from_payload(parsed.sig_value_payload))
        delta_der = delta_cert.dump()
    except Exception as e:
        det.append(f"[DCD] FAIL delta cert 재구성 실패: {e}")
        return False, None, None

    det.append("[DCD] OK reconstructed delta DER 생성 완료")
    return True, delta_der, parsed


def _check_chameleon_by_dcd(
    base_cert_der: bytes,
    exts: List[ExtItem],
    prof: Profiles,
    det: List[str],
) -> Tuple[bool, bool, Optional[bytes]]:
    oids = prof.ext_oids.get("chameleon_dcd", [])
    if not oids:
        det.append("[FEAT] OK chameleon 미적용")
        return True, True, None

    e = _find_ext_first(exts, oids)
    if e is None:
        det.append("[FEAT] OK chameleon 미적용")
        return True, True, None

    det.append("[FEAT] chameleon DCD 확장 존재")

    dcd_oid = e.oid
    dcd_value_der = e.value_octets

    ok_rec, delta_der, _parsed = _reconstruct_delta_from_base_and_dcd(
        base_cert_der=base_cert_der,
        dcd_der=dcd_value_der,
        dcd_oid=dcd_oid,
        det=det,
    )
    if not ok_rec or delta_der is None:
        det.append("[FEAT] FAIL DCD reconstructed delta 생성 실패")
        return False, False, None

    det.append("[FEAT] OK chameleon reconstructed delta 준비 완료 (서명검증은 체인검증으로 대체)")
    return True, True, delta_der


# ============================================================
# 단일 DER 블록 검사
# ============================================================
def check_one_der_block(
    target_path: str,
    pem_type: Optional[str],
    der: bytes,
    det: List[str],
    prof: Profiles,
    bound_dir: Optional[str],
    chain_store: Optional[str],
    chain_openssl: str,
    chain_max_depth: int,
    allow_selfsigned_leaf_cli: bool,
    openssl_modules_dir: Optional[str],
    openssl_extra_path: Optional[str],
    disable_oqsprovider: bool,
    pqc_chain_policy: str,
    composite_chain_policy: str,
    show_chain: bool,
) -> Tuple[str, str, str, str]:
    if pem_type is not None:
        up = pem_type.upper()
        if "PRIVATE KEY" in up or "ENCRYPTED PRIVATE KEY" in up:
            det.append(f"[STRUCT] SKIP PEM type={pem_type} (key material)")
            return "SKIP", "SKIP", "SKIP", "SKIP"

    struct_status = "OK"
    feat_status = "OK"
    chain_status = "OK"
    delta_der: Optional[bytes] = None

    try:
        kind, obj = _try_load_cert_or_spki(der)
    except Exception as e:
        det.append(f"[STRUCT] FAIL 로드 실패: {e}")
        return "FAIL", "SKIP", "SKIP", "FAIL"

    if kind != "cert":
        det.append(f"[STRUCT] SKIP {kind} 입력은 Certificate 검사 흐름에서 생략")
        return "SKIP", "SKIP", "SKIP", "SKIP"

    cert: CertificateLoose = obj

    outer_alg = cert["signatureAlgorithm"]
    outer_oid = outer_alg["algorithm"].dotted
    outer_params = _get_optional(outer_alg, "parameters")

    try:
        tbs_der = cert["tbsCertificate"].dump()
        tbs = TBSCertificateForExtLoose.load(tbs_der)
    except Exception as e:
        det.append(f"[STRUCT] FAIL tbsCertificate 파싱 실패: {e}")
        return "FAIL", "SKIP", "SKIP", "FAIL"

    exts = _parse_extensions_from_cert(cert, det)
    det.append(f"[STRUCT] extensions count: {len(exts)}")

    ok_out = _check_outside_structure(cert, tbs, outer_oid, outer_params, prof, det)
    if not ok_out:
        struct_status = "FAIL"

    ok_cat_struct, cat_info = _extract_catalyst_info(exts, prof, det)
    if not ok_cat_struct:
        struct_status = "FAIL"

    ok_cha_struct, ok_cha_feat, delta_der = _check_chameleon_by_dcd(
        base_cert_der=der,
        exts=exts,
        prof=prof,
        det=det,
    )
    if not ok_cha_struct:
        struct_status = "FAIL"
    if not ok_cha_feat:
        feat_status = "FAIL"

    ok_bnd_struct, ok_bnd_feat, bound_peer_path = _find_bound_peer_path(exts, prof, bound_dir, det)
    if not ok_bnd_struct:
        struct_status = "FAIL"
    if not ok_bnd_feat:
        feat_status = "FAIL"

    bound_peer_der: Optional[bytes] = None
    if bound_peer_path:
        try:
            blocks = read_blocks_as_der(bound_peer_path)
            for typ2, der2 in blocks:
                if typ2 and "PRIVATE KEY" in typ2.upper():
                    continue
                k2, obj2 = _try_load_cert_or_spki(der2)
                if k2 == "cert":
                    bound_peer_der = der2
                    break
            if bound_peer_der is None:
                det.append("[FEAT] FAIL bound peer 파일에서 Certificate 블록을 찾지 못함")
                feat_status = "FAIL"
        except Exception as e:
            det.append(f"[FEAT] FAIL bound peer 로드 실패: {e}")
            feat_status = "FAIL"

    if chain_store:
        composite_oids = set(prof.composite_oids.keys()) if prof is not None else set()
        pqc_oids = set(ALL_PQC.keys())

        allow_selfsigned_leaf = bool(allow_selfsigned_leaf_cli)
        if _is_under_dir(target_path, chain_store):
            allow_selfsigned_leaf = True

        det.append("[CHAIN] verify base certificate")
        ok_chain_base = run_chain_verify_openssl_if_enabled(
            det=det,
            leaf_cert_der=der,
            verify_label="base certificate",
            chain_store_dir=chain_store,
            allow_selfsigned_leaf=allow_selfsigned_leaf,
            max_depth=chain_max_depth,
            openssl_path=chain_openssl or "openssl",
            composite_sig_oids=composite_oids,
            composite_spki_oids=composite_oids,
            openssl_modules_dir=openssl_modules_dir,
            openssl_extra_path=openssl_extra_path,
            disable_oqsprovider=disable_oqsprovider,
            pqc_chain_policy=pqc_chain_policy,
            composite_chain_policy=composite_chain_policy,
            pqc_sig_oids=pqc_oids,
            pqc_spki_oids=pqc_oids,
            selection_mode="issuer-walk",
            show_chain=show_chain,
        )
        if not ok_chain_base:
            chain_status = "FAIL"

        # catalyst altSignature 검증
        # - leaf의 alt TBS를 재구성하고,
        #   issuer cert에 실린 catalyst alt SPKI로 raw verify를 수행한다.
        if cat_info.present and cat_info.complete and cat_info.alt_alg and cat_info.alt_spki_der and cat_info.alt_sig_payload:
            ok_alt = _verify_catalyst_alt_signature(
                base_cert_der=der,
                cat_info=cat_info,
                chain_store_dir=chain_store,
                prof=prof,
                openssl_path=chain_openssl or "openssl",
                openssl_modules_dir=openssl_modules_dir,
                openssl_extra_path=openssl_extra_path,
                disable_oqsprovider=disable_oqsprovider,
                pqc_chain_policy=pqc_chain_policy,
                det=det,
            )
            if not ok_alt:
                chain_status = "FAIL"
                feat_status = "FAIL"

        if delta_der is not None:
            det.append("[CHAIN] verify reconstructed delta certificate")
            ok_chain_delta = run_chain_verify_openssl_if_enabled(
                det=det,
                leaf_cert_der=delta_der,
                verify_label="reconstructed delta certificate",
                chain_store_dir=chain_store,
                allow_selfsigned_leaf=allow_selfsigned_leaf,
                max_depth=chain_max_depth,
                openssl_path=chain_openssl or "openssl",
                composite_sig_oids=composite_oids,
                composite_spki_oids=composite_oids,
                openssl_modules_dir=openssl_modules_dir,
                openssl_extra_path=openssl_extra_path,
                disable_oqsprovider=disable_oqsprovider,
                pqc_chain_policy=pqc_chain_policy,
                composite_chain_policy=composite_chain_policy,
                pqc_sig_oids=pqc_oids,
                pqc_spki_oids=pqc_oids,
                selection_mode="issuer-walk",
                show_chain=show_chain,
            )
            if not ok_chain_delta:
                chain_status = "FAIL"

        if bound_peer_der is not None:
            peer_allow_selfsigned = bool(allow_selfsigned_leaf_cli)
            if _is_under_dir(bound_peer_path, chain_store) if bound_peer_path else False:
                peer_allow_selfsigned = True

            det.append("[CHAIN] verify bound peer certificate (integrated)")
            ok_chain_peer = run_chain_verify_openssl_if_enabled(
                det=det,
                leaf_cert_der=bound_peer_der,
                verify_label="bound peer certificate",
                chain_store_dir=chain_store,
                allow_selfsigned_leaf=peer_allow_selfsigned,
                max_depth=chain_max_depth,
                openssl_path=chain_openssl or "openssl",
                composite_sig_oids=composite_oids,
                composite_spki_oids=composite_oids,
                openssl_modules_dir=openssl_modules_dir,
                openssl_extra_path=openssl_extra_path,
                disable_oqsprovider=disable_oqsprovider,
                pqc_chain_policy=pqc_chain_policy,
                composite_chain_policy=composite_chain_policy,
                pqc_sig_oids=pqc_oids,
                pqc_spki_oids=pqc_oids,
                selection_mode="issuer-walk",
                show_chain=show_chain,
            )
            if not ok_chain_peer:
                chain_status = "FAIL"
                feat_status = "FAIL"
            else:
                det.append("[FEAT] OK bound integrated policy: base+peer chain OK")

    overall = "OK" if (struct_status == "OK" and feat_status == "OK" and chain_status == "OK") else "FAIL"
    return struct_status, feat_status, chain_status, overall


# ============================================================
# 경로 수집
# ============================================================
def _gather_paths(target: str) -> List[str]:
    if os.path.isdir(target):
        exts = {".der", ".pem", ".crt", ".cer"}
        out: List[str] = []
        for root, _, files in os.walk(target):
            for fn in files:
                if os.path.splitext(fn.lower())[1] in exts:
                    out.append(os.path.join(root, fn))
        out.sort()
        return out
    return [target]


def check_target(
    path: str,
    prof: Profiles,
    bound_dir: Optional[str],
    chain_store: Optional[str],
    chain_openssl: str,
    chain_max_depth: int,
    allow_selfsigned_leaf: bool,
    openssl_modules_dir: Optional[str],
    openssl_extra_path: Optional[str],
    disable_oqsprovider: bool,
    pqc_chain_policy: str,
    composite_chain_policy: str,
    show_chain: bool,
) -> CheckResult:
    det = [f"target: {path}"]
    try:
        blocks = read_blocks_as_der(path)
    except Exception as e:
        det.append(f"[STRUCT] FAIL 입력 파싱 실패: {e}")
        return CheckResult(False, det)

    all_ok = True
    for i, (typ, b) in enumerate(blocks):
        det.append(f"-- block {i} --")
        s, f, c, o = check_one_der_block(
            target_path=path,
            pem_type=typ,
            der=b,
            det=det,
            prof=prof,
            bound_dir=bound_dir,
            chain_store=chain_store,
            chain_openssl=chain_openssl,
            chain_max_depth=chain_max_depth,
            allow_selfsigned_leaf_cli=allow_selfsigned_leaf,
            openssl_modules_dir=openssl_modules_dir,
            openssl_extra_path=openssl_extra_path,
            disable_oqsprovider=disable_oqsprovider,
            pqc_chain_policy=pqc_chain_policy,
            composite_chain_policy=composite_chain_policy,
            show_chain=show_chain,
        )
        det.append(f"[RESULT] STRUCT={s} FEAT={f} CHAIN={c} OVERALL={o}")
        if o == "FAIL":
            all_ok = False

    return CheckResult(all_ok, det)


# ============================================================
# CLI
# ============================================================
def main():
    # 핵심: allow_abbrev=False로 " --openssl " 같은 축약 옵션 때문에 ambiguous 나는 문제를 근본 해결
    ap = argparse.ArgumentParser(allow_abbrev=False)

    ap.add_argument("target", help="cert file 또는 folder")
    ap.add_argument("--profiles", default="profiles.yaml")
    ap.add_argument("--bound-dir", default=None)

    # Chain verification
    ap.add_argument("--chain-store", default=None, help="체인 검증용 인증서 저장소 폴더")

    # 과거 호환: --openssl 로도 받을 수 있게 alias 추가
    ap.add_argument(
        "--chain-openssl", "--openssl",
        dest="chain_openssl",
        default="openssl",
        help="OpenSSL 실행 경로 (alias: --openssl)",
    )
    ap.add_argument("--chain-max-depth", type=int, default=10, help="체인 최대 길이")

    ap.add_argument("--allow-selfsigned-leaf", action="store_true", help="leaf가 self-signed여도 성공으로 허용(외부 파일 포함)")

    # OpenSSL provider / DLL loading
    ap.add_argument("--openssl-modules-dir", default=None, help="OpenSSL ossl-modules 디렉터리 (oqsprovider.dll 위치)")

    # 과거 호환: --extra-path 로도 받을 수 있게 alias 추가
    ap.add_argument(
        "--openssl-extra-path", "--extra-path",
        dest="openssl_extra_path",
        default=None,
        help="Windows DLL 로딩용 PATH prepend 경로 (alias: --extra-path)",
    )

    ap.add_argument("--disable-oqsprovider", action="store_true", help="oqsprovider 로딩 비활성화")

    ap.add_argument(
        "--pqc-chain-policy",
        default="FAIL",
        choices=["FAIL", "SKIP"],
        help="PQC 체인 검증에서 oqsprovider 미구축 시 처리 정책",
    )
    ap.add_argument(
        "--composite-chain-policy",
        default="SKIP",
        choices=["FAIL", "SKIP"],
        help="composite 체인 검증 정책 (OpenSSL 파싱 한계 대응)",
    )

    # NEW: CHAIN 디테일 출력 토글
    ap.add_argument("--show-chain", action="store_true", help="OpenSSL chain verify 상세 로그 출력")

    args = ap.parse_args()

    if not os.path.exists(args.target):
        print(f"target not found: {args.target}")
        sys.exit(2)

    prof = load_profiles(args.profiles)

    if args.chain_store:
        if not os.path.isdir(args.chain_store):
            print(f"chain-store is not a directory: {args.chain_store}")
            sys.exit(2)

    targets = _gather_paths(args.target)
    any_fail = False

    if len(targets) > 1:
        print(f"\n==> {os.path.abspath(args.target)}")

    for p in targets:
        if len(targets) > 1:
            print(f"\n==> {os.path.abspath(p)}")

        res = check_target(
            p,
            prof,
            bound_dir=args.bound_dir,
            chain_store=args.chain_store,
            chain_openssl=args.chain_openssl,
            chain_max_depth=args.chain_max_depth,
            allow_selfsigned_leaf=args.allow_selfsigned_leaf,
            openssl_modules_dir=args.openssl_modules_dir,
            openssl_extra_path=args.openssl_extra_path,
            disable_oqsprovider=args.disable_oqsprovider,
            pqc_chain_policy=args.pqc_chain_policy,
            composite_chain_policy=args.composite_chain_policy,
            show_chain=args.show_chain,
        )

        print("\n".join(res.details))
        if not res.ok:
            any_fail = True

    sys.exit(0 if not any_fail else 2)


if __name__ == "__main__":
    main()
