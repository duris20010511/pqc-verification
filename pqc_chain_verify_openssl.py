# pqc_chain_verify_openssl.py
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple, Set, Dict, Any
import os
import tempfile
import subprocess

from asn1crypto import pem, x509, core


# Loose ASN.1 structures for parsing unknown algorithms (e.g., ML-DSA-44)
class _AlgorithmIdentifierLoose(core.Sequence):
    _fields = [
        ("algorithm", core.ObjectIdentifier),
        ("parameters", core.Any, {"optional": True}),
    ]


class _SubjectPublicKeyInfoLoose(core.Sequence):
    _fields = [
        ("algorithm", _AlgorithmIdentifierLoose),
        ("public_key", core.BitString),
    ]


@dataclass
class ChainVerifyResult:
    ok: bool
    status: str  # OK, FAIL, SKIP
    details: List[str]


# ---------------- Basic helpers ----------------

def _der_to_pem_cert(der: bytes) -> bytes:
    return pem.armor("CERTIFICATE", der)


def _load_cert(der: bytes) -> Optional[x509.Certificate]:
    try:
        return x509.Certificate.load(der)
    except Exception:
        return None


def _name_str(n: x509.Name) -> str:
    try:
        return n.human_friendly
    except Exception:
        return "<name>"


def _name_key(n: x509.Name) -> Optional[str]:
    """
    Name canonical key
    - 인코딩 차이로 dump가 달라져도 매칭되도록 native 기반 repr 사용
    """
    try:
        return repr(n.native)
    except Exception:
        return None


def _cert_subject_issuer_equal(der: bytes) -> bool:
    c = _load_cert(der)
    if not c:
        return False
    tbs = c["tbs_certificate"]
    try:
        return _name_key(tbs["subject"]) == _name_key(tbs["issuer"])
    except Exception:
        return False


def _get_alg_oids(der: bytes) -> Tuple[Optional[str], Optional[str]]:
    """
    returns: (signatureAlgorithm OID dotted, SPKI algorithm OID dotted)
    """
    c = _load_cert(der)
    if not c:
        return None, None
    try:
        sig_oid = c["signature_algorithm"]["algorithm"].dotted
    except Exception:
        sig_oid = None
    try:
        spki_oid = c["tbs_certificate"]["subject_public_key_info"]["algorithm"]["algorithm"].dotted
    except Exception:
        spki_oid = None
    return sig_oid, spki_oid


def _oid_dotted(obj: Any) -> str:
    """
    asn1crypto ObjectIdentifier/choices를 dotted string으로 통일.
    """
    try:
        return obj.dotted  # ObjectIdentifier
    except Exception:
        pass
    try:
        # 일부는 .native 가 'sha256_rsa' 같은 이름으로 나올 수 있음
        v = obj.native
        if isinstance(v, str) and v.count(".") >= 2:
            return v
        # 알 수 없는 경우 str() fallback
        return str(v)
    except Exception:
        return ""


def _sig_oid_dotted(cert_obj: x509.Certificate) -> str:
    """
    current cert의 signatureAlgorithm OID (dotted)
    - 우선 tbs.signature.algorithm, 실패 시 cert.signature_algorithm.algorithm
    """
    try:
        tbs = cert_obj["tbs_certificate"]
        return _oid_dotted(tbs["signature"]["algorithm"])
    except Exception:
        try:
            return _oid_dotted(cert_obj["signature_algorithm"]["algorithm"])
        except Exception:
            return ""


def _spki_oid_dotted(cert_obj: x509.Certificate) -> str:
    """
    cert의 SPKI algorithm OID (dotted)
    - asn1crypto가 알 수 없는 알고리즘(예: ML-DSA-44)을 파싱 못할 경우,
      loose ASN.1 구조로 직접 파싱하여 OID 추출
    """
    try:
        tbs = cert_obj["tbs_certificate"]
        return _oid_dotted(tbs["subject_public_key_info"]["algorithm"]["algorithm"])
    except Exception:
        pass

    # Fallback: loose 파싱으로 SPKI algorithm OID 추출
    try:
        tbs = cert_obj["tbs_certificate"]
        spki_obj = tbs["subject_public_key_info"]
        # asn1crypto가 알 수 없는 알고리즘일 경우 .dump()가 실패할 수 있으므로
        # _header + contents로 raw bytes를 직접 구성
        if hasattr(spki_obj, "_header") and spki_obj._header is not None:
            spki_der = spki_obj._header + spki_obj.contents
        else:
            spki_der = spki_obj.dump()
        spki = _SubjectPublicKeyInfoLoose.load(spki_der)
        return spki["algorithm"]["algorithm"].dotted
    except Exception:
        return ""


def _expected_issuer_spki_from_sig(sig_oid_dotted: str) -> str:
    """
    leaf(또는 현재 cert)의 서명 알고리즘 OID로부터,
    issuer 후보 선택 시 기대되는 issuer SPKI OID를 추정한다.

    - RSA: sha256WithRSAEncryption(1.2.840.113549.1.1.11) -> rsaEncryption(1.2.840.113549.1.1.1)
    - ECDSA: ecdsa-with-SHA256(1.2.840.10045.4.3.2) -> id-ecPublicKey(1.2.840.10045.2.1)
    - PQC/기타: 보통 sig OID == SPKI OID로 간주 (예: ML-DSA-44)
    """
    if not sig_oid_dotted:
        return ""
    if sig_oid_dotted == "1.2.840.113549.1.1.11":  # sha256WithRSAEncryption
        return "1.2.840.113549.1.1.1"              # rsaEncryption
    if sig_oid_dotted == "1.2.840.10045.4.3.2":     # ecdsa-with-SHA256
        return "1.2.840.10045.2.1"                  # id-ecPublicKey
    return sig_oid_dotted


# ---------------- Store scanning ----------------

def _read_all_candidate_cert_der_from_dir(store_dir: str) -> List[bytes]:
    """
    store_dir에서 인증서만 로드
    """
    exts = (".der", ".cer", ".crt", ".pem")
    out: List[bytes] = []
    seen: Set[bytes] = set()

    for root, _, files in os.walk(store_dir):
        for fn in files:
            if not fn.lower().endswith(exts):
                continue
            path = os.path.join(root, fn)

            try:
                with open(path, "rb") as f:
                    raw = f.read()
            except Exception:
                continue

            if pem.detect(raw):
                rest = raw
                while pem.detect(rest):
                    try:
                        typ, _, der = pem.unarmor(rest)
                    except Exception:
                        break

                    if (typ or "").upper() == "CERTIFICATE":
                        c = _load_cert(der)
                        if c and der not in seen:
                            seen.add(der)
                            out.append(der)

                    end_marker = f"-----END {typ}-----".encode("ascii")
                    end_pos = rest.find(end_marker)
                    if end_pos < 0:
                        break
                    rest = rest[end_pos + len(end_marker):].lstrip()
            else:
                c = _load_cert(raw)
                if c and raw not in seen:
                    seen.add(raw)
                    out.append(raw)

    return out


# ---------------- Chain selection ----------------

def _build_subject_map(store_ders: List[bytes]) -> Dict[str, List[bytes]]:
    subject_map: Dict[str, List[bytes]] = {}
    for d in store_ders:
        c = _load_cert(d)
        if not c:
            continue
        t = c["tbs_certificate"]
        sk = _name_key(t["subject"])
        if sk:
            subject_map.setdefault(sk, []).append(d)
    return subject_map


def _build_chain_by_issuer_walk(
    leaf_der: bytes,
    store_ders: List[bytes],
    det: List[str],
    max_depth: int,
) -> Tuple[List[bytes], List[bytes]]:
    """
    leaf issuer부터 store에서 subject==issuer를 따라가며 chain 구성
    반환: (roots_for_cafile, inters_for_untrusted)
    """
    leaf = _load_cert(leaf_der)
    if not leaf:
        det.append("[CHAIN] FAIL cannot parse leaf cert")
        return [], []

    leaf_tbs = leaf["tbs_certificate"]
    cur_issuer = leaf_tbs["issuer"]

    cur_cert = leaf

    det.append(f"[CHAIN] leaf subject: {_name_str(leaf_tbs['subject'])}")
    det.append(f"[CHAIN] leaf issuer: {_name_str(cur_issuer)}")

    cur_key = _name_key(cur_issuer)
    if not cur_key:
        det.append("[CHAIN] FAIL cannot canonicalize leaf issuer name")
        return [], []

    subject_map = _build_subject_map(store_ders)

    selected_inters: List[bytes] = []
    selected_roots: List[bytes] = []

    for _depth in range(max_depth):
        candidates = subject_map.get(cur_key, [])
        if not candidates:
            det.append("[CHAIN] FAIL unable to find issuer cert in store")
            det.append(f"[CHAIN] issuer key: {cur_key}")
            det.append(f"[CHAIN] subject_map keys: {len(subject_map)}")
            return [], []

        # If multiple issuer candidates share the same subject DN, pick one
        # whose SPKI algorithm matches the expected issuer SPKI for the current cert's signature.
        sig_oid = _sig_oid_dotted(cur_cert)
        expected_spki_oid = _expected_issuer_spki_from_sig(sig_oid)

        chosen_der: Optional[bytes] = None
        if len(candidates) > 1:
            det.append(f"[CHAIN] WARN multiple issuer candidates: {len(candidates)} (sig_oid={sig_oid} expected_issuer_spki={expected_spki_oid})")
            for cand_der in candidates:
                cand = _load_cert(cand_der)
                if not cand:
                    continue
                cand_spki = _spki_oid_dotted(cand)
                if expected_spki_oid and cand_spki == expected_spki_oid:
                    chosen_der = cand_der
                    det.append(f"[CHAIN] pick issuer candidate by SPKI match: {cand_spki}")
                    break

        if chosen_der is None:
            chosen_der = candidates[0]
            if len(candidates) > 1:
                det.append(f"[CHAIN] pick issuer candidate by fallback: spki={_spki_oid_dotted(_load_cert(chosen_der)) if _load_cert(chosen_der) else '<parse-fail>'}")

        chosen = _load_cert(chosen_der)
        if not chosen:
            det.append("[CHAIN] FAIL issuer candidate parse failed")
            return [], []

        chosen_tbs = chosen["tbs_certificate"]
        chosen_subject = chosen_tbs["subject"]
        chosen_issuer = chosen_tbs["issuer"]

        subj_key = _name_key(chosen_subject)
        iss_key = _name_key(chosen_issuer)

        # self-signed -> root
        if subj_key and iss_key and subj_key == iss_key:
            selected_roots.append(chosen_der)
            return selected_roots, selected_inters

        # intermediate
        selected_inters.append(chosen_der)

        cur_cert = chosen

        nxt_key = iss_key
        if not nxt_key:
            det.append("[CHAIN] FAIL cannot canonicalize next issuer name")
            return [], []
        cur_key = nxt_key

    det.append("[CHAIN] FAIL exceeded max_depth while building chain")
    return [], []


# ---------------- OpenSSL runners ----------------

def _run_openssl_verify(
    openssl_bin: str,
    leaf_pem_path: str,
    cafile_path: str,
    untrusted_path: Optional[str],
    max_depth: int,
    providers: Optional[List[str]] = None,
    provider_path: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Tuple[int, str, str]:
    cmd = [
        openssl_bin,
        "verify",
        "-no-CApath",
        "-CAfile", cafile_path,
        "-verify_depth", str(max_depth),
    ]

    if provider_path:
        cmd += ["-provider-path", provider_path]

    if providers:
        for p in providers:
            cmd += ["-provider", p]

    if untrusted_path:
        cmd += ["-untrusted", untrusted_path]

    cmd += [leaf_pem_path]

    cp = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return cp.returncode, (cp.stdout or "").strip(), (cp.stderr or "").strip()


# ---------------- Public API ----------------

def verify_chain_openssl(
    leaf_cert_der: bytes,
    store_dir: str,
    allow_selfsigned_leaf: bool = False,
    max_depth: int = 8,
    openssl_bin: str = "openssl",

    # composite detection / policy
    composite_sig_oids: Optional[Set[str]] = None,
    composite_spki_oids: Optional[Set[str]] = None,
    composite_chain_policy: str = "SKIP",  # SKIP|FAIL

    # PQC detection / policy (호환용)
    pqc_sig_oids: Optional[Set[str]] = None,
    pqc_spki_oids: Optional[Set[str]] = None,
    pqc_chain_policy: str = "FAIL",        # FAIL|SKIP

    # OpenSSL provider wiring
    openssl_modules_dir: Optional[str] = None,
    extra_path: Optional[str] = None,
    use_oqsprovider: bool = True,

    # pqc_real 호환용
    selection_mode: str = "issuer-walk",
    **_ignored: Any,
) -> ChainVerifyResult:
    det: List[str] = []
    det.append("[CHAIN] chain verification start (openssl)")

    sig_oid, spki_oid = _get_alg_oids(leaf_cert_der)
    det.append(f"[CHAIN] leaf sig_oid={sig_oid} spki_oid={spki_oid}")

    if not store_dir or not os.path.isdir(store_dir):
        det.append(f"[CHAIN] FAIL store_dir not found or not a directory: {store_dir!r}")
        return ChainVerifyResult(False, "FAIL", det)

    store_ders = _read_all_candidate_cert_der_from_dir(store_dir)
    det.append(f"[CHAIN] store certs loaded: {len(store_ders)}")

    # env setup
    env = os.environ.copy()
    provider_path = None

    if extra_path:
        env["PATH"] = extra_path + os.pathsep + env.get("PATH", "")
        det.append(f"[CHAIN] PATH prepend: {extra_path}")

    if openssl_modules_dir:
        provider_path = openssl_modules_dir
        env["OPENSSL_MODULES"] = openssl_modules_dir
        det.append(f"[CHAIN] OPENSSL_MODULES={openssl_modules_dir}")

    providers_default: List[str] = ["default"]
    providers_oqs: Optional[List[str]] = ["default", "oqsprovider"] if use_oqsprovider else None

    det.append(f"[CHAIN] selection_mode={selection_mode} (forced to issuer-walk)")

    def _verify_with_fallback(
        leaf_pem_path: str,
        cafile_path: str,
        untrusted_path: Optional[str],
    ) -> Tuple[int, str, str, str]:
        # 1차: default만
        rc1, out1, err1 = _run_openssl_verify(
            openssl_bin, leaf_pem_path, cafile_path, untrusted_path, max_depth,
            providers=providers_default, provider_path=provider_path, env=env
        )
        if rc1 == 0:
            det.append("[CHAIN] verify_attempt=default result=OK")
            return rc1, out1, err1, "default"

        det.append("[CHAIN] verify_attempt=default result=FAIL")

        # 2차: oqsprovider 포함
        if providers_oqs:
            rc2, out2, err2 = _run_openssl_verify(
                openssl_bin, leaf_pem_path, cafile_path, untrusted_path, max_depth,
                providers=providers_oqs, provider_path=provider_path, env=env
            )
            if rc2 == 0:
                det.append("[CHAIN] verify_attempt=oqsprovider result=OK")
            else:
                det.append("[CHAIN] verify_attempt=oqsprovider result=FAIL")
            return rc2, out2, err2, "oqsprovider"

        return rc1, out1, err1, "default"

    # self-signed leaf
    if _cert_subject_issuer_equal(leaf_cert_der):
        if not allow_selfsigned_leaf:
            det.append("[CHAIN] FAIL leaf is self-signed but not allowed")
            return ChainVerifyResult(False, "FAIL", det)

        with tempfile.TemporaryDirectory(prefix="chainv_") as td:
            leaf_pem = os.path.join(td, "leaf.pem")
            cafile = os.path.join(td, "ca.pem")

            with open(leaf_pem, "wb") as f:
                f.write(_der_to_pem_cert(leaf_cert_der))
            with open(cafile, "wb") as f:
                f.write(_der_to_pem_cert(leaf_cert_der))

            rc, out, err, _used = _verify_with_fallback(leaf_pem, cafile, None)

            if out:
                det.append(f"[CHAIN] openssl stdout: {out}")
            if err:
                det.append(f"[CHAIN] openssl stderr: {err}")

            if rc == 0:
                det.append("[CHAIN] OK leaf is self-signed and verifies (allowed)")
                return ChainVerifyResult(True, "OK", det)

            det.append("[CHAIN] FAIL self-signed leaf verification failed")
            if pqc_chain_policy.upper() == "SKIP":
                det.append("[CHAIN] SKIP pqc chain policy (self-signed verify fail)")
                return ChainVerifyResult(True, "SKIP", det)
            return ChainVerifyResult(False, "FAIL", det)

    # issuer-walk chain selection
    selected_roots, selected_inters = _build_chain_by_issuer_walk(
        leaf_cert_der, store_ders, det, max_depth=max_depth
    )

    if not selected_roots:
        det.append("[CHAIN] FAIL issuer missing in local store")
        if pqc_chain_policy.upper() == "SKIP":
            det.append("[CHAIN] SKIP pqc chain policy (issuer missing)")
            return ChainVerifyResult(True, "SKIP", det)
        return ChainVerifyResult(False, "FAIL", det)

    det.append(f"[CHAIN] selected chain intermediates: {len(selected_inters)}")

    with tempfile.TemporaryDirectory(prefix="chainv_") as td:
        leaf_pem = os.path.join(td, "leaf.pem")
        cafile = os.path.join(td, "ca.pem")
        untrusted = os.path.join(td, "untrusted.pem")

        with open(leaf_pem, "wb") as f:
            f.write(_der_to_pem_cert(leaf_cert_der))

        with open(cafile, "wb") as f:
            for r in selected_roots:
                f.write(_der_to_pem_cert(r))

        untrusted_path = None
        if selected_inters:
            with open(untrusted, "wb") as f:
                for i in selected_inters:
                    f.write(_der_to_pem_cert(i))
            untrusted_path = untrusted

        rc, out, err, _used = _verify_with_fallback(leaf_pem, cafile, untrusted_path)

        if out:
            det.append(f"[CHAIN] openssl stdout: {out}")
        if err:
            det.append(f"[CHAIN] openssl stderr: {err}")

        if rc == 0:
            det.append("[CHAIN] OK chain verification")
            return ChainVerifyResult(True, "OK", det)

        det.append("[CHAIN] FAIL chain verification")
        if pqc_chain_policy.upper() == "SKIP":
            det.append("[CHAIN] SKIP pqc chain policy (verify fail)")
            return ChainVerifyResult(True, "SKIP", det)

        return ChainVerifyResult(False, "FAIL", det)
