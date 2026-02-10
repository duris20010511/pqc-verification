from __future__ import annotations
from typing import Optional, List, Tuple, Set

def run_chain_verify_openssl_if_enabled(
    leaf_cert_der: bytes,
    det: List[str],

    # OID sets
    composite_sig_oids: Set[str],
    composite_spki_oids: Set[str],
    pqc_sig_oids: Optional[Set[str]],
    pqc_spki_oids: Optional[Set[str]],

    # chain config
    chain_store_dir: Optional[str],
    openssl_bin: str,
    chain_allow_selfsigned_leaf: bool,
    chain_max_depth: int,

    # policies
    pqc_chain_policy: str,          # FAIL | SKIP
    composite_chain_policy: str,    # FAIL | SKIP

    # provider wiring
    openssl_modules_dir: Optional[str],
    openssl_extra_path: Optional[str],
    use_oqsprovider: bool,
) -> Tuple[str, bool]:
    """
    Returns: (chain_status, should_fail_feat)
      chain_status: OK / FAIL / SKIP
      should_fail_feat: True if chain_status == FAIL else False
    """
    try:
        from pqc_chain_verify_openssl import verify_chain_openssl
    except Exception:
        det.append("[CHAIN] FAIL pqc_chain_verify_openssl import 실패 (모듈 파일 확인)")
        return "FAIL", True

    if not chain_store_dir:
        det.append("[CHAIN] SKIP (disabled)")
        return "SKIP", False

    r = verify_chain_openssl(
        leaf_cert_der=leaf_cert_der,
        store_dir=chain_store_dir,
        openssl_bin=openssl_bin or "openssl",
        allow_selfsigned_leaf=chain_allow_selfsigned_leaf,
        max_depth=int(chain_max_depth),

        # composite
        composite_sig_oids=set(),
        composite_spki_oids=set(),
        composite_chain_policy="FAIL",

        # pqc
        pqc_sig_oids=pqc_sig_oids,
        pqc_spki_oids=pqc_spki_oids,
        pqc_chain_policy=pqc_chain_policy,

        # provider wiring
        openssl_modules_dir=openssl_modules_dir,
        extra_path=openssl_extra_path,
        use_oqsprovider=use_oqsprovider,
    )
    det.extend(r.details)

    if r.status == "FAIL":
        return "FAIL", True
    return r.status, False
