# Pure PQC Certificate Verification

이 저장소는 PQC/하이브리드 X.509 인증서를 생성하고 검증하기 위한 실험용 Python 프로젝트입니다.

주요 목적:

- PQC 서명/공개키 OID가 들어간 인증서 파싱
- Chameleon, Catalyst, Bound certificate 구조 점검
- OpenSSL 기반 체인 검증
- oqsprovider 기반 하이브리드 테스트 케이스 생성

## 구성

- `pqc_real.py`: 인증서 또는 폴더 단위 구조/기능/체인 검증
- `pqc_chain_verify_openssl.py`: OpenSSL 체인 검증 로직
- `make_hybrid_testcases.py`: classic + PQC + hybrid 테스트 인증서 세트 생성
- `profiles.yaml`: 확장 OID, 알고리즘 프로파일 정의
- `testcases_outer_classic/`: 생성된 예제 테스트케이스

## 요구사항

- Python 3.10 이상
- Python 패키지
  - `asn1crypto`
  - `cryptography`
  - `pyyaml`
- 선택 사항
  - OpenSSL 3.x
  - `oqsprovider`가 포함된 OpenSSL 빌드

## 설치

### Windows PowerShell

```powershell
cd "C:\Users\장선우\Desktop\pure pqc"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install asn1crypto cryptography pyyaml
```

실행 정책 때문에 가상환경 활성화가 막히면 관리자 PowerShell에서 한 번만 아래를 실행합니다.

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

### macOS / Linux

```bash
cd ~/pure-pqc
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install asn1crypto cryptography pyyaml
```

## 인증서 검증

기본 사용:

```powershell
python .\pqc_real.py .\testcases_outer_classic\case_rsa
```

단일 인증서 검증:

```powershell
python .\pqc_real.py .\testcases_outer_classic\case_rsa\10_chameleon_dcd.pem
```

체인 저장소를 포함한 검증:

```powershell
python .\pqc_real.py `
  .\testcases_outer_classic\case_rsa `
  --chain-store .\testcases_outer_classic\case_rsa\chain_store `
  --show-chain
```

Windows에서 별도 OpenSSL 경로를 지정해야 하면:

```powershell
python .\pqc_real.py `
  .\testcases_outer_classic\case_rsa `
  --bound-dir .\testcases_outer_classic\case_rsa `
  --chain-store .\testcases_outer_classic\case_rsa\chain_store `
  --openssl "C:\msys64\ucrt64\bin\openssl.exe" `
  --openssl-modules-dir "C:\msys64\ucrt64\lib\ossl-modules" `
  --openssl-extra-path "C:\msys64\ucrt64\bin"
```

주요 옵션:

- `target`: 인증서 파일 또는 폴더
- `--profiles`: 프로파일 YAML 경로
- `--bound-dir`: Bound peer 인증서 검색 디렉터리
- `--chain-store`: 체인 검증용 인증서 저장소
- `--openssl` 또는 `--chain-openssl`: OpenSSL 실행 파일 경로
- `--openssl-modules-dir`: `oqsprovider.dll` 이 있는 모듈 디렉터리
- `--openssl-extra-path`: Windows DLL 로딩용 PATH 추가 경로
- `--allow-selfsigned-leaf`: self-signed leaf 허용
- `--show-chain`: 체인 검증 상세 로그 출력

출력은 각 블록마다 `STRUCT`, `FEAT`, `CHAIN`, `OVERALL` 상태를 보여줍니다.

## 테스트케이스 생성

`make_hybrid_testcases.py`는 classic, PQC, chameleon, catalyst, bound, hybrid leaf를 포함한 테스트 세트를 생성합니다.

RSA 기반 hybrid leaf 생성:

```powershell
python .\make_hybrid_testcases.py `
  --mode rsa `
  --out .\testcases_outer_classic\case_rsa `
  --openssl "C:\msys64\ucrt64\bin\openssl.exe" `
  --openssl-modules-dir "C:\msys64\ucrt64\lib\ossl-modules" `
  --openssl-extra-path "C:\msys64\ucrt64\bin"
```

ECDSA 기반 hybrid leaf 생성:

```powershell
python .\make_hybrid_testcases.py `
  --mode ecdsa `
  --out .\testcases_outer_classic\case_ecdsa `
  --openssl "C:\msys64\ucrt64\bin\openssl.exe" `
  --openssl-modules-dir "C:\msys64\ucrt64\lib\ossl-modules" `
  --openssl-extra-path "C:\msys64\ucrt64\bin"
```

생성 결과 예시:

- `00_outer_classic.pem`
- `10_chameleon_dcd.pem`
- `11_chameleon_delta.pem`
- `20_catalyst_3ext.pem`
- `30_bound_outer_to_31_peer_pqc.pem`
- `31_peer_pqc.pem`
- `40_rsa3072_mldsa44_leaf.pem`
- `chain_store/`

## 참고

- `profiles.yaml`에 인식할 OID와 알고리즘 매핑이 들어 있습니다.
- 하이브리드 생성과 일부 PQC 체인 검증은 `oqsprovider`가 없는 OpenSSL에서는 실패할 수 있습니다.
- 현재 저장소에는 `testcases_outer_classic\case_rsa` 예제가 포함되어 있어 바로 검증 테스트를 해볼 수 있습니다.
