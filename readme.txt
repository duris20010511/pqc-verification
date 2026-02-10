Python 3.10 ~ 3.12

window)
# 폴더로 이동
cd "C:\Users\...\purepqc"

# 가상환경 생성
python -m venv .venv

# (처음 한 번만) 실행 정책 허용 - 관리자 권한 PowerShell에서
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned

# 가상환경 활성화
.\.venv\Scripts\Activate.ps1

# 패키지 설치
pip install --upgrade pip
pip3 install asn1crypto

mac/linux)
cd ~/purepqc
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip



python ".\pure pqc.py" "C:\Users\장선우\Desktop\pqc-certificates-master\providers\carl-redhound\artifacts_certs_r5"(파일 위치)