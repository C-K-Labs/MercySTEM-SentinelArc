# SentinelArc 사용자 매뉴얼 (User Manual)

대상: SentinelArc를 직접 설치하고 운영하는 실사용자.
범위: 설치 준비물부터 설치, 실행, 대시보드 사용법, 각 기능 사용법, 문제 해결까지.
내용이 동일한 영어판은 `USER_MANUAL_EN.md`에 있습니다.
기법의 내부 구현 원리(왜 이렇게 설계했는가)가 궁금하면 엔지니어링 매뉴얼 `MANUAL_KO.md`를 참고하세요.

> 본 시스템은 Mercy University STEM Ready SRI 2026 연구 프로그램의 통제된 환경에서 DDoS 공격과 자동 방어를 연구하기 위한 프로토타입입니다. 승인된 연구 용도로만 사용하세요.

---

> **공개본 안내.** 이 공개 버전은 방어 전용입니다. 여기 설명된 오펜시브
> 카운터어택 기능은 이 빌드에서 **중화(제거)** 되었습니다. 공격 트래픽 코드가
> 제거되어 노드는 어떤 트래픽도 생성하지 않습니다.

## 1. SentinelArc란

SentinelArc는 Windows용 LAN 기반 DDoS 탐지/방어/보고 플랫폼입니다. 하나의 브라우저 대시보드에서 다음을 수행합니다.

1. 실시간 패킷을 캡처해 위협을 점수화합니다. (본다)
2. 초당 임계값 + 다차원 플로우 점수로 공격 출발지를 분류합니다. (판단한다)
3. Windows 방화벽으로 공격 IP를 차단하고, 스크러빙/허니팟/우회를 적용합니다. (조치한다)
4. 확정된 인시던트를 대시보드와 별도 웹 기록 앱에 남깁니다. (기록한다)

가장 중요한 한 가지 한계: 모든 동작은 패킷이 이미 이 PC의 네트워크 카드(NIC)에 도착한 다음에 일어납니다. 따라서 애플리케이션/CPU/연결 자원은 보호하지만, 수신 회선 대역폭 자체는 줄일 수 없습니다(그건 스위치/라우터/ISP 같은 상류에서만 가능).

---

## 2. 시스템 구성과 포트

| 구성 요소 | 포트 | 역할 |
| --- | --- | --- |
| Detection Server | TCP 5000 | 패킷 캡처, 위협 점수화, 방화벽 차단, 대시보드(`sentinelarc.html`) 서빙 |
| C2 Server | TCP 9999, UDP 9998 | 노드 자동 발견, 자동 화이트리스트, 카운터어택/정지 명령 브로드캐스트 |
| C2 Client (노드) | UDP 9998/9996 | 호스트 발견, 명령 수행, 하트비트 |
| IncidentReporter | TCP 5001 | 인시던트 영구 기록(ASP.NET), `/DdosAttacks` 보고 화면 |
| ScrubGate | TCP 8080 | 상시 가동 리버스 프록시; 깨끗한 트래픽만 백엔드로 전달 |
| Diversion Agent | UDP 9994 | 공격 중 보호 포트를 게이트로만 좁히는 우회 |

배포 역할은 두 가지입니다.
- 호스트(Host): `host_launcher.py`로 모든 서비스를 띄우는 중앙 관제 + C2 서버.
- 노드(Node): `launcher_node.py`로 로컬 탐지 + 호스트를 자동으로 찾는 C2 클라이언트.

---

## 3. 설치 준비물 (Prerequisites)

설치 전에 다음을 갖춰야 합니다.

1. Windows PC, 관리자(Administrator) 권한.
   - 패킷 캡처, `netsh` 방화벽 제어, 허니팟 IP 별칭 추가가 모두 관리자 권한을 요구합니다.
2. Npcap (패킷 캡처 드라이버).
   - scapy가 패킷을 캡처하는 데 필요합니다. (저장소 `build/npcap-installer.exe`로 설치 가능)
3. Python 3.
   - 필요 패키지: `flask`, `flask-cors`, `scapy`, `PyQt5` (노드 런처는 표준 라이브러리 Tkinter 사용).
   - 선택: 로컬 GeoIP 조회를 쓰려면 `geoip2`.
4. .NET SDK (`dotnet`).
   - IncidentReporter(ASP.NET) 빌드/실행에 필요합니다.

---

## 4. 설치 (Installation)

아래 명령은 PowerShell 또는 명령 프롬프트에서 실행합니다. 각 명령의 의미를 함께 적었습니다.

### 4-1. Npcap 설치
저장소의 설치 파일을 실행합니다. 설치 마법사에서 기본값으로 진행하면 됩니다.
```
build\npcap-installer.exe
```
이것은 scapy가 네트워크 패킷을 캡처할 수 있게 하는 드라이버입니다.

### 4-2. Python 패키지 설치
```
pip install flask flask-cors scapy PyQt5
```
이것은 탐지 서버(Flask), CORS 허용, 패킷 캡처(scapy), 호스트 런처 GUI(PyQt5)를 설치합니다.

설치 확인:
```
python -c "import flask, flask_cors, scapy, PyQt5; print('OK')"
```
`OK`가 출력되면 정상입니다.

### 4-3. .NET SDK 확인
```
dotnet --version
```
버전 번호가 나오면 설치되어 있는 것입니다. 없으면 Microsoft에서 .NET SDK를 설치하세요. IncidentReporter는 .NET 9 대상입니다.

### 4-4. (선택) IncidentReporter 사전 빌드
런처가 자동으로 실행하지만, 미리 빌드해 두면 첫 실행이 빠릅니다.
```
cd IncidentReporter
dotnet build
```

---

## 5. 실행 (Running)

### 5-1. 가장 간단한 방법 — 호스트 전체 실행
저장소 루트에서 다음을 실행합니다.
```
START_ALL.bat
```
이 배치 파일은 관리자 권한이 없으면 스스로 권한 상승을 요청한 뒤 `host_launcher.py`(SentinelArc 컨트롤 패널)를 띄웁니다.

컨트롤 패널 창(제목 "SentinelArc")에서:
- LAUNCH ALL: 다섯 서비스(IncidentReporter, Detection Server, C2 Server, C2 Client, ScrubGate)를 순서대로 시작하고, 약 11초 후 대시보드(`http://localhost:5000/sentinelarc.html`)를 자동으로 엽니다.
- STOP ALL: 모든 서비스를 종료하고 포트(5000/5001/9999/8080)를 정리합니다.
- 각 서비스 옆의 Start/Stop: 개별 서비스만 켜고 끕니다.
- Open Dashboard: 대시보드를 다시 엽니다.
- C2 Monitor: C2 서버/클라이언트 상태 모니터 창을 엽니다.
- Incident Reporter: 보고 화면(`http://localhost:5001/DdosAttacks`)을 엽니다.

### 5-2. 탐지 서버만 직접 실행 (호스트 단독)
대시보드/탐지만 빠르게 확인하려면:
```
python detection/detection_server.py
```
그 후 브라우저에서 `http://localhost:5000/sentinelarc.html` 접속.

### 5-3. 노드 실행 (다른 PC를 같은 LAN에서 연결)
호스트와 같은 네트워크에 있는 다른 PC에서:
```
python launcher_node.py
```
노드는 호스트의 UDP 비콘을 듣고 자동으로 연결됩니다. 연결되면 호스트 대시보드의 Nodes 탭과 Live 화이트리스트에 나타납니다.

---

## 6. 대시보드 둘러보기 (Dashboard Tour)

대시보드 상단에는 서비스 상태 표시등(Detection :5000 / C2 :9999 / Reporter :5001 / Nodes), 모드 표시(LAB/INTERNET), 시계가 있습니다. 그 아래 탭으로 화면을 전환합니다.

| 탭 | 보여주는 것 | 주로 하는 일 |
| --- | --- | --- |
| Overview | 위협 레벨, 캡처 패킷 수, 방어 무결성, 활성 차단 수, 라이브 피드, 연결 노드 | 전체 상황을 한눈에 본다 |
| Traffic | 시간/출발지 IP/프로토콜/크기/위협 유형/상태의 실시간 표 | IP·프로토콜로 필터링해 이상 트래픽을 본다 |
| Threat Map | 위협 출발지 지리 지도 | 공격 출발지의 위치를 본다 |
| Analytics | 초당 패킷(60초), 공격 유형 분포, Top 5 공격자 | 추세를 분석한다 |
| Firewall | 활성 차단 목록, 수동 차단 입력, 정적/라이브 화이트리스트 | 직접 차단/해제, 화이트리스트 관리 |
| Nodes | 연결 노드 표, 노드 공격 상태, 허니팟 제어, ScrubGate/우회 통계, 토폴로지 | 노드 관리, 허니팟 켜기, 스크럽 현황 |
| Block History | 차단/동기화/카운터어택/해제 이력 | 과거 조치 내역을 추적한다 |
| Reports | IncidentReporter 보고 화면(임베드) | 영구 기록을 확인한다 |
| Counter-Attack | 활성 타깃, 연결 노드, 카운터어택 이력 | 카운터어택을 관리한다 |

위협 레벨 표시: 경보 0건이면 CLEAR(녹색), 1~2건이면 MEDIUM(주황), 3건 이상이면 HIGH(빨강)로 바뀝니다.

---

## 7. 기능별 사용법 (Feature Guide)

### 7-1. 탐지 모드 전환 (LAB / INTERNET)
상단 모드 표시(`Mode: LAB`)를 클릭하면 LAB ↔ INTERNET이 토글됩니다.
- LAB: 임계값이 민감합니다. 조용한 실험실/테스트망에서 빠른 피드백을 받을 때.
- INTERNET: 임계값이 완화됩니다. 노이즈가 많은 실제 망에서 오탐을 줄일 때.

### 7-2. 자동 차단 (Auto-Block)
공격으로 분류된 IP는 자동으로 Windows 방화벽에서 차단됩니다(인바운드, 해당 IP만, 기본 24시간 후 자동 만료). 차단된 IP는 다른 노드에도 동기화(BLOCK_SYNC)됩니다.

참고: IP를 차단해도 대시보드의 "캡처 패킷 수"는 계속 증가할 수 있습니다. 이는 정상입니다. 패킷 캡처 지점이 방화벽보다 앞단이라, 방화벽이 패킷을 버려도(앱은 받지 않음) 캡처는 한 계층 앞에서 이미 보기 때문입니다.

### 7-3. 수동 차단 / 해제 (Firewall 탭)
- 수동 차단: "Manual Block" 칸에 IP를 입력하고 Block을 누릅니다.
- 개별 해제: 활성 차단 표에서 해당 IP의 해제 버튼.
- 전체 해제: "Unblock All".

### 7-4. 화이트리스트 (Firewall 탭)
두 종류가 있습니다.
- 정적 화이트리스트(Static): 사용자가 직접 추가. 영구 보존(재시작해도 유지). 단일 IP 또는 CIDR 대역(예: `192.168.1.0/24`) 입력 가능. Add/Remove로 관리.
- 라이브 화이트리스트(Live): C2 노드가 연결되면 자동 추가. 재시작 시 초기화. 연결된 노드가 실수로 차단되지 않게 합니다.
화이트리스트에 있는 IP는 차단되지 않습니다.

### 7-5. 카운터어택 (운영자 승인 필요)
1. 공격이 탐지되면 Overview 상단에 "Counter-attack confirmation required" 배너가 뜨고, Counter-Attack 탭/모달에서 승인을 요구합니다.
2. 모달에는 대상 IP, 공격 유형, 위치, 방화벽 상태가 표시되며 30초 카운트다운 후 자동 거부됩니다.
3. "Execute Counter-Attack"를 누르면 C2 서버가 모든 노드에 명령을 보내고, 각 노드가 대상에게 다중 벡터 플러드를 수행합니다.
4. 정지: Counter-Attack 탭의 Stop은 전역 명령입니다. 즉 한 대상을 멈추면 모든 활성 카운터어택이 함께 멈춥니다(프로토콜에 개별 정지가 없음).

주의: 카운터어택은 공격성 기능이며 출발지 위조 플러드를 포함합니다. 통제된 연구 환경에서만, 명확한 승인 하에 사용하세요.

### 7-6. 허니팟 + 타르핏 (Nodes 탭)
- "Activate Dynamic Honeypot"를 누르면 LAN에서 사용되지 않는 IP를 찾아 보조 주소로 추가하고, 흔한 포트(80/8080/22/25/443/3389)에서 들어오는 연결을 약 60초간 붙잡습니다(타르핏).
- 누적/현재 붙잡은 연결 수가 표시됩니다. 매일 새 IP로 자동 회전하며, 종료 시 자동 정리(필요 시 DHCP 복원)됩니다.
- 별도의 유선 LAN 어댑터에서만 동작합니다. Wi-Fi 전용 PC에서는 활성 연결을 보호하기 위해 거부됩니다(정상).

### 7-7. ScrubGate (상시 가동, 별도 조작 불필요)
포트 8080의 리버스 프록시가 보호 백엔드(기본 5001) 앞에 상시 떠 있습니다. 모든 연결이 게이트를 먼저 거치고, 깨끗한 트래픽만 백엔드로 전달되며 악성 플로우는 게이트에서 폐기됩니다. Nodes 탭에서 들어옴(Ingress)/차단(Dropped)/통과(Forwarded) 카운터를 봅니다. "들어옴"은 전체 수신량(탐지는 완전), "통과"는 백엔드가 실제 받은 깨끗한 부분집합(백엔드는 보호)입니다.

### 7-8. 노드 관리 (Nodes 탭)
연결된 노드의 상태, 초당 패킷, 공격받는 중인지 여부가 표시됩니다. 노드는 연결 시 자동 화이트리스트되며, 호스트가 보내는 차단도 함께 적용합니다.

### 7-9. 보고서 (Reports 탭)
탐지된 인시던트는 IncidentReporter(:5001)에 영구 저장됩니다. Reports 탭에서 임베드된 보고 화면을 보거나, 런처의 "Incident Reporter" 버튼으로 새 창에서 엽니다.

---

## 8. 표준 운영 흐름 (Typical Workflow)

1. `START_ALL.bat`을 관리자로 실행 → LAUNCH ALL → 대시보드 자동 오픈.
2. 환경에 맞게 모드(LAB/INTERNET) 선택.
3. (선택) 같은 LAN의 다른 PC에서 `launcher_node.py` 실행 → Nodes 탭에 노드 표시 확인.
4. 공격이 시작되면 Overview의 위협 레벨/라이브 피드, Traffic 표에서 실시간으로 확인.
5. 자동 차단이 공격 IP를 막는 것을 Firewall/Block History에서 확인.
6. 필요 시 Counter-Attack 모달에서 승인하여 대응.
7. 종료 시 STOP ALL로 모든 서비스와 포트를 정리.

---

## 9. 문제 해결 (Troubleshooting)

| 증상 | 원인과 해결 |
| --- | --- |
| 패킷이 잡히지 않음 | Npcap 미설치, 또는 캡처 인터페이스 문제. Npcap 설치 확인. 탐지 서버는 활성 인터페이스를 자동 포함합니다. |
| 차단이 동작하지 않음 | 관리자 권한으로 실행하지 않음. `START_ALL.bat`은 자동 권한 상승하지만, 직접 실행 시 관리자 콘솔에서 실행하세요. |
| 허니팟 활성화가 "no wired LAN" | Wi-Fi 전용 PC에서 정상 동작입니다. 허니팟은 활성 연결 보호를 위해 별도 유선 어댑터에서만 동작합니다. 유선 하드웨어에서 시연하세요. |
| ScrubGate가 "stopped/offline" | 포트 8080을 이전 인스턴스가 점유. STOP ALL로 8080 해제 후 다시 시작하세요. |
| 노드가 `192.168.x.1`(게이트웨이) 같은 IP로 표시 | VMware/VirtualBox/Hyper-V/WSL 가상 어댑터가 선택된 경우. 사용하지 않는 가상 어댑터를 비활성화하고 다시 시작하세요. |
| 대시보드 상태등이 빨강 | 해당 서비스가 꺼져 있음. 런처에서 개별 Start 또는 LAUNCH ALL. |

---

## 10. 안전 및 법적 주의

- 본 시스템은 연구 프로토타입이며 상용 방어 제품이 아닙니다.
- 카운터어택 모듈은 출발지 위조 플러드를 포함하므로, 통제된 연구망에서 명확한 승인 하에만 사용하세요. 공개 배포 시에는 시뮬레이션/설명으로 대체하는 것을 권장합니다.
- `.env` 등 비밀 정보 파일은 절대 커밋하거나 공유하지 마세요.
- 본인이 소유하거나 명시적 시험 승인을 받은 네트워크에서만 사용하세요.

---

발표/시연을 위한 시뮬레이터(실제 트래픽 없이 버튼만으로 동작하는 단일 exe)는 `simulator/` 폴더와 `simulator/SIMULATOR_GUIDE_KO.md`를 참고하세요.

Mercy University STEM Ready SRI 2026 — 승인된 연구 용도로만 사용.
