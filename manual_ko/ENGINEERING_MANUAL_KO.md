# SentinelArc / CyberReporting: 엔지니어링 매뉴얼

대상: 모든 부분의 동작을 완전히 이해해야 하는 프로젝트 팀원.
범위: 아키텍처, 각 부분에 실제로 쓰인 기술과 그것을 명백한 대안 대신 선택한 이유,
각 선택의 장단점, 정확한 런타임 동작, 알려진 취약점, 실제 배포와의 대응 관계.
내용이 동일한 영어 버전은 `ENGINEERING_MANUAL.md`에 있습니다.

---

> **공개본 안내.** 이 공개 버전은 방어 전용입니다. 본 매뉴얼에 설명된 오펜시브
> 카운터어택 모듈(소스 위조 다벡터 플러더)은 이 빌드에서 **중화(제거)** 되었습니다.
> 패킷 생성 코드가 제거되어 노드는 어떤 트래픽도 생성하지 않습니다. 플러더를
> 설명하는 부분은 원래 설계를 기술한 것이며, 실행 가능한 공격 코드는 포함되어
> 있지 않습니다.

## 0. 한 문장 멘탈 모델

SentinelArc는 Windows용 **단일 호스트, 애플리케이션 계층 DDoS 탐지/완화 프로토타입**입니다. 네 가지를 합니다.

1. **본다**: Npcap/scapy로 패킷을 캡처하고 점수를 매긴다.
2. **판단한다**: 초당 임계값 검사 + 다차원 플로우 점수로 출발지를 공격자로 분류한다.
3. **조치한다**: Windows 방화벽 규칙으로 공격자를 차단하고, 필요 시 타르핏/허니팟/스크러빙(ScrubGate)/우회(에이전트)를 적용한다.
4. **기록한다**: 인시던트를 대시보드와, SQLite를 쓰는 ASP.NET 기록기로 보낸다.

상용 스크러빙 서비스가 아닙니다. 가장 중요한 한계(거의 모든 "이거 버그인가요?" 질문을 설명함): **여기 있는 모든 것은 패킷이 이미 이 호스트의 NIC에 도착한 다음에 동작합니다.** 따라서 애플리케이션/CPU/상태 테이블은 보호하지만, 수신 회선 대역폭은 되돌릴 수 없습니다. 그건 상류(스위치/라우터/ISP)가 필요합니다.

이 매뉴얼에서 중요한 또 하나의 전제: 이 프로젝트에는 **Rust도 Go도 전혀 없습니다.** 방어 스택 전체가 Python(표준 라이브러리 + scapy + Flask)이고, 유일한 비-Python 컴포넌트는 IncidentReporter로, 이는 ASP.NET Core 기반 C#에 SQLite를 씁니다. 이유는 2절에 있습니다.

---

## 1. 컴포넌트와 포트

| 컴포넌트 | 파일 | 리슨 | 역할 |
| --- | --- | --- | --- |
| Detection Server | `detection/detection_server.py` | TCP 5000(Flask API+대시보드), UDP 9997(BLOCK_SYNC), UDP 9996(노드 상태), UDP 9994(우회 신호 송신), TCP 9999(C2 수락) | 캡처, 스코어링, 차단, 허니팟, 대시보드/API, 컴포넌트 브리지 |
| Firewall 모듈 | `detection/firewall.py` | (라이브러리) | OS 방화벽 규칙 추가/삭제, 화이트리스트 + 차단 로그 관리 |
| C2 Server | `c2/server.py` | TCP 9999, UDP 9998(비콘 송신), UDP 9997(동기화) | 노드 레지스트리, 자동 화이트리스트, 공격/정지 브로드캐스트 |
| C2 Client(노드) | `c2/client.py` | UDP 9998(비콘 수신), TCP 9999, UDP 9996(하트비트 송신) | 발견, 명령 수행, 하트비트, 카운터어택(공격성, 4.5 참고) |
| ScrubGate | `scrubgate/gate.py` | TCP 8080(수신) -> 백엔드 | 상시 가동 리버스 프록시 스크러빙 게이트 |
| Diversion Agent | `scrubgate/agent.py` | UDP 9994(제어 수신) | 호스트 협조형, 비-스푸핑 트래픽 우회 |
| IncidentReporter | `IncidentReporter/` | TCP 5001 | ASP.NET Core 앱; 인시던트를 SQLite에 기록(`POST /api/ddos`) |
| Dashboard | `detection/sentinelarc.html` | 5000에서 서빙 | 단일 페이지 운영자 UI |

포트 설계: 999x 대역(9994/9996/9997/9998/9999)은 내부 컨트롤 플레인으로, 사용자 대면 HTTP 포트(5000/5001/8080)와 의도적으로 분리해 제어 트래픽이 대시보드/API/데이터 트래픽과 충돌하지 않게 합니다.

---

## 2. 기술 스택 한눈에, 그리고 왜

| 계층 | 사용 기술 | 위치 | 대신 안 쓴 것 | 한 줄 이유 |
| --- | --- | --- | --- | --- |
| 캡처 | Npcap + scapy | detection | raw socket, pydivert/WinDivert, 로그 파싱 | 실시간 패킷별 플래그/포트/크기, 크로스 플랫폼 API |
| 탐지 런타임 | Python 3 표준 라이브러리 + 스레드 | detection, c2 | Rust, Go, C++ | 작성/반복이 가장 빠름; 병목은 언어가 아니라 NIC |
| 탐지 동시성 | `threading`(루프당 스레드 1개) | detection | asyncio, multiprocessing | scapy `sniff()`는 블로킹 C 코드라, 장기 루프당 스레드가 가장 단순하고 정확 |
| 웹 API + 대시보드 호스트 | Flask + flask-cors | detection | FastAPI, Django, ASP.NET | 로컬 SPA 하나를 서빙하는 작은 동기 API; async/ORM 불필요 |
| 프록시 런타임 | Python asyncio(stdlib만) | scrubgate/gate.py | 스레드, nginx, HAProxy | 거의 유휴 상태인 수천 개 소켓은 asyncio가 정확히 노리는 작업 |
| OS 집행 | `netsh advfirewall`->WFP(Windows), 그 외 `iptables`/`pf` | firewall, agent, honeypot | Python에서 패킷 drop, 자체 커널 드라이버 | 커널 방화벽이 이미 앱 앞에서, 커널 내부에서, 공짜로 drop |
| 방화벽/화이트리스트/차단 상태 | JSON 파일 + 메모리 set | firewall | SQLite, Redis | 수백 행의 운영자 상태; 파일이 더 단순하고 사람이 읽기 좋음 |
| 인시던트 기록 저장소 | EF Core 9(.NET 9) 통한 SQLite | IncidentReporter | PostgreSQL/SQL Server, JSON 파일 | 영속·쿼리 가능·무설치 단일 파일 DB; 단일 호스트에 최적 |
| 인시던트 웹 앱 | ASP.NET Core Razor Pages + Bootstrap | IncidentReporter | 또 다른 Flask 앱 | 두 번째 현실적 스택과 타입드 ORM 기반 기록 UI 시연 |
| 런처 GUI | PyQt5 | host_launcher.py | Tkinter, 배치 파일 | 5개 프로세스를 감독하고 로그를 실시간 스트리밍하는 창 하나 |

면접에서 방어할 가치가 있는 네 가지 결정:

- **왜 방어 코어에 Rust/Go가 아니라 Python인가.** 이것은 탐지/오케스트레이션 프로토타입이지 패킷 포워딩 데이터 플레인이 아닙니다. 코어를 실제로 포화시킬 수 있는 모든 핫패스(진짜 패킷 drop)는 커널 방화벽(WFP)이나 scapy의 C 캡처 엔진에 위임됩니다. Python은 초당 카운팅과 1초마다 1회의 판단 루프만 돌리며, 이는 병목과 거리가 멉니다. 따라서 Rust/Go는 런타임 이득이 거의 없으면서 개발 속도를 크게 깎고, scapy와 Windows 도구는 일급 Rust/Go 등가물이 없습니다. 정직한 단점: Python의 GIL 때문에 스레드가 CPU 바운드 작업을 병렬로 못 돌리고, 진짜 라인레이트 데이터 플레인(초당 수백만 패킷)이라면 커널 우회를 갖춘 Rust/Go/C가 정말 필요합니다. 우리는 그걸 만들지 않습니다(5절 참고).

- **왜 동시성 모델이 두 개인가(탐지는 스레드, ScrubGate는 asyncio).** 작업 성격이 정반대입니다. 탐지는 소수의 장기 루프를 돌리고 그중 하나(`sniff()`)는 await 불가능한 블로킹 C 호출이라, 각각 스레드 하나가 깔끔합니다. 반면 ScrubGate는 개별적으로는 거의 항상 유휴(I/O 대기)인 수천 개 클라이언트 소켓을 동시에 다룹니다. 이는 asyncio 이벤트 루프의 교과서적 사례로, 연결당 OS 스레드 하나의 메모리·컨텍스트 스위치 비용 없이 한 스레드가 전부 멀티플렉싱합니다.

- **왜 인시던트 기록에 (PostgreSQL도 JSON 파일도 아닌) SQLite인가.** 인시던트는 영속적이고 쿼리 가능해야 하며(`/DdosAttacks` UI가 정렬·페이징함), 이는 JSON 파일을 배제합니다. 그러나 이건 단일 작성자를 가진 단일 호스트라, PostgreSQL 같은 서버 DB는 순수 운영 부담입니다: 설치·구동·보안·백업할 프로세스. SQLite는 무설치로 단일 `.db` 파일에 진짜 트랜잭션·인덱싱 SQL 저장소를 줍니다. 여기서는 WAL 모드로 동작하며(`IncidentReporter.db-wal`, `-shm` 파일), 작성자와 페이지 독자가 동시 진행할 수 있습니다. 유일한 실질 한계인 단일 작성자가 바로 우리 상황입니다.

- **왜 Python에서 drop이 아니라 OS 방화벽인가.** `netsh` 규칙으로 drop된 패킷은 유저 스페이스 소켓으로 복사되기 전에 커널 내부 WFP에서 drop되고, Python 프로세스가 바쁘거나 죽어도 계속 drop됩니다. Python에서 drop하면 패킷이 스택 전체를 거쳐 우리 앱까지 올라온 뒤에야 버려지는 셈이라 더 느리고 무의미합니다.

4절의 나머지는 컴포넌트마다 이 동작/이유/장단점 패턴을 반복합니다.

---

## 3. 종단 간 데이터 흐름

```
                 공격자 / 클라이언트 트래픽
                          |
        (선택) ScrubGate :8080  -- 깨끗한 것만 -->  백엔드 :5001
                          |                          (IncidentReporter, SQLite)
                          v
   NIC -> NDIS miniport -> NDIS LWF (Npcap 캡처 탭) -> WFP (Windows 방화벽) -> TCP/IP 스택 -> 앱
                                   |                              |
                                   |                              +- firewall.block()가 여기서 drop
                                   +- scapy는 패킷을 여기서 봄 (방화벽보다 앞단)
                                          |
                         detection_server.packet_handler()
                                          |
              초당 카운터 + MDAFS 5초 플로우 점수 + 포트스캔 윈도우
                                          |
                          threshold_checker() 매 1초
                                          |
                      log_alert() -> IncidentReporter + 대시보드
                                          |
              auto_block? -> firewall.block() + BLOCK_SYNC 브로드캐스트 (피어도 차단)
                                          |
        운영자 승인 -> 카운터어택(C2) 및/또는 우회 신호
```

캡처 탭이 방화벽보다 앞에 있다는 점이 매우 중요합니다: 4.3 참고.

---

## 4. 컴포넌트 상세 (동작 방식, 사용 기술, 이유, 장단점)

### 4.1 Detection Server (`detection/detection_server.py`)

**동작 방식.** 허브입니다. `main()`에서: 세션별 상태 초기화(노드 상태, 라이브 화이트리스트); `atexit` + `SIGINT/SIGTERM` 핸들러 등록 -> `_cleanup_honeypot()` 호출(허니팟 IP/별칭이 절대 잔류하지 않도록, 예전 "내 랩탑 IP가 정적으로 박힘" 버그의 수정); 그다음 장기 루프마다 데몬 스레드 하나씩 시작하고 메인 스레드를 Flask에 넘깁니다. 스레드는 `threshold_checker`, `start_sniffing`, `firewall.auto_expire_check`, `listen_block_sync`, `_node_status_listener`, `_honeypot_rotation_loop`, `_diversion_signal_loop`, C2 리스너입니다.

캡처 루프(`start_sniffing`)는 시작 시 인터페이스 목록을 한 번만 바인드하지 않습니다(예전 버그). `SNIFF_REBIND_INTERVAL`(30초)마다 인터페이스 집합을 재평가해 바뀌면 재바인드하므로, 케이블 분리나 이더넷->Wi-Fi 전환을 재시작 없이 반영합니다. scapy `sniff(prn=packet_handler, store=False, filter="ip", timeout=...)`를 호출하며, 타임아웃이 블로킹 호출을 주기적으로 반환시켜 재바인드 검사를 돌게 합니다. `packet_handler`는 패킷별 콜백, `threshold_checker`는 1초당 1회 판단 루프입니다.

**사용 기술.** Python 표준 라이브러리(`socket`, `threading`, `time`, `json`, `ipaddress`, `collections.defaultdict`, `datetime`), scapy(`sniff`, `IP`, `TCP`, `UDP`, `ICMP`, `Raw`), API/대시보드용 Flask + flask-cors, 로컬 `firewall`/`netutil`/`ip_intel` 모듈.

**왜 이걸 쓰고 대안은 안 썼나.** scapy는 하나의 크로스 플랫폼 Python API로 패킷별 가시성(플래그/포트/크기)을 주며, 이는 로그 파싱으로는 불가능하고 raw socket으로는 Windows에서 훨씬 고통스럽습니다. asyncio가 아니라 스레드인 이유는 `sniff()`가 await 불가능한 블로킹 C 호출이기 때문이며, 루프당 스레드가 블로킹 캡처·1Hz 판단 루프·Flask를 동시에 살려두는 가장 단순한 모델입니다. FastAPI/Django가 아니라 Flask인 이유는 API가 로컬 SPA 하나를 서빙하는 소수의 동기 엔드포인트라 async/ORM이 필요 없기 때문입니다.

**장점.** 작성과 추론이 빠르고, 패킷 디테일이 완전하며, 캡처/판단/API가 깔끔히 분리됨. **단점.** GIL 때문에 이 스레드들은 CPU 바운드 작업을 진짜 병렬로 못 돌리고, 극단적 패킷률에서는 단일 Python 콜백이 뒤처질 수 있음(진짜 데이터 플레인이라면 카운팅을 커널이나 Rust/C로 밀어야 함). `sniff()`가 블로킹이라는 점이 타임아웃/재바인드 묘기의 존재 이유.

### 4.2 Firewall 모듈: IP 차단이 실제로 어떻게 되는가

**동작 방식.** "차단이 방화벽에서 되는지, 아니면 그냥 IP 대역을 막는 건지"에 대한 답입니다. **운영체제 호스트 방화벽이, IP 개별로, 인바운드 방향에서** 수행합니다. 거친 서브넷/대역 차단이 아닙니다. Windows에서 `block(ip)`는 다음을 셸 실행합니다:

```
netsh advfirewall firewall add rule name=CyberReporting_Block_<ip>
      dir=in action=block remoteip=<ip>
```

`dir=in`은 인바운드만(아웃바운드는 손대지 않음), `action=block`은 drop, `remoteip=<ip>`는 정확히 그 한 개 출발지 IP(/32, 대역 아님). 이 규칙은 Windows 방화벽의 기반인 **WFP(Windows Filtering Platform)** 커널 필터링 엔진이 집행하므로, drop이 어떤 애플리케이션 소켓에 닿기 전에 커널 네트워크 스택에서 일어납니다.

`block()`은 셸 명령 이상입니다: 화이트리스트 IP는 거부하고, 이미 열린 항목이 있는 IP의 중복 차단을 거부한 뒤, 스레드 락 아래에서 `block_log.json`에 차단 시각·만료·사유·`counterattack_executed` 플래그가 담긴 레코드를 추가합니다. `unblock(ip)`은 이름 규칙을 삭제하고 `unblock_time`을 찍습니다. `auto_expire_check()`는 타이머로 돌며 만료된 규칙을 삭제하고 해제로 표시합니다. `list_blocked()`은 로그에서 라이브 집합을 도출합니다(`unblock_time`이 없고 만료가 미래인 항목).

크로스 플랫폼: 같은 "IP 개별" 개념, 다른 엔진. Linux는 `iptables -A INPUT -s <ip> -j DROP`, macOS는 `pf` 앵커 규칙 `block in quick from <ip> to any`를 로드합니다. 코드는 `platform.system()`으로 분기를 고릅니다.

화이트리스트는 2계층입니다. **정적 화이트리스트**(`static_whitelist.json`)는 사용자 관리·영속이며 단일 IP 또는 CIDR 대역(예: `192.168.1.0/24`)을 받아 `ipaddress` 모듈로 매칭합니다. 대역이 쓰이는 유일한 곳이며 오직 면제 용도일 뿐 차단에는 쓰지 않습니다. **라이브 화이트리스트**는 메모리 전용(Python `set`)으로, C2 노드가 접속하면 자동 화이트리스트되고 그 추가가 브로드캐스트되어 피어도 면제하며, 재시작 시 초기화되어 잔류하지 않습니다.

**사용 기술.** `netsh`/`iptables`/`pfctl`을 구동하는 `subprocess`; 상태용 JSON 파일(`block_log.json`, `static_whitelist.json`) + 메모리 `set`; 로그 쓰기를 직렬화하는 `threading.Lock`; CIDR 멤버십용 `ipaddress`.

**왜 이걸 쓰고 대안은 안 썼나.** (Python drop이 아니라) OS 방화벽을 구동하면 실제 drop이 앱 앞에서, 저렴하게, 커널에 들어가고 Python이 바빠도 동작합니다. (SQLite가 아니라) JSON 파일인 이유는 이것이 사람이 읽고 손쉽게 편집할 수 있어야 좋은 수백 행짜리 운영자 상태이기 때문입니다. 여기서 DB는 과합니다. 이는 4.10의 IncidentReporter 결정의 정반대 거울상입니다.

**장점.** 커널 레벨 집행을 공짜로; 3개 OS에 걸친 이식 가능한 개념; 텍스트 에디터로 여는 상태. **단점.** IP마다 `netsh` 셸 실행은 느리고(각 수십 ms), 초당 수천 IP 차단용이 아님; JSON 로그는 변경마다 통째로 다시 씀(이 규모에선 괜찮으나 수백만 행에선 아님); 적대적 LAN에서 위조 BLOCK_SYNC가 차단을 유발할 수 있음(5절 참고).

### 4.3 차단 후에도 scapy가 패킷을 계속 세는 이유 (버그 아님, 정상)

Windows 인바운드 경로(단순화):

```
NIC 하드웨어 -> NDIS miniport -> NDIS LWF (Npcap 탭) -> WFP (방화벽) -> TCP/IP 스택 -> 앱
```

Npcap/scapy는 **NDIS 경량 필터** 계층에서 캡처하고, Windows 방화벽(그리고 ScrubGate/WinDivert도)은 **WFP**에서 동작하는데 이는 캡처 탭보다 하류입니다. 그래서 `block()` 이후: 공격자 패킷은 WFP에서 drop되어 애플리케이션은 절대 받지 않지만(방어는 동작), 캡처 탭은 한 계층 앞에서 이미 봤으므로 대시보드는 계속 "들어옴"으로 카운트합니다.

이건 설계상 의도입니다: 탐지는 일부러 차단 지점보다 더 앞단을 관찰합니다. 내재화할 두 결론: (1) "방화벽이 막았는데 scapy가 계속 본다"는 예상된 동작, (2) "작업 관리자 이더넷 사용량이 계속 높다"는 바이트가 이미 NIC에 도착했으므로 이 호스트에서 해결 불가이며, 상류 필터링(스위치 ACL/라우터/ISP)만이 줄일 수 있음.

### 4.4 탐지 알고리즘 (초당 카운터 + MDAFS)

**동작 방식.** 협력하는 두 메커니즘.

(a) **초당 카운터 + 임계값.** `packet_handler()`가 출발지별 카운터를 증가시킵니다: ICMP, SYN(플래그 0x02), ACK(0x10), RST(0x04), UDP, 과대 패킷(`> LARGE_PACKET` 바이트), IP 단편, HTTP 요청(TCP 페이로드의 HTTP 동사), "연결 급증"(HTTP 포트로의 순수 SYN). 또한 (타임스탬프, dport)를 5초 포트스캔 윈도우에 기록합니다. `threshold_checker()`는 매 1초 깨어나 카운터를 원자적으로 스냅샷+초기화하고, 카운터가 모드별 임계값을 넘으면 경보를 올립니다. 임계값은 모드별로 다릅니다: **lab** 모드는 민감(SYN_FLOOD 100/s, HTTP_FLOOD 30, CONN_SURGE 30), **internet** 모드는 완화(SYN_FLOOD 1000/s, HTTP_FLOOD 200 등). 실제 인터넷 기준선이 실험실보다 노이즈가 많기 때문입니다.

(b) **MDAFS, 다차원 적응형 플로우 스코어링**(`_FlowTracker`). 출발지별 5초 슬라이딩 윈도우가 패킷률, 바이트률, SYN 비율, 고유 포트 수, 대형 패킷 비율을 추적하고 정수 점수를 계산합니다: SYN 플러드 신호(높은 pps + 높은 SYN 비율), 포트스캔 신호(많은 고유 포트), 볼륨 플러드(매우 높은 pps), 대형 패킷 플러드, 빼기 **컨텍스트 감산**(정상으로 보이는 패턴은 감점, 예: 다양성 낮은 443 단독, 낮은 pps에 높은 대역폭 = 일반 다운로드). internet 모드에서는 과대 패킷 경보가 MDAFS 점수 임계값도 통과해야만 올라가, 정상 대용량 전송의 오탐을 억제합니다.

왜 둘 다: 카운터는 단순/빠르지만 무딥니다; MDAFS는 컨텍스트를 더해 단일 지표 급증(큰 다운로드)이 공격처럼 보이지 않게 합니다. 둘을 합치면 실제 플러드를 놓치지 않으면서 오탐을 낮춥니다.

**사용 기술.** 순수 Python: `collections.defaultdict` 카운터, 출발지별 슬라이딩 윈도우 상태를 메모리에 들고 있는 커스텀 `_FlowTracker` 클래스, 점수용 정수 연산. NumPy도 ML 모델도 없음.

**왜 이걸 쓰고 대안은 안 썼나.** ML 분류기가 아니라 수동 튜닝 스코어링 함수인 이유: 설명 가능하고(어떤 출발지가 왜 공격자로 점수났는지 정확히 짚을 수 있음), 학습 데이터/레이블이 필요 없으며, 패킷당 비용이 상수입니다. ML 모델은 더 무거운 의존성이자 리뷰어에게 블랙박스이며, 작은 실험실에서 과적합/과소적합되기 쉽습니다.

**장점.** 투명, 무의존성, 빠름, 환경별 튜닝 용이. **단점.** 임계값이 수동이고 환경 특정적(그래서 lab vs internet 모드); 모든 임계값 아래로 기는 정교한 low-and-slow 공격자는 회피 가능; 모든 상태가 메모리에 있어 재시작 시 초기화.

### 4.5 C2 서버/클라이언트와 카운터어택 (공격성, 주의해서 다룰 것)

**동작 방식.** 발견: C2 서버가 2초마다 `CYR_HOST|<ip>|9999|5001`을 UDP 브로드캐스트하며, `<ip>`는 매 주기 재해석됩니다(예전 코드는 한 번만 해석해 낡은 IP를 비콘). 노드는 비콘을 듣고 TCP 9999로 되돌아 접속하며 자동 화이트리스트됩니다. 카운터어택: 운영자가 공격을 승인하면 서버가 `START|<ip>|0|ICMP`를 브로드캐스트하고, 각 노드가 다중 벡터 플러드(SYN+UDP+ICMP, 각 4스레드)를 무작위 위조 출발지 IP로 수행합니다.

**사용 기술.** Python stdlib만: 발견/명령용 `socket` UDP 브로드캐스트, 노드 레지스트리용 TCP, 플러드 워커용 `threading`, 위조 패킷 생성용 scapy.

**왜 존재하나, 그리고 정직한 주의.** 공격·방어 전체 그림을 보여주려 포함했으나, 이것은 동작하는 봇넷형 C2 + 출발지 위조 플러드입니다. 출발지 IP 위조 플러드는 대부분 국가에서 위법이며 정당방위로 인정되지 않습니다. 공개 포트폴리오에서는 시뮬레이션 스텁으로 교체하거나 제거하고 설명만 남겨야 합니다. 방어 스택은 이것에 의존하지 않습니다.

**장점(교육 산출물로서).** 비콘, 노드 레지스트리, 다중 벡터 트래픽 생성을 종단 간으로 시연. **단점.** 인증 없고 평문(LAN의 어떤 호스트든 노드/컨트롤러로 행세 가능); 위조 플러더는 실행 가능 코드로 배포 금지.

### 4.6 ScrubGate (`scrubgate/gate.py`)

**동작 방식.** 보호 대상 백엔드(기본: 5001의 IncidentReporter, 8080에서 전면) 앞에 두는 상시 가동 **asyncio 리버스 프록시**입니다. 모든 연결이 게이트로 먼저 들어오고, 깨끗한 트래픽은 전달, 악성 플로우는 게이트에서 폐기되어 백엔드는 보지 못합니다. 판정은 `_admit(src_ip)`에 있으며 다음 검사를 순서대로 돌립니다:

1. **화이트리스트:** 신뢰 IP는 모든 제한을 건너뛰고 통과.
2. **하드 차단:** 방화벽 차단 스냅샷에 있거나, 60초 쿨다운 중인 등록된 공격자면 즉시 drop.
3. **전역 동시 연결 상한:** 백엔드 전체 동시 연결이 `global_max_concurrent`(2000)를 넘으면 drop, 백엔드 과부하 방지.
4. **출발지별 동시 연결 상한:** 한 IP에서 `max_concurrent_per_src`(100) 초과 동시 연결이면 drop(슬로우로리스/연결 고갈).
5. **출발지별 신규 연결률:** 5초 윈도우 안에 너무 많은 신규 연결(50/s 기준)이면 drop(SYN/연결 플러드).
6. **출발지별 바이트률:** 한 IP에서 약 5MB/s 초과면 drop(볼류메트릭 플러드).

검사 4, 5, 6은 단순 drop 이상입니다: `_flag_offender()`를 호출해 60초 쿨다운을 등록하고, (`block_offenders`가 참이므로) 이벤트 루프 밖에서 IP를 `firewall.block`으로 밀어 넣습니다(`netsh`가 블로킹이라서). 출발지별 상태는 `_Src` 슬라이딩 윈도우 객체(윈도우 시작, 연결 수, 바이트 수, 라이브 동시 연결 수)에 있고, 5초 윈도우가 넘어가면 카운트는 리셋되되 라이브 동시 연결 수는 유지됩니다. 수락되면 `_pump()`가 양방향으로 바이트를 복사하며 30초 유휴 타임아웃(슬로우로리스 제거)과 전송 중 바이트 예산 재검사를 하고, 연결이 끝나면 `_release()`가 동시 연결 카운트를 감소시킵니다. 카운터는 **들어옴 / 차단 / 통과**로 분리되어 2초마다 Detection Server(`/scrubgate/report`)로 POST되고, 대시보드는 `/scrubgate/stats`를 읽습니다. 이 분리가 "탐지는 완전(들어옴), 백엔드는 보호(통과는 깨끗한 부분집합)"의 시각적 증거입니다.

견고성: 이미 사용 중인 포트는 로그를 남기고 그 서비스만 건너뛰며 게이트 전체를 죽이지 않습니다. stdout을 UTF-8 라인버퍼로 강제해 로그 한 줄이 게이트를 죽일 수 없고 런처에서 로그가 실시간으로 보입니다.

**사용 기술.** Python `asyncio`(`start_server`, `open_connection`, `gather`, `wait_for`)와 stdlib만; 통계 POST용 `urllib.request`; 수락 판단을 논블로킹으로 유지하려 이벤트 루프 밖에서 갱신하는 스냅샷을 통한 공유 `firewall` 모듈. 서드파티 패키지 없음, nginx 없음, 드라이버 없음.

**왜 이걸 쓰고 대안은 안 썼나.** asyncio인 이유는 스크러빙 게이트가 개별적으로 유휴인 많은 소켓을 들고 있고, 한 이벤트 루프 스레드가 연결당 OS 스레드보다 훨씬 저렴하게 수천 개를 멀티플렉싱하기 때문입니다. ARP/라우트 트릭이 아니라 리버스 프록시인 이유는 상시 가동 정문이 견고하고 모든 트래픽이 보이고 필터링 가능한 단일 초크포인트를 주기 때문입니다. nginx/HAProxy가 아니라 stdlib인 이유는 그 도구들이 기본 제공하지 않는 커스텀 수락 로직(출발지별 슬라이딩 윈도우, 위반자를 우리 방화벽으로 승격)이 필요하고, 이식형 데모에 무설치가 중요하기 때문입니다.

**장점.** 많은 유휴 연결을 저렴하게 처리; 연결 계층에서 프로토콜 무관; 우리 방화벽·대시보드와 직접 통합; 무의존성. **단점.** 다른 모든 것처럼 NIC 이후에 동작하므로 백엔드의 CPU/소켓/상태 테이블을 보호하지 이 호스트의 원시 회선 대역폭을 보호하지 않음; 단일 async 프로세스라 1코어에 한정; 튜닝은 `scrubgate/config.json`에서 수동.

### 4.7 Diversion Agent (`scrubgate/agent.py`): 호스트 협조형, 비-스푸핑

**동작 방식.** 보호 대상 호스트에서 실행됩니다. ARP/라우트 가로채기(피해자 사칭, 깨지기 쉽고 위법)가 아니라, 호스트가 자발적으로 자기 서비스에 도달 가능한 대상을 좁힙니다. 우회 신호를 받으면 보호 TCP 포트에 인바운드 **차단** 규칙 하나를 설치하는데, 그 RemoteIP는 ScrubGate IP를 **제외한** 모든 주소를 덮습니다:

```
netsh advfirewall firewall add rule name=CYR_Divert_<port>
      dir=in action=block protocol=TCP localport=<port>
      remoteip=0.0.0.0-<gate-1>,<gate+1>-255.255.255.255
```

"게이트만 제외" 범위 목록은 `_except_ranges()`가 만듭니다. 게이트 IP를 32비트 정수로 바꿔 그 아래·위 두 범위를 내보냅니다. 왜 "전부 차단 + 게이트 허용"이 아니라 제외로 표현하나: Windows에서는 **차단 규칙이 허용 규칙보다 먼저 평가**되므로, 전부-차단 + 게이트-허용은 차단이 이겨 게이트까지 막습니다. 차단 자체에서 게이트를 제외하는 것이 스크러버의 중계 트래픽만 통과시키고 직접 공격자는 호스트에서 drop하는 올바른 방법입니다.

안전성(예전 허니팟 버그처럼 호스트를 고립시킬 수 없는 이유): 오직 그 한 서비스 포트만 좁혀지고 호스트 나머지는 건드리지 않음; 컨트롤러가 `watchdog_timeout_sec`를 넘겨 조용해지면 워치독(`_watchdog_loop`)이 자동 복구; `atexit`/시그널 핸들러가 종료 시 항상 규칙 삭제. 컨트롤 플레인: Detection Server가 확정된 카운터어택 타깃이 활성일 때만 UDP 9994로 `CYR_DIVERT|<gate-ip>` / `CYR_UNDIVERT`를 브로드캐스트하고, `CYR_DIVERT`는 워치독 킵얼라이브도 겸합니다. 신호의 게이트 IP는 Detection 호스트의 실제 활성 IP로, 실시간 확인이며 하드코딩이 아닙니다.

**사용 기술.** Python stdlib만: 컨트롤 플레인용 `socket` UDP 리스너, `netsh` 구동용 `subprocess`, 리스너/워치독/상태 루프용 `threading`, 범위 계산용 손수 짠 32비트 정수/IP 변환, 상태 보고용 `urllib.request`.

**왜 이걸 쓰고 대안은 안 썼나.** 스푸핑이 아니라 방화벽 스코프 우회인 이유는 누구도 사칭하지 않고 OS 라우팅도 건드리지 않으며 "게이트만 나에게 도달 가능"을 달성하고, 따라서 완전히 가역적(규칙 하나 삭제)이고 합법적이기 때문입니다. 허용 리스팅이 아니라 제외-차단인 이유는 위에서 설명한 Windows의 차단-우선 평가 순서 때문입니다.

**장점.** 안전(한 포트로 한정, 자동 복구, 종료 시 정리); 스푸핑 없음, 라우팅 수술 없음; 손쉽게 가역. **단점.** 작성된 대로는 Windows 전용(`netsh` 경로); UDP 컨트롤 플레인이 인증 없어 적대적 LAN에서 위조 DIVERT 가능(5절); 볼륨을 흡수하지 않고 도달성을 좁히므로 게이트를 보완하지 대체하지 않음.

### 4.8 허니팟 + 타르핏

**동작 방식.** 목표: LAN에서 사용되지 않는 여분 IP를 잡아 공격자를 유인하고, 그 연결을 열어둔 채(타르핏) 자원을 소모시킵니다.

- `_find_honeypot_ip()`는 ARP 테이블을 읽고 `.254`부터 내려가며 핑을 보내 사용되지 않는 IP를 찾습니다. 서브넷 prefix는 OS에서 실시간으로 읽습니다(하드코딩 /24 아님). 다만 큰 서브넷에서 멈추지 않도록 스캔은 최대 /24로 한정합니다.
- `_add_honeypot_alias()`는 `netsh interface ipv4 add address`로 그 IP를 **보조** 주소로 추가합니다. `set address ... static` 형태는 의도적으로 쓰지 않습니다. 그게 예전에 DHCP를 날리고 호스트 자신의 주 IP를 가로챈 원인이었습니다.
- 오직 **별도의 유선 LAN 어댑터**(`netutil.get_wired_lan_ip()`)에서만 동작합니다. 유선 LAN이 없으면(Wi-Fi 전용 랩탑) 거부하고 아무것도 건드리지 않으며 명확한 메시지를 반환합니다. 이것이 허니팟 활성화가 활성 연결을 절대 끊을 수 없게 하는 보장입니다.
- `_tarpit_server`는 흔한 포트(80/8080/22/25/443/3389)에서 리슨하며 각 인바운드 연결을 약 60초 붙잡고, 붙잡힌 연결당 스레드를 하나 띄웁니다.
- `_honeypot_rotation_loop`는 로컬 날짜가 바뀔 때마다 새 빈 IP로 회전해 공격자가 고정하지 못하게 합니다.
- 정리는 인터페이스가 이전에 DHCP였다면 DHCP를 복원하고, 어떤 종료에서도 실행됩니다.

**사용 기술.** Python stdlib: `netsh` 구동용 `subprocess`(별칭 추가/삭제, DHCP 복원), 타르핏용 `socket` TCP 리스너 + `threading`(연결당 붙잡는 스레드 하나), 안전한 유선 어댑터 선택용 로컬 `netutil`.

**왜 이걸 쓰고 대안은 안 썼나.** `set address static`이 아니라 `add address`로 보조 IP를 쓰는 이유는 static 형태가 주 구성을 다시 써서 예전 "호스트 IP가 고립됨" 버그의 정확한 원인이었기 때문입니다. 보조 별칭은 DHCP 주소를 손대지 않습니다. (asyncio가 아니라) 연결당 스레드 타르핏인 이유는 수가 매우 적고(포트 몇 개, 느린 공격자) 단순히 자는 블로킹 `recv`가 여기서 가장 명료한 구현이기 때문입니다.

**장점.** 미끼 IP에서 공격자의 시간과 연결 상태를 소모; 유선 전용 가드로 켜기 안전; 종료와 날짜 회전 시 자동 정리. **단점.** 단일 Wi-Fi 랩탑/평평한 실험실 LAN에서는 효과가 완전히 관찰되지 않음(유선 세그먼트 없으면 안전하게 no-op); 영리한 공격자는 타르핏을 핑거프린팅해 회피 가능; 잘 시연하려면 진짜 별도 하드웨어 필요.

### 4.9 동적 인터페이스 / IP 탐지 (`detection/netutil.py`)

**동작 방식.** "실제 사용 중인 것을 찾고 하드코딩하지 않는" 계층. `get_primary_ip()`는 UDP 소켓을 열어 라우트 프로브(`8.8.8.8:80`)로 `connect()`합니다. UDP connect는 I/O를 일으키지 않고, OS가 아웃바운드로 라우팅할 출발지 IP, 즉 지금 실제 사용 중인 인터페이스를 드러내게 합니다. `get_active_interface()`는 그 IP를 scapy NPF 인터페이스 이름에 매핑합니다. `get_prefix_for_ip()`는 `netsh ... show addresses`에서 실제 서브넷 prefix를 읽습니다(확정 불가 시에만 /24로 폴백). `classify_interfaces()`는 인터페이스를 열거해 사설 IPv4를 가진 것을 남기고, Wi-Fi/가상 어댑터(VMware/VBox/Hyper-V/WSL/Docker/Tailscale)를 설명 키워드로 제외해 192.168.226.1 같은 가상 IP에 절대 붙지 않게 합니다. `get_sniff_interfaces()`는 LAN 선택 + 활성 인터페이스 포함 보장을 반환해 캡처가 라이브 인터페이스를 절대 놓치지 않게 합니다.

**사용 기술.** 라우트 프로브 트릭용 Python stdlib `socket`, 인터페이스 열거/설명용 scapy(`get_if_list`, `get_if_addr`, `conf.ifaces`), `netsh`에서 실제 prefix 읽기용 `subprocess` + `re`, 사설 범위 테스트용 `ipaddress`.

**왜 이걸 쓰고 대안은 안 썼나.** 라우팅 테이블 파싱이나 어댑터 이름 추측이 아니라 connect-무송신 라우트 프로브인 이유는, 패킷을 보내지 않고 이식 가능하게 세 줄로 OS에 정확히 핵심 질문("지금 실제로 어떤 출발지 IP를 쓸 것인가")을 묻기 때문입니다. 가상 어댑터를 키워드로 제외하는 이유는 개발 머신에서 그 어댑터들도 사설 IP를 갖고 있어 그러지 않으면 선택을 가로채기 때문입니다.

**장점.** 하드코딩 제로, 케이블 분리와 Wi-Fi/이더넷 전환에도 견딤, 가상 어댑터가 가득한 머신에서도 정확. **단점.** 가상 어댑터 목록이 키워드 거부 목록이라 특이한 어댑터 이름은 빠져나갈 수 있음; `netsh` prefix 파싱은 Windows 특정적.

### 4.10 IncidentReporter + 대시보드

**동작 방식(IncidentReporter).** TCP 5001의 ASP.NET Core 앱. Detection Server가 인시던트를 minimal-API 엔드포인트 `POST /api/ddos`로 POST하면, JSON 본문을 `ApiDdosAttack` 모델에 바인딩하고 `ReporterContext` EF Core `DbContext`를 통해 추가한 뒤 `SaveChangesAsync()`로 SQLite에 씁니다. 시작 시 `db.Database.EnsureCreated()`가 파일이 새것이면 스키마를 생성합니다. `/DdosAttacks` 아래 Razor Pages(Index/Details/Create/Delete)가 같은 컨텍스트 위에 운영자 UI를 제공하고 Bootstrap이 스타일링합니다. 저장소는 WAL 모드로 도는 `IncidentReporter.db`이며, 그래서 옆에 `IncidentReporter.db-wal`(쓰기 선행 로그)과 `-shm`(공유 메모리 인덱스)도 보입니다.

**동작 방식(대시보드).** 5000에서 서빙되는 `sentinelarc.html`은 운영자 SPA입니다: 실시간 경보, 차단, 화이트리스트, 노드, 카운터어택 탭, 허니팟 제어, ScrubGate/Diversion 패널(들어옴/차단/통과 + 우회 상태). Flask API를 폴링하며 순수 HTML/CSS/JS로 프레임워크나 빌드 단계가 없습니다.

**사용 기술.** .NET 9 / ASP.NET Core Razor Pages 기반 C#; `Microsoft.EntityFrameworkCore.Sqlite` 프로바이더를 쓰는 EF Core 9; WAL 모드 SQLite; Bootstrap. 대시보드는 무의존성 HTML/JS.

**왜 이걸 쓰고 대안은 안 썼나.** EF Core 통한 SQLite인 이유는 인시던트가 영속·쿼리·페이징 저장이 필요하고 이것이 단일 작성자 호스트이기 때문입니다. 서버 DB(PostgreSQL/SQL Server)는 설치·보안·백업할 프로세스를 이득 없이 추가하고, JSON 파일은 쿼리·페이징이 안 됩니다. EF Core인 이유는 데모용으로 타입드 모델과 마이그레이션 없는 `EnsureCreated()`를 주기 때문입니다. 또 다른 Flask 앱이 아니라 두 번째 스택(C#)인 것은 의도적으로, 탐지 측(Python)과 기록 측(.NET)을 두 개의 현실적·분리 가능 서비스로 보여주려는 것입니다. 대시보드에 무빌드 HTML SPA인 이유는 JSON만 폴링하면 되는 로컬 운영자 도구이기 때문입니다.

**장점.** 무설치 단일 파일에 영속 트랜잭션 기록; 타입드·유지보수 가능한 기록 UI; 두 스택 분리가 현실적 관심사 분리를 반영. **단점.** SQLite는 단일 작성자(여기선 괜찮으나 멀티 호스트 인제스트엔 부적합); .NET 의존성으로 추가 SDK 설치·구동 필요(7절); 무빌드 대시보드는 큰 앱으로는 확장 불가.

---

## 5. 취약점과 한계 (정직하게)

- **수신 회선 대역폭을 줄일 수 없음.** 모든 것이 NIC 이후에 동작. 회선을 채우는 볼류메트릭 플러드는 이 호스트에서 해결 불가. 상류(스위치 ACL/라우터/ISP/클라우드 스크러빙) 필요.
- **단일 호스트, 애플리케이션/호스트 계층.** HA 없음, 수평 확장 없음, 자체 커널 드라이버 없음. 진짜 라인레이트 데이터 플레인은 커널 우회(DPDK/XDP)를 갖춘 Rust/Go/C가 필요하며 이는 명시적으로 범위 밖.
- **Python GIL.** 탐지 스레드는 CPU 바운드 작업을 병렬로 못 돌리고, 극단적 패킷률에서 단일 콜백이 뒤처질 수 있음.
- **관리자 권한 필요.** 캡처, `netsh` 방화벽, IP 별칭 모두 권한 상승 필요. 없으면 차단/허니팟이 조용히 실패.
- **Npcap 의존.** Npcap 없으면 캡처 불가.
- **인증 없는 컨트롤 플레인.** BLOCK_SYNC / 노드 하트비트 / 우회 신호는 평문 UDP 브로드캐스트. 적대적 LAN에서는 위조 가능(위조 BLOCK_SYNC로 차단 유발, 위조 DIVERT). 신뢰된 실험실에서는 허용 가능하나 운영에는 인증 필요.
- **C2가 인증 없고 평문.** LAN의 어떤 호스트든 노드로 행세 가능.
- **공격성 카운터어택은 위법**(출발지 위조)이며 포트폴리오에 실행 가능 코드로 포함 금지.
- **허니팟은 별도 유선 세그먼트가 있어야** 의미 있음. 아니면 안전하게 no-op.
- **SQLite는 단일 작성자.** 단일 호스트엔 맞으나 다수 호스트의 인제스트 계층은 아님.
- **다수 경로의 `except Exception: pass`**가 에러를 숨김. 견고화 시 로깅 권장.
- **탐지가 차단 후 트래픽을 봄**(4.3): 정상이지만 운영자가 이해해야 실패로 오해하지 않음.

---

## 6. 실제 환경 배포

- 실제 회선을 덜어내려면 스크러버/게이트를 백엔드 옆이 아니라 **상류 경계**(게이트웨이/라우터 위치)에 두세요. 백엔드와 같은 회선에 있으면 백엔드의 CPU/소켓만 보호합니다.
- 볼류메트릭 공격에는 **상류 용량**이 필요: 통신사 BGP로 스크러빙 센터로 우회, 또는 클라우드(Cloudflare/AWS Shield 등). 단일 호스트는 회선 포화를 못 막습니다.
- 멀티 호스트: Detection Server를 중앙에서 운영, 각 보호 호스트에 Diversion Agent 배치, BLOCK_SYNC로 피어 전반에 차단 전파.
- 백엔드를 게이트의 IP에서 오는 연결만 수락하도록 방화벽으로 잠가, 공격자가 백엔드를 직접 때려 게이트를 우회하지 못하게.
- 실제 네트워크에서는 **internet 모드** 임계값으로 전환. **lab 모드**는 조용한 테스트 세그먼트용입니다.
- 인시던트 볼륨이 한 호스트를 넘어서면 SQLite 저장소를 가장 먼저 서버 DB로 교체할 것; EF Core 계층 덕에 프로바이더 교체로 끝납니다.

---

## 7. 실행 / 운영 / 문제 해결

선행 조건: Windows + 관리자, Npcap, Python(`flask flask-cors scapy PyQt5`), IncidentReporter용 .NET 9 SDK(`dotnet`).

시작: `host_launcher.py`(PyQt5 GUI) 또는 권한 상승하는 `START_ALL.bat` 실행. "LAUNCH ALL"이 IncidentReporter, Detection Server, C2 Server/Client, ScrubGate, Diversion Agent를 시작하고 대시보드를 엽니다. "STOP ALL"이 이들을 종료하고 포트(5000/5001/9999/8080)를 정리합니다.

흔한 문제:
- **ScrubGate가 "stopped"**: 포트 8080을 남은 인스턴스가 점유. STOP ALL(8080 해제) 후 다시 시작. 이제 게이트는 조용히 죽지 않고 원인을 로그로 남깁니다.
- **허니팟 활성화가 "no wired LAN"**: Wi-Fi 전용 랩탑에서는 예상된 동작. 허니팟이 활성 어댑터를 건드리지 않으려 거부. 유선 하드웨어에서 시연.
- **차단이 안 됨**: 관리자 권한으로 실행하지 않음.
- **패킷 없음**: Npcap 미설치 또는 잘못된 인터페이스(스니퍼가 이제 활성 인터페이스를 자동 포함).
- **IncidentReporter가 시작 안 됨**: .NET 9 SDK 미설치 또는 포트 5001 점유; SQLite 파일은 첫 실행 시 자동 생성됨.

---

## 8. 보안 및 공개 주의

- **방어** 시스템을 공개하고, **공격** C2 플러더(`c2/client.py` 플러드 루프, `c2/server.py` 공격 브로드캐스트, 카운터어택 실행)는 설명 또는 no-op 시뮬레이션으로 교체/제거.
- 공개 푸시 전: `GeoLite2-*.mmdb`(MaxMind 라이선스 + 용량), 런타임 데이터(`block_log.json`, `ip_cache.json`, `reports/`, `IncidentReporter.db*` 파일, 로그) 제외, `config.json`의 실제 사설 IP 일반화. `.env`는 절대 커밋 금지.
- 이것은 연구 프로토타입이지 상용 제품이 아닙니다. README에 그렇게 명시하세요. 5절의 한계를 적는 것은 약점이 아니라 성숙함의 신호입니다.
