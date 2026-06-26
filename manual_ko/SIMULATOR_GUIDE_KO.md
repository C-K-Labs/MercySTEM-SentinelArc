# SentinelArc 발표용 시뮬레이터 가이드 (Presentation Guide)

대상: 발표/시연에서 SentinelArc의 공격-탐지-방어-대응 흐름을 보여줄 발표자.
영어판: `SIMULATOR_GUIDE_EN.md` (내용 동일).

이 시뮬레이터는 실제 SentinelArc 시스템과 똑같은 대시보드, 똑같은 작동 순서로 동작하지만, 실제 네트워크 트래픽을 전혀 발생시키지 않습니다. 모든 것은 버튼만 누르면 동작하도록 클라이언트 측에서 시뮬레이션됩니다. Npcap, 관리자 권한, 다른 PC, 인터넷이 필요 없습니다.

---

## 1. 무엇인가

하나의 창(가상 데스크톱) 안에 세 개의 창과 작업관리자 팝업을 띄웁니다.

- 공격자(Attacker) 창: 빨간색. 실제 팀원이 만든 `DOSV3.txt`의 6가지 공격 벡터(HTTP, TCP, SMB, ICMP, UDP, HOLD)를 그대로 본뜬 DoS 조작 콘솔.
- 클라이언트(Client) 창: 보호 대상 노드. 실제 SentinelArc 대시보드를 그대로 재현. 공격을 탐지/자동차단/스크러빙/타르핏합니다.
- 서버(Server) 창: 호스트/C2 콘솔. 인시던트를 기록하고, 카운터어택을 승인합니다.
- 작업관리자(Task Manager) 팝업: 공격자 PC의 CPU/메모리/이더넷(송수신) 사용량 모니터. 카운터어택 시 공격자 PC가 마비되는 모습을 보여줍니다.

세 창은 자유롭게 이동(제목 표시줄 드래그)/크기 조절(우하단 모서리)/최소화(창 컨트롤 또는 작업표시줄 버튼)할 수 있습니다.

---

## 2. 실행 방법

가장 간단한 방법: `dist` 폴더의 단일 실행 파일을 더블클릭합니다.
```
simulator\dist\SentinelArc_Simulator.exe
```
- 별도 설치가 필요 없습니다. Windows의 WebView2 런타임(윈도우 11 기본 탑재)을 사용해 네이티브 창으로 뜹니다.
- 처음 실행 시 안내 화면이 나옵니다. "Enter Simulator"를 누르면 데스크톱이 나타납니다.

대안(개발/수정용): 파이썬으로 직접 실행
```
py -m pip install pywebview
py simulator\app.py
```

대안(브라우저): `simulator\simulator.html`을 더블클릭해도 동일하게 동작합니다(최신 브라우저 필요). 발표에는 exe를 권장합니다.

### exe를 다시 빌드하려면
`simulator\build.bat`을 더블클릭하거나 터미널에서 실행합니다. (사전 요구: `py -m pip install pywebview pyinstaller`)
결과물: `simulator\dist\SentinelArc_Simulator.exe`

---

## 3. 화면 구성 한눈에 보기

- 상단 시스템 바: 좌측 로고, 우측에 현재 시나리오 상태(IDLE / UNDER ATTACK / COUNTER-ATTACK / STOPPED)와 시계.
- 하단 작업표시줄(런처):
  - Attacker / Client / Server / Task Manager: 각 창을 보이기/숨기기.
  - Tile Windows: 세 창을 좌-중-우로 깔끔하게 정렬.
  - Auto Demo: 전체 시나리오를 자동으로 재생(아래 6장).
  - Reset: 모든 상태를 초기값으로 되돌림.

---

## 4. 발표 시연 순서 (수동, 권장)

아래 순서대로 버튼을 누르면 실제 시스템의 작동 흐름을 그대로 보여줄 수 있습니다.

### 0단계 — 준비
1. exe 실행 → "Enter Simulator".
2. 작업표시줄의 "Tile Windows"를 눌러 세 창을 정렬.
3. 좌측이 공격자(빨강), 가운데가 클라이언트(파랑), 우측이 서버(녹색)임을 소개.
4. 상단 상태가 IDLE인지 확인.

### 1단계 — 공격 개시 (공격자 창)
1. 공격자 창에서 대상 IP(`192.168.12.198`, 클라이언트)와 스레드(200), 6개 벡터가 모두 켜져 있음을 보여줍니다.
   - 원하면 특정 벡터를 꺼서(클릭) 공격 구성을 바꿀 수 있습니다.
2. "LAUNCH DoS ATTACK" 클릭.
3. 즉시 일어나는 일:
   - 공격자 콘솔에 `DOSV3.txt`와 똑같은 형식의 로그가 흐릅니다(`[+] Running Ns | Methods: HTTP TCP SMB ICMP UDP HOLD | ... is under fire`).
   - 공격자 창의 Outbound(Mbps)와 Packets/s 미터가 치솟습니다.
   - 상단 상태가 UNDER ATTACK으로 바뀝니다.

### 2단계 — 탐지와 자동 방어 (클라이언트 + 서버 창)
설명 포인트: "여기서 운영자는 아무 버튼도 누르지 않습니다. 방어는 자동입니다."
1. 클라이언트 창 Overview:
   - 위협 레벨이 CLEAR → CRITICAL로 상승, Packets Captured 급증, Live Feed에 SYN_FLOOD/UDP_FLOOD/ICMP_FLOOD/HTTP_FLOOD/PORT_SCAN 경보가 쌓임.
2. 클라이언트 창 Nodes / ScrubGate 탭:
   - ScrubGate가 별도 조작 없이 Ingress(들어옴) 대비 Dropped(차단)를 보여주고 Forwarded(통과)는 낮게 유지 → 백엔드 보호.
   - 허니팟이 자동으로 활성화되어(Active) 타르핏에 연결이 쌓입니다.
3. 잠시 후 자동 차단:
   - 클라이언트/서버의 Firewall 탭에 공격자 IP가 차단 목록에 추가되고, Active Blocks 수가 1로.
   - Block History에 BLOCK / BLOCK_SYNC 이벤트.
   - 중요한 설명: "차단 후에도 Packets Captured는 계속 오릅니다. 캡처 지점이 방화벽보다 앞단이기 때문입니다. 작업관리자의 이더넷 사용량도 줄지 않습니다. 회선 대역폭은 이 호스트가 아니라 상류에서만 해결됩니다." (실제 시스템의 핵심 한계를 그대로 시연)
4. 서버 창:
   - Overview 상단에 "Counter-attack confirmation required" 빨간 배너가 뜸.
   - Reports 탭에 인시던트가 IncidentReporter 기록으로 남음.

### 3단계 — 카운터어택 승인 (서버 창)
1. 서버 창의 빨간 배너에서 "Review" 클릭(또는 Counter-Attack 탭).
2. 승인 모달이 뜹니다: 대상 IP, 공격 유형, 위치(LAN 연구망), 방화벽 상태, 30초 자동 거부 카운트다운.
3. 설명: "정지(Stop)는 전역 명령입니다. 한 대상을 멈추면 모든 카운터어택이 함께 멈춥니다."
4. "Execute Counter-Attack" 클릭.

### 4단계 — 카운터어택과 공격자 마비 (공격자 창 + 작업관리자)
1. 실행 즉시:
   - 서버: C2가 노드에 START 브로드캐스트. 상단 상태 COUNTER-ATTACK.
   - 클라이언트: 노드가 다중 벡터 플러드(SYN+UDP+ICMP, 출발지 위조)를 공격자에게 수행. Counter-Attack 탭에 활성 타깃 표시.
   - 작업관리자(Task Manager) 창이 자동으로 튀어나옵니다.
2. 공격자 창:
   - 빨간 배너 "INCOMING TRAFFIC ...". 콘솔에 소켓 고갈/시스템 무응답 메시지.
   - Inbound(Mbps) 미터가 치솟습니다.
3. 작업관리자 창(공격자 PC):
   - CPU 100%, 메모리 급증, Ethernet ↓ Recv(수신) 그래프가 빨갛게 포화.
   - 상태가 "NETWORK SATURATED — host not responding"으로 바뀜.
   - 프로세스 목록에 `dos_v3.ps1` 송신, System/svchost 수신 폭주(TIME_WAIT flood), explorer (hung).
   - 핵심 멘트: "공격자의 이더넷 사용량을 여기서 직접 확인할 수 있습니다."

### 5단계 — 정지와 마무리
1. 서버 또는 클라이언트의 Counter-Attack 탭에서 "Stop All" 클릭 → 카운터어택 종료, 이력(History)에 기록.
2. 공격자 창에서 "STOP" 클릭 → 공격 종료, 미터 하강, 상태 STOPPED.
3. (선택) 작업표시줄 "Reset"으로 초기 상태로 되돌려 재시연 준비.

---

## 5. 발표용 멘트 예시 (요약)

1. "공격자가 6가지 벡터로 DoS를 시작합니다." (LAUNCH)
2. "운영자 개입 없이 SentinelArc가 탐지하고, 스크러빙·허니팟·자동 차단이 동시에 작동합니다." (클라이언트)
3. "차단 후에도 캡처와 회선 사용량은 유지됩니다. 이건 버그가 아니라 설계입니다. 회선은 상류에서만 막을 수 있습니다."
4. "확정 인시던트는 서버에 기록되고, 운영자에게 카운터어택 승인을 요청합니다." (서버)
5. "승인하면 노드가 공격자를 역으로 압박하고, 공격자 PC가 마비되는 것을 작업관리자에서 봅니다." (Task Manager)
6. "정지는 전역 명령입니다. 그리고 이 모든 것이 실제 시스템과 동일한 대시보드·순서로 동작합니다."

---

## 6. 완전 자동 데모 (Auto Demo)

발표 중 손을 쓰기 어려울 때: 작업표시줄의 "Auto Demo" 버튼.
- 자동으로 창 정렬 → 공격 개시 → 탐지/차단 → 승인 모달 열기 → 카운터어택 실행 → 작업관리자 표시 → 정지까지 약 14초에 걸쳐 재생합니다.
- 도중 언제든 "Reset"으로 중단하고 처음부터 다시 할 수 있습니다.
- 자동 데모로 흐름을 한 번 보여준 뒤, 수동(4장)으로 각 단계를 자세히 설명하는 방식을 권장합니다.

---

## 7. 자주 묻는 점 / 문제 해결

| 상황 | 설명/해결 |
| --- | --- |
| 실제 트래픽이 나가나요? | 아닙니다. 전부 시뮬레이션입니다. 네트워크로 어떤 패킷도 보내지 않습니다. |
| exe가 안 열림 | Windows 11은 WebView2가 기본 탑재입니다. 구형 환경이면 Microsoft "Edge WebView2 Runtime"을 설치하세요. 또는 `simulator.html`을 브라우저로 직접 여세요. |
| 창이 겹쳐 보임 | "Tile Windows"로 정렬. 제목 표시줄을 드래그해 옮기고, 우하단 모서리로 크기 조절. |
| 다시 시연하고 싶음 | "Reset" → 처음부터. |
| 공격 벡터를 바꾸고 싶음 | 공격자 창에서 벡터 칩(HTTP/TCP/SMB/ICMP/UDP/HOLD)을 클릭해 켜고 끕니다. |
| 작업관리자가 안 보임 | 카운터어택 실행 시 자동으로 뜹니다. 수동으로는 작업표시줄 "Task Manager" 버튼. |

---

## 8. 참고: 시뮬레이터 파일 구성

```
simulator/
├─ SentinelArc_Simulator.spec   PyInstaller 빌드 설정
├─ app.py                       pywebview 네이티브 창 런처
├─ build.bat                    exe 재빌드 스크립트
├─ simulator.html               시뮬레이터 본체(자체 완결형, 외부 의존 없음)
├─ SIMULATOR_GUIDE_KO.md        이 문서
├─ SIMULATOR_GUIDE.md           영어판 (manual_en/ 폴더)
└─ dist/
   └─ SentinelArc_Simulator.exe 배포용 단일 실행 파일
```

Mercy University STEM Ready SRI 2026 — 승인된 연구/교육 시연용.
