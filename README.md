# NSX Troubleshooter 배포 · 사용 설명서

NSX 환경의 장애를 실시간으로 확인하는 어플라이언스이다. NSX Manager, Edge, ESX 호스트에 에이전트를 설치하지 않고 API와 SSH로 접속해 값을 읽는다. 과거 추세와 용량 관리는 VCF Operations, 흐름 분석은 VCF Operations for Networks에서 확인한다.

화면에서 진행하는 순서와 캡처는 [사용 설명서](docs/사용설명서.md)에 있다.

## 1. 기능

| 메뉴 | 확인할 수 있는 것 |
|---|---|
| 현황 점검 | NSX Manager, Edge, BGP, BFD, TEP, LB, GFW, DFW, 호스트를 한 번에 점검하고 이상 항목만 표시. 상태 증적 zip |
| 통신 진단 | Source와 Destination으로 DNAT, LB, Tier-0/Tier-1, VM 경로를 찾고 구간별 상태를 판정. 캡처 지점과 필터 자동 생성 |
| 대상 조회 | 대상별 실시간 그래프, 세션, 적용된 룰, 라우팅, ARP, LB 멤버, 카운터, 로그 |
| ESX 실시간 | esxtop 2초 간격(CPU, 메모리, 네트워크, VM 디스크, 장치, 어댑터, NFS) |
| 세션 검색 | Active 게이트웨이 GFW와 전체 VM DFW에서 IP, 포트로 세션 검색 |
| 패킷 캡처 | 최대 12개 지점 동시 캡처, 패킷 보기, TCP 분석, 지점 간 누락 비교, pcap 다운로드 |
| 시험 도구 | Traceflow, TEP MTU 시험 |
| 증상별 안내 | 증상에 맞는 확인 순서 |

## 2. 준비

| 항목 | 내용 |
|---|---|
| VM | 4 vCPU, 메모리 8 GB, 디스크 20 GB(thin) |
| 통신(어플라이언스에서 나가는 방향) | NSX Manager 443, Edge 관리 IP 22, ESX 관리 IP 22, DNS 53, NTP 123 |
| 통신(들어오는 방향) | 작업자 PC에서 443, 관리자 PC에서 22(선택) |
| 인터넷 | 필요 없음 |

| 계정 | 쓰임 | 없을 때 |
|---|---|---|
| NSX API 계정(Auditor) | 대상 목록, 상태, 알람. Traceflow는 Network Operator 이상 | 사용 불가 |
| Edge CLI `admin` | Edge 조회, 캡처 세션 생성 | Edge 항목 사용 불가 |
| Edge `root` | 인터페이스 캡처, 서비스 코어와 메모리, 시스템 로그 | 해당 항목만 사용 불가 |
| ESX `root` | 호스트, VM, DFW, esxtop, 캡처 | 호스트 항목 사용 불가 |

ESX의 SSH와 Edge의 root SSH는 작업할 때만 켜고 끝나면 끈다. 장비마다 암호가 다르면 설정 › 접속 대상의 장비별 암호에 종류(host, edge, edgeroot), IP, 암호를 한 줄에 하나씩 입력한다.

## 3. 배포

1. `nsx-troubleshooter-<버전>.ova`의 SHA-256 값을 함께 다운로드한 `.sha256` 파일과 비교한다.
2. vSphere Client에서 **Deploy OVF Template**을 실행하고 OVA를 선택한다.
3. 디스크 형식은 Thin Provision, 네트워크는 Management Network를 선택한다.
4. Customize template에서 아래 표의 값을 입력한다.
5. 전원을 켜고 1~2분 뒤 `https://<IP>/`에 `admin`으로 로그인한다. 인증서는 자체 서명이다.
6. 설정 › 접속 대상에 NSX Manager와 계정을 입력하고 **연결 확인 후 저장**을 실행한다.
7. 설정 › 사용자에서 작업자 계정을 추가한다.

| 항목 | 입력 값 | 비우면 |
|---|---|---|
| IP 주소/Prefix | 10.0.0.10/24 형식 | DHCP |
| Gateway, DNS, NTP | DNS와 NTP는 쉼표로 여러 개 입력. NTP는 2개 권장 | — |
| 호스트 이름 | FQDN 가능 | nsx-troubleshooter |
| 웹 admin 암호 | 10자 이상 | 배포 불가 |
| 콘솔 · SSH 계정 ntsadmin 암호 | 10자 이상, 콜론 제외 | 배포 불가 |

배포 속성의 암호는 vCenter의 VM vApp 속성에 남는다. 배포 후 웹에서 admin 암호를 바꾸고, SSH로 로그인해 `passwd`로 ntsadmin 암호를 바꾼다.

| 권한 | 가능한 작업 |
|---|---|
| 조회 | 점검, 진단, 실시간, 세션 |
| 조회와 캡처 | 조회 + 캡처, pcap 다운로드, Traceflow, TEP MTU 시험, 상태 증적 |
| 관리자 | 전체 + 접속 대상, 사용자, SSH 호스트 키, 실행 이력 |

## 4. 장비에 주는 영향

- **Edge 실시간 조회는 서비스 코어를 사용한다.** 4 vCPU Edge VM에서 5초와 10초 간격 모두 평균 10~20%p 증가했고, 처음 여는 약 20초는 평균 30%p 안팎 증가하며 순간 100%에 닿았다. 조회하지 않을 때도 NSX 자체 작업으로 평균 28~49%, 순간 100%였다. Datapath 코어는 변화가 없었다. 화면의 서비스 코어 값은 조회 간격의 평균이다. 바쁜 Edge에서는 10초를 선택하고 필요한 동안만 연다.
- Datapath 코어 값은 `get dataplane perfstats`로 10초에 한 번 갱신한다. `get dataplane cpu stats`와 NSX API의 코어 값은 약 1분 늦게 바뀌므로 사용하지 않는다.
- esxtop과 실시간 조회는 화면을 떠나면 멈춘다.
- 캡처는 SSH로 전송해 장비에 pcap을 남기지 않는다. 지점당 100 MB, 최대 300초, 패킷당 256바이트로 제한한다.
- Edge 캡처 세션은 비어 있는 1~5번만 사용하고, 어플라이언스가 만든 세션만 지운다. 비정상 종료로 남은 세션은 다음 시작 때 지운다.
- 명령 입력창은 없으며 정해진 명령만 실행한다. 로그인, 캡처, 시험, 설정 변경은 실행 이력에 남는다.

## 5. 결과를 볼 때 알아 둘 것

- NAT와 LB를 지나면 주소가 바뀌므로 앞뒤 패킷을 자동으로 잇지 않는다. 통신 진단이 구간별 필터를 따로 만든다.
- 장비마다 시계가 다르므로 지점 사이의 지연은 계산하지 않는다.
- 이중 uplink나 ECMP에서는 패킷이 다른 uplink로 지날 수 있어 한쪽 uplink의 누락은 장애가 아닐 수 있다.
- uplink 캡처는 관리 SSH 트래픽을 제외한다.
- NSX 내장 LB는 API와 Edge CLI에 SSL 세션 수가 따로 나오지 않는다.

## 6. 제한 사항

| 항목 | 내용 |
|---|---|
| NSX 9.x Edge 인터페이스 캡처 | 실행을 막아 두었다. 9.1.1 Edge에서 tcpdump가 비정상 종료하는 것이 확인되었다 |
| Bare Metal Edge | 4.2.3 장비에서 수집한 출력으로 조회 해석만 확인했다. 실시간 조회와 인터페이스 캡처는 시험 적용에서 확인한다 |
| 9.x, L2 Bridge, IPv6, Antrea, VPC · Project, Federation | 검증하지 않음 |
| Avi Load Balancer | 포함하지 않음 |
| 규모 | Edge 2대, 호스트 2대 환경에서 검증. 대규모 환경은 시험 적용 후 사용 |
| 지원 | 제조사 정식 제품이 아니다. 고객 보안 검토와 승인 후 사용한다 |

## 7. 운영

| 작업 | 방법 |
|---|---|
| 서비스 상태 | `systemctl status nsx-troubleshooter` |
| 로그 | `journalctl -u nsx-troubleshooter` |
| 인증서 교체 | `/var/lib/nsx-troubleshooter/tls.crt`, `tls.key` 교체 후 서비스 재시작 |
| 백업 | `/var/lib/nsx-troubleshooter` 전체. `secret.key`가 있어야 저장된 암호를 읽을 수 있으므로 백업도 비밀로 취급한다 |
| 암호 분실 | ntsadmin으로 로그인 후 `sudo -u nts NT_DATA=/var/lib/nsx-troubleshooter /opt/nsx-troubleshooter/venv/bin/python /opt/nsx-troubleshooter/app/server.py adduser admin admin` 실행, 새 암호 입력 |
| 캡처 보관 | 최근 200건 또는 8 GB를 넘으면 오래된 것부터 삭제 |
| 업그레이드 | `nsx-troubleshooter-<버전>-upgrade.tgz`를 ntsadmin 계정으로 올린 뒤 `tar xzf`로 풀고 `sudo bash nsx-troubleshooter-<버전>/deploy/upgrade.sh` 실행. 시작에 실패하면 이전 버전으로 되돌린다 |
| 사용 종료 | VM 삭제, NSX · Edge · ESX에서 사용한 계정 암호 변경, SSH 비활성화 |
