# 변경 이력

## 1.6.1 (2026-12-04)
품질 점검(화면 값과 장비 원래 값 대조, 작성 의도를 모르는 검토자 4명의 전수 점검)에서 찾은 수치 · 판정 · 해석 오류 수정.

- Health Check › NSX Manager: CPU 사용률처럼 표시하던 Load average를 vCPU당 Load average(5분)로 바꾸고 기준을 200%로 변경. 값 옆에 Load와 vCPU 수 표시. 메모리 · 디스크 기준을 NSX 자체 알람 정의와 같게 변경(메모리 90 · 95%, 디스크 80 · 90%), tmpfs 제외. Manager 노드 크기 불일치 점검 추가. 노드 하나만 끌어 놓으면 그 노드만 점검
- Health Check › Edge: DPDK 코어가 실시간 읽기와 겹치면 Not checked가 되던 문제, NUMA를 읽지 못해도 Pass로 표시하던 문제, Standby Edge의 BGP · LB 줄이 말없이 빠지던 문제 수정. NSX 스위치에 연결된 물리 포트의 링크 점검 추가. 관리자가 끈 가상 서버를 장애로 표시하지 않음
- Health Check › 호스트: 업링크가 아닌 NIC의 링크 Down을 Critical로 표시하던 문제 수정. SSH가 없는 호스트에서 요청한 점검이 말없이 빠지던 문제 수정
- Health Check › vCenter: 인벤토리 동기화 때 읽은 값에 동기화 시각 표시, 30분이 지났으면 Not checked
- Health Check 결과 메시지에 대상 이름(서비스 그룹, 데이터스토어, 알람 종류) 표시. 확인(Acknowledged)만 한 알람도 열린 알람에 포함
- State Compare: Not compared에 이유 표시, 사라졌거나 읽지 못한 항목은 Warning. 이름이 After: After:로 겹치던 문제 수정(원래 이름 · after 시각). 결과 시각을 브라우저 시간대로 표시. HA가 바뀌었다 돌아온 것, 2시간 미만 가동 중 재시작한 BGP 세션 감지. Controller 재분배는 Info, 연결이 하나도 없을 때만 Critical. VDS Uplinks 순서 차이 무시. 호스트 기본 경로 삭제는 Critical, TEP(vxlan) 경로도 비교
- 실시간 값: vCenter 값(20초 단위)을 같은 값으로 반복 기록하지 않음. 기록 시각을 값을 읽은 시점 기준으로 변경. 기록 값 Excel의 Summary를 실제로 읽은 값으로 계산
- Timed Collection: 같은 시간 칸에 두 값이 겹쳐 한 줄이 비던 문제, 개체 이름에 full · error · miss가 들어 있으면 드롭으로 잘못 분류하던 문제, IPv6 · 지원하지 않는 프로토콜 드롭을 경고로 표시하던 문제, half-open 1건을 스캔으로 판정하던 문제 수정. 지표별 기준(Ready 5 · 10%, DPDK 70 · 90% 등). 알림 규칙 이름을 실시간 값과 통일
- Path Diagnosis: VIP에 없는 포트를 물으면 NSX에 없는 주소로 판정하던 문제, 안에서 밖으로 가는 경로의 T0 · T1 순서가 뒤바뀌던 문제 수정. 포트 범위 지원. GFW 세션을 프로토콜과 포트까지 맞춰 셈
- DFW 세션: 룰 ID를 다른 숫자로 읽던 문제와 ICMP · IPv6 세션이 빠지던 문제 수정. NSX를 여러 대 등록했을 때 룰 이름 캐시가 섞이던 문제 수정
- Packet Capture 비교: 한 흐름이 통째로 막혀도 손실 없음으로 표시하던 문제, DFW가 모두 막을 때 필터를 확인하라고 안내하던 문제, 재전송 SYN을 1개로 세던 문제 수정. vmnic의 Geneve 안쪽 패킷도 비교. 캡처 자체 손실이 있는 지점 표시
- Changes & Alarms: vCenter 알람이 Green · Gray로 돌아온 것을 Warning으로 표시하던 문제, 해결된 NSX 알람을 처음 보고된 시각에 놓던 문제 수정. 이벤트 종류 분류 개선. NSX 변경이 1,000건을 넘으면 안내
- 그 밖: Edge NUMA에서 Service 코어를 DPDK 코어로 세던 문제, VM Co-stop · Swap wait · Limit을 vCPU 합계로 판정하던 문제(vCPU당으로 변경), Edge 경로 종류(t0s, t1s 등) 표시, Edge 미사용 포트를 Down 대신 Not in use로, VM 네트워크에 포트그룹 ID 대신 이름, 동시에 생긴 알림 기록이 섞일 수 있던 문제 수정

## 1.6.0 (2026-12-04)
- Device Commands(Diagnose): Edge root(edge-appctl의 dpd, nsxa, rcpm)와 ESX root(sched-stats, memstats, vsish, net-stats, vsipioctl, localcli, nsxdp-cli, vmkping) 조회 명령 69개를 증상별로 묶어 설명과 함께 제공. NIC, VM별 DFW 필터, TEP, 상대 TEP, 포트 번호를 장비에서 읽어 채움. JSON 출력은 표로 표시. 직접 입력한 명령은 허용한 프로그램의 읽기 동작만 실행(clear, reset, set, start, stop, 셸 기호 차단). 명령 이름과 출력은 NSX 4.2.3 Edge VM, ESX 8.0.3에서 실측
- Terminal(Diagnose): NSX Manager(노드별), Edge(admin, root), ESX(root) SSH 터미널을 브라우저에서 사용. 기본 꺼짐, Settings에서 켜면 관리자만 사용. 입력한 줄은 감사 로그, 세션 전체는 파일로 보관(감사 로그 보관 기간 동안), 입력이 없으면 설정한 시간(기본 15분) 뒤, 최대 4시간 뒤 종료. Running Tasks에서 확인하고 중지
- NUMA moves over time(호스트 NUMA 탭): 1분, 5분, 10분 동안 10초 간격으로 VM별 NUMA 노드 이동 횟수를 읽어 그래프와 표, 판정(First candidate, Second candidate, Watch, CPU load is the cause)과 Numa.LocalityWeightActionAffinity 현재값 표시
- 실시간 값의 기록 시각을 읽기 간격의 정각 격자(5초면 :00, :05, :10)로 맞춤. 1.5.x는 읽기를 마친 시각을 기록해 3초, 7초처럼 간격이 들쭉날쭉했음. 초당 값은 실제로 읽은 시각 차이로 계산. Edge DPDK 코어 값은 10초마다 새로 읽은 회차에만 기록(같은 값을 반복해 기록하지 않음)
- 차트 View 메뉴: 툴팁과 그리는 선을 구역으로 나누고 항목마다 설명 표시. 선이 8개를 넘을 때만 그리는 선 선택, 숨긴 선이 있을 때만 다시 보이기 표시
- NUMA 탭의 업링크와 Edge 포트 NUMA 노드: Unknown 대신 이유 표시(노드가 1개인 호스트, 장비가 알려 주지 않음)
- 호스트 탭 통일: NSX 준비 여부와 ESX root 로그인 여부와 관계없이 모든 호스트가 같은 탭을 표시. NSX가 준비되지 않은 호스트는 NSX 전용 탭 5개만 빠지고 이유 표시, 로그인이 필요한 탭은 탭 안에 로그인 버튼
- NSX Manager 노드 IP를 인벤토리에 저장(노드별 터미널 접속)
- 화면 점검(작성 의도를 모르는 검토자의 전 화면 점검) 반영: 기록하지 않을 때 View history는 View earlier recordings로 표시, Recorded Values의 범위가 현재 시각을 넘지 않고 직접 지정 범위 표시, 차트가 없으면 Export와 Remove all charts 비활성, 중복 Image 링크 삭제, 장비 응답보다 짧은 읽기 간격 비활성, 선이 하나인 차트의 View 메뉴 정리, 즐겨찾기가 비었을 때 More 메뉴 안내, Health Check 마지막 실행 시각 표시와 빈 2단계 안내, Changes 칩 묶음 구분과 0건 칩 비활성, Device Commands 입력칸 안내와 보기 전환 단추, Timed Collection 종료 시각을 시작 후 기간으로 표시, 실행 중인 작업이 없을 때 Stop all activity 안내, Boards 저장 메뉴 정리, Live Logs 시작 전 Pause 비활성, Follow stream 설명 · 잘림 · 암호화 안내, 측정 지점이 하나면 Point 선택칸 숨김, ESX Live 로그인 필요 행 버튼 통일, 용어 통일(Recorded values, Favorites)
- Changes & Alarms: 화면 설명, 심각도 열과 종류 이름(작업 · 설정 변경, 시스템 이벤트, 알람, VitalOne 작업) 분리, 읽는 동안 vCenter 이벤트 건수 표시와 Stop reading, 3일과 7일 범위에 소요 시간 안내
- 창 공통: 내용을 바꿔도 닫기(×) 버튼이 사라지지 않음(TCP Stream, Validate connection 등에서 로딩 표시가 남고 ×가 사라지던 문제), 장비를 부르지 않는 작업에는 장비 호출 목록을 표시하지 않음
- 문서: 설치 · 구성 가이드의 버전 표기를 VERSION 값으로 자동 채움(1.5.1 가이드에 1.5.0이 남아 있던 문제), 설정 표 갱신

## 1.5.1 (2026-12-03)
- 크기별 인벤토리 한도(호스트, VM, Edge, Tier-1 게이트웨이, 세그먼트, 가상 서버)를 등록한 모든 NSX의 합계로 판정. 1.5.0은 NSX마다 따로 판정해 NSX를 여러 대 등록하면 크기보다 큰 환경을 받아들일 수 있었음. vCenter 한도는 등록한 전체 vCenter 수
- Administration › Sync Inventory의 사용량과 한도 초과 표시를 모든 NSX 합계로 표시. Administration › Settings의 크기 표에 NSX Manager 행 추가
- 문서: 크기 선택 표 아래에 NSX Manager 수 기준(NSX 인스턴스, 클러스터는 VIP 1대)과 합계 기준 설명 추가. 점검표 크기 시트에도 같은 설명

## 1.5.0 (2026-12-03)
- NSX Manager 여러 대 등록: 크기별 한도(Tiny 1, Small 2, Medium 4, Large 8). 관리 › 통합 › Add › NSX로 추가하고, 추가한 NSX만 바로 동기화. 인벤토리 트리는 NSX마다 루트를 따로 표시하고, Health Check, Changes & Alarms, Timed Collection, State Compare, 알림은 NSX마다 실행한 결과를 합쳐 표시. Path Diagnosis, Find Connections, Traceflow는 Source IP가 속한 NSX를 자동 선택. 첫 NSX의 개체 ID는 그대로라 기존 즐겨찾기, 기록, 알림 규칙 유지
- vCenter와 NSX 연결 관계: NSX의 Compute Manager 목록을 주소, IP, Certificate Thumbprint으로 맞춰 통합 화면의 Linked vCenters, Linked NSX 열과 트리의 vCenter 루트에 표시. NSX에만 등록된 vCenter(not registered here), 두 NSX에 등록된 vCenter(also in), 연결 없는 vCenter(Not linked to NSX) 구분
- 그래프 보기 설정(View ▾): 툴팁에 모든 선 또는 가까운 선만 표시, 상위 8개 또는 모든 선, 전체 켜기 · 끄기. 범례 선택으로 선 끄고 켜기, 두 번 선택하면 그 선만 표시, 마우스를 올리면 강조. 선 색을 개체마다 고정
- 기록 내보내기: 공통 시간 간격에 맞춘 정렬 형식(기본)과 원본 형식 선택. Excel에 Sampling 시트(열별 읽기 간격, 값 수) 추가. 개체마다 읽는 간격이 달라 생기던 빈칸 감소
- 인벤토리 트리 접기 · 펼치기: 트리가 있는 모든 화면에서 트리 가장자리의 탭으로 접고 펼치며 상태를 기억. Favorites의 객체 추가 버튼도 같은 탭으로 통일
- 메뉴 6개 그룹 개편(Home, Objects, Live & Collect, Diagnose, Collected Data, Administration), 화면마다 용도 한 줄과 Refresh, Overview 홈, Find Connections, 모든 표에 CSV · Excel 다운로드
- Running Tasks: 실시간 읽기, 기록, 수집, 캡처는 중지할 때까지 계속되며 선택 중지 · 전체 중지, 연결 수 표시. 어플라이언스를 다시 시작해도 수집과 기록이 이어짐
- Running Tasks의 Open connections: 세션마다 그 세션을 쓰는 작업과 닫히는 시점(남은 초)을 표시하고, 사용하지 않는 세션을 바로 닫는 Close unused now 추가. NSX를 여러 대 등록한 경우에도 모든 NSX의 연결을 표시하고 잔여 확인
- Alerts: Email, Syslog, Webhook 전송. Webhook은 형식 선택, 인증 헤더, HMAC 서명, 재시도, 시험 수신
- Timed Collection: 개체별 메트릭, Findings 시트를 맨 앞에 둔 Excel, 실제 날짜 · 시간 형식
- Edge: DPDK 코어와 Service 코어 명칭 통일, NSX의 deployment_type으로 Edge VM과 Bare Metal 구분
- Packet Capture: 트리에서 Capture points로 끌어 놓기. Edge나 호스트는 물리 포트, 게이트웨이는 인터페이스를 추가하고 12개를 넘으면 이유 표시
- 패킷 필터에 Challenge ACK 추가, Packet Analyzer에서 패킷이 없는 지점도 목록에 표시, 캡처 지점 12개 초과 시 거부와 안내
- 시연 전 전수 점검 반영: Changes & Alarms가 긴 기간에도 vCenter 이벤트를 빠짐없이 읽음(vCenter Event History Collector), 한국어 화면의 진단 결과 번역과 줄마다 로그인 버튼 하나, Edge CLI에서 장비 이름을 입력해도 명령 유지, 캡처 지점이 없을 때 이유와 다음 할 일, 화면 아래쪽 메뉴가 위로 열림, Audit Log 전체 표시와 동작 이름 정리, 같은 메뉴를 다시 선택하면 목록으로 이동, Object Browser에 끌어 놓으면 해당 개체 열기, Packet Analyzer 빠른 필터 전환 방식과 16진수 줄 표시, Traceflow · Path Diagnosis 입력 확인, 즐겨찾기 범위에서 전체 인벤토리 검색, 화면 고정 메뉴 이름(Pinned pages), 자체 서명 인증서 이름을 VitalOne으로 변경
- 이름과 시각 표기 정리(LB와 포트 이름에 소속 Edge, 기록 머리에 기간과 삭제 예정일), 한국어 화면 전수 점검 반영

## 1.4.0 (2026-12-02)
- VM 화면: Configuration(게스트 OS, VMware Tools, 예약 · 제한 · 공유, Latency Sensitivity, Hot Add, 스냅샷, 스케줄링 · NUMA 고급 설정), Performance(vCenter 최근 5분 지표와 판정, vCenter가 없으면 호스트 esxtop 1회 조회), NUMA, vNIC와 DFW(룰 수 · 연결 수), Events(최근 7일), vmware.log 탭 추가. 판정마다 원인과 조치 안내
- NUMA: 원인별 분당 이동(지역성 · 부하), Wide VM, 노드별 vCPU:코어 비율, 하이퍼스레딩, 전원 정책, SNC/NPS, 노드별 메모리 균형, 노드 간 지연, VM의 NUMA · CPU 고정 설정, Edge VM과 업링크의 노드 불일치 판정
- 패킷 필터 238개(103개 추가): vSphere · NSX 인프라 포트, Kubernetes, IPv6, 관리 · 감시, TLS 경고 종류, DNS 잘림 · 거부, NTP Stratum 16, Kerberos 시각 차이, RADIUS 거부, SMB · NFS · iSCSI · DB 오류, HTTP 401 · 403 · 429, HTTP/2 · gRPC 오류 등. 어플라이언스 tshark 4.2에서 문법 확인
- 끌어다 놓기: Health Check에 NSX Manager를 놓으면 NSX 점검을 켜고, Datastore는 vCenter 점검을 켬. 포트 · VM은 소속 Edge · 호스트를 추가하고 결과를 안내. 놓는 자리 4곳 x 객체 종류 전체 시험
- 장비 로그인: 화면에서 입력한 Edge · 호스트 root 로그인을 암호화해 30일 보관(재시작 뒤에도 유지). 관리 › 통합 › Credentials의 Logins entered on screens에서 확인 · 일괄 삭제(Forget all)
- 브라우저 뒤로 가기 · 앞으로 가기로 이전 화면 이동. 다른 화면으로 넘어가던 상세 보기, Traceflow, 호스트 NUMA를 지금 화면 위 창에서 열고 창마다 Refresh 제공
- 경로 진단: 맨 위에 요약(Problems found, Warnings, No problem found in what was checked)과 구간별 결과. ESX root 로그인 뒤 진단을 다시 실행
- NUMA 노드가 1개인 호스트도 판정, 같은 로그인 버튼이 두 번 나오던 문제와 Edge 상태 이유 표시 수정
- 목록 기본 표시, 장비 호출 진행 표시, 지점별 캡처 필터, 지우기 메뉴, 빈 캡처 처리(1.3.0 이후 반영분 포함)

## 1.3.0 (2026-12-01)
- 화면 언어: 영어(기본)와 한국어 전환. 용어를 제품 용어로 정리, 로그인 화면 변경
- 대규모 환경: Edge 1,000대까지 지원하도록 Form factor 변경. 모든 화면에서 장비를 검색, 클러스터 필터, 쪽 나눔 표로 선택. 개체 트리는 클러스터별로 접기
- Edge Cores: NSX Manager 값으로 사용률을 정렬하고, 선택한 Edge(최대 4대)만 실시간 접속
- Health Check와 대시보드: 대규모 환경에서는 NSX와 vCenter API만 조회하고, 장비 점검은 선택한 범위만 실행
- Collection status: 열어도 장비에 로그인하지 않으며 선택한 장비만 확인
- 실시간 화면에 기록 도구(저장, CSV와 JSON 내보내기, 기록 조회, 삭제) 추가
- 자동 완성: Edge 명령 637개와 UUID, Wireshark 표시 필터(필드, 연산자, 캡처에 있는 값, 문법 검사), 캡처 필터

## 1.2.1 (2026-12-01)
- 장비 자격 증명을 저장하면 인벤토리를 바로 동기화. 저장한 뒤에도 호스트가 "ESX 계정이 등록되지 않았습니다"로 표시되던 문제 수정
- vSphere Client에서 배포할 때 디스크 크기가 20 GB로 표시되고 진행률이 실제보다 느리게 올라가던 문제, 고급 구성 경고가 표시되던 문제 수정

## 1.2.0 (2026-12-01)
- Sync Inventory: 처음 연결할 때 한 번 가져오고, 그 뒤에는 누를 때만 업데이트. 끝나면 모든 연결을 끊음. NSX 또는 vCenter 하나만 동기화 가능, 이력과 달라진 것 표시. 자동 갱신 제거
- Form factor(Tiny, Small, Medium, Large)와 크기별 한도
- 성능 분석: 시간대를 지정해 저장된 값을 그래프로 표시, 여러 대상 비교, CSV · JSON · 이미지 내보내기, 기간 지정 삭제
- 기록 보관함: 실시간 값, esxtop, Edge 코어, 점검과 진단 결과를 저장하고 다시 보기, CSV

## 1.1.0 (2026-11-30)
- 제품 이름을 VitalOne로 변경
- 패킷 분석: 표시 필터, 프로토콜 해석, 16진수, 스트림 따라가기, 대화 · 프로토콜 · 전문가 정보 · 시간별 통계, 여러 지점 합쳐 보기, pcap 열기(tshark 사용)
- 설정: 로그인 유지, 암호 길이, 잠금, 캡처 보관, 로그인 문구, 인증서 교체, 지원용 묶음
- 평상시 장비 호출 0: 누를 때만 접속하고, 쓰지 않는 연결은 자동으로 끊음
- 변경과 알람, 상태 비교, 라이브 보드(임계값 알림), 실시간 로그, 세그먼트 · 가상 서버 · Pool · NAT 목록 추가
- T1, 세그먼트, LB가 많아도 Edge당 명령 6개로 목록을 읽음
- 화면 전체를 새로 구성: 대시보드, 위쪽 탭과 묶음 메뉴, 전체 검색, 화면마다 사용법
- 관리 › 통합: 계정 추가, 연결 검증, Certificate Thumbprint 확인, 수집 시작과 중지. NSX Manager와 vCenter(여러 대)만 등록하면 Edge, 호스트, VM을 자동으로 찾음
- Edge는 직접 CLI로 읽고, 로그인할 수 없으면 NSX Manager 경유 CLI로 읽음. 장비 암호는 실행할 때 입력 가능(저장하지 않음)
- 전체 목록(열별 거르기, CSV), 자동 완성 검색, Edge 코어(DPDK 코어와 서비스 코어, 프로세스 구분), Edge 명령(get만) 추가
- 메뉴, 목록 칸, 표의 열 폭을 끌어서 조절
- 사용자 삭제, 사용 중지, 암호 초기화, 첫 로그인 암호 변경
- 호스트가 16대를 넘으면 필요한 호스트만 접속, 보이는 줄만 그려 수천 개 목록 처리
- 통신 진단에서 one-arm LB와 외부 방향의 Tier-0이 빠지던 문제, 꺼진 VIP를 장애로 판정하던 문제 수정

## 1.0.2 (2026-11-30)
- 캡처 결과 표의 패킷, TCP 분석, pcap 버튼이 화면 오른쪽 밖에 있던 문제 수정
- 현황 점검에서 주의가 있는 항목도 점검 완료 목록에 정상으로 표시되던 문구를 완료로 수정
- VM, Edge, 호스트 이름으로 찾으면 그 아래 인터페이스가 목록에서 사라지던 문제 수정
- Edge 서비스 코어가 조회 명령 자체의 부하로 100%로 표시되던 문제 수정, 설명서의 부하 수치를 다시 측정한 값으로 수정
- 화면 순서대로 설명한 사용 설명서 추가

## 1.0.1 (2026-11-30)
- T0가 없는 Edge의 Routing Down, Concat Path Down을 장애로 표시하던 판정 수정
- 장비별 암호 등록 추가(host, edge, edgeroot)
- 경로 비교의 지점 이름이 화면 밖으로 넘치던 문제 수정
- 화면에 버전 표시, 설치된 어플라이언스를 올리는 업그레이드 묶음 추가

## 1.0.0 (2026-11-30)
- 첫 판: 현황 점검, 통신 진단, 대상 조회, ESX 실시간(esxtop), 세션 검색, 패킷 캡처, 시험 도구, 증상별 안내
- 캡처와 분석 방식은 nsx-collect-toolkit v6.3을 바탕으로 함
