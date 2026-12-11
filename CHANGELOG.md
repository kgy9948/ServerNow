# 변경 내역

## 1.2.2 — 2026-12-11
- 설정 › 정보에 버그 리포트 버튼: 개인정보(사용자 이름 · 경로 · 이메일 · 토큰)를 가린 로그 ZIP 을 만들고, 기기 · 조건 · 오류 · 시각 · 원인 요약이 채워진 메일 창을 엽니다 (요약 복사도 가능)
- 이메일 · X · 후원 버튼 추가 (후원은 웹사이트의 후원 안내로 연결)
- 버그 리포트에 Windows '이 장치로 듣기'가 켜진 마이크 감지 포함 (방송 · 녹화에서 목소리가 울리는 원인)

## 1.2.1 — 2026-12-09
- ServerNow 웹: 오류 문구를 브라우저 언어(한국어 · 영어)로 보여 줌 (예: 'Already exists' → '이미 있습니다', 틀린 로그인 · 잠김 안내)
- ServerNow 웹: 선택 상자를 앱 색에 맞추고 크기를 키움

## 1.2.0 — 2026-12-09
- ServerNow: **웹 (브라우저)** — 다른 기기의 브라우저에서 접속. 사용자는 탐색기처럼 파일 보기 · 올리기(끌어 놓기) · 받기 · 여러 개를 ZIP 으로 받기 · 미리 보기(사진 · 영상 · 음악 · 글) · 이름 바꾸기 · 지우기. 관리자 비밀번호로 들어가면 서버 켜기/끄기 · 사용자와 폴더 · 접속 끊기 · 활동 · 포트 · 보안 · 트래픽 제한까지 웹에서 모두 관리. HTTPS 선택, 다크 · 라이트 · 자동 (CLI: servernow set web on, set admin-password …)
- ServerNow: **트래픽 · 리소스 제한** — 제한 없음 · 균형 · 절약 · 직접 설정. 내려받기 · 올리기 속도(전체 · 연결 하나당 · 사용자 한 명당), 동시 연결 수(전체 · 사용자당), CPU 우선순위, 효율 모드. 사용자마다 따로 정할 수도 있음
- 설치 프로그램: 다른 폴더에 모든 사용자용으로 설치한 뒤 제거하면 빈 폴더가 남던 문제 고침

## 1.1.0 — 2026-12-09
- ServerNow: 로그온할 때 자동 실행을 조용히(서비스처럼, UAC 창 없음) / UAC 창으로 확인 중에서 고름 (CLI: servernow autostart quiet|uac|off)
- ServerNow: 설정 › 'ClientNow 연결 (NowLink)' — 이 PC 의 ClientNow 에 버튼 한 번으로 연결, 파일로 저장, 끊기
- ClientNow: 여러 서버에 동시에 연결 (탭), 두 창(커맨더) / 한 창(탐색기) 보기
- ClientNow: 사이트 › '가져오기…' · '이 PC 의 ServerNow 연결', 다른 프로그램이 바꾼 사이트 목록 다시 읽기

## 1.0.0 — 2026-12-09
처음 공개 (ServerNow · ClientNow).

### ServerNow
- SFTP(v3 + posix-rename · statvfs · fsync · limits · expand-path) · SCP(옛 -t/-f 방식) · FTP/FTPS · WebDAV · ClientNow 서버
- SSH: mlkem768x25519-sha256 · curve25519 · DH group16/14, strict-kex, AES-CTR, HMAC-SHA2-256/512, rsa-sha2-512/256 호스트 키
- SFTP 공개 키 로그인 (Ed25519 · ECDSA · RSA-SHA2, 사용자마다 authorized_keys), `user key <이름> list|add|del`
- 사용자 · 보이는 폴더 · 권한, 접속 중인 기기, 활동 기록, 무차별 대입 차단, LAN 만 허용
- Windows 공유(SMB) 만들기 · 끝내기, 공용 네트워크 알림
- 알림 영역 · 로그온 자동 실행 · 방화벽 규칙, 네트워크에서 찾기
- NowLink: LauncherNow '앱 연결' 로 이 PC 의 ClientNow 와 비밀번호 없이 짝짓기 (127.0.0.1 에서만)
- CLI: serve · status · user · mount · set · smb · autostart(on · off · status) · nowlink · fingerprint · log · selftest

### ClientNow
- 두 창 파일 관리 · 끌어다 놓기 · 전송 대기열 (동시 전송 · 이어받기 · 다시 연결)
- SFTP · FTP · FTPS · WebDAV · SMB · ClientNow 고속 연결(큰 파일 병렬 조각 전송)
- 서버 키 · 인증서 기억 · 바뀌면 경고, 사이트 저장, 네트워크에서 찾기
- SFTP 공개 키 로그인: ssh-agent · ~/.ssh 기본 키 · 키 파일(OpenSSH · PEM · PKCS#8), 서명 전에 서버에 먼저 물어봄. CLI `--key FILE`
- CLI: ls · get · put · rm · mkdir · mv · sites(add · del · import · has-local) · discover · trust

## English
1.0.0 — first release of ServerNow (SFTP/SCP/FTP/FTPS/WebDAV/SMB/ClientNow file server) and ClientNow (dual-pane transfer client with a fast parallel link to ServerNow).
