# 변경 내역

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
