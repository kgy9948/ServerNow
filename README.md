# ServerNow · ClientNow

**ServerNow — 이 PC 의 폴더를 SFTP · SCP · FTP(S) · WebDAV · SMB 로 같은 네트워크(또는 인터넷)에 내주는 파일 서버.**
**ClientNow — WinSCP · FileZilla 같은 두 창 파일 전송 + ServerNow 와 쓰는 전용 고속 연결.**

**[🌐 ServerNow](https://kgy9948.github.io/ServerNow/)** · **[🌐 ClientNow](https://kgy9948.github.io/ServerNow/client/)** · [다운로드 · Download](../../releases/latest)

## ServerNow 기능
- 한 사용자 목록으로 SFTP · SCP · FTP / FTPS · WebDAV(HTTP · HTTPS) · ClientNow 에 접속. 사용자마다 보이는 폴더 · 읽기 전용 / 읽기 · 쓰기를 정함 (폴더 밖으로는 못 나감)
- SSH 를 직접 구현: 양자 내성 키 교환 **mlkem768x25519-sha256** (OpenSSH 10 기본), curve25519, DH group16/14, strict-kex(Terrapin 대응), AES-CTR + HMAC-SHA2, 8 GB 마다 키 다시 교환
- FTP: AUTH TLS(명시적), MLSD/MLST, EPSV/PASV(포트 범위 지정), REST 이어받기, MFMT, 상대 주소로만 PORT 허용
- WebDAV: Windows 탐색기 · macOS Finder · 휴대폰 파일 앱 · rclone 에서 드라이브처럼. Range 이어받기, 큰 파일 그대로 스트리밍
- Windows 공유(SMB): 공유 폴더 만들기 · 끝내기, '모든 사람' 또는 '나만', 공용 네트워크면 알려 주고 개인 네트워크로 바꾸기
- 보안: 기본은 같은 네트워크(LAN · VPN)에서만, 비밀번호는 PBKDF2-SHA256, 10분에 8번 틀리면 15분 차단, 호스트 키 · 인증서는 DPAPI 로 보호
- 접속 중인 기기 · 주고받은 양 · 끊기, 활동 기록(로그인 · 올림 · 받음 · 지움 · 차단), 알림 영역에서 계속 실행, 로그온할 때 자동 실행
- 로그온할 때 자동 실행: 조용히(서비스처럼, UAC 창 없음) / UAC 창으로 확인 (`servernow autostart quiet|uac|off`)
- 설정 › ClientNow 연결 (NowLink): 이 PC 의 ClientNow 에 버튼 한 번으로 연결 · 파일로 저장 · 끊기
- 같은 네트워크의 ClientNow 가 자동으로 찾음 (UDP 7981)
- **웹 (브라우저)**: 사용자는 탐색기처럼 파일 보기 · 올리기 · 받기 · ZIP · 미리 보기, 관리자는 서버 · 사용자 · 접속 · 활동 · 설정 · 트래픽 제한을 웹에서 모두 관리 (HTTPS 선택)
- **트래픽 · 리소스 제한**: 제한 없음 · 균형 · 절약 · 직접 설정 — 속도(전체 · 연결당 · 사용자당), 동시 연결 수, CPU 우선순위, 효율 모드, 사용자별 따로
- SFTP 공개 키 로그인: 사용자마다 authorized_keys 형식의 키 등록 (Ed25519 · ECDSA · RSA-SHA2). ClientNow 는 ssh-agent · ~/.ssh 기본 키 · 키 파일(OpenSSH · PEM · PKCS#8)을 먼저 써 보고 안 되면 비밀번호
- NowLink: LauncherNow 의 '앱 연결' 한 번으로 이 PC 의 ClientNow 에 비밀번호 없이 등록 (토큰은 이 PC(127.0.0.1)에서만 통함)

## ClientNow 기능
- 내 PC ↔ 서버 두 창, 끌어다 놓기(탐색기에서도), 폴더 통째로, 전송 대기열(동시 전송 · 취소 · 다시 시도 · 남은 시간)
- SFTP · FTP · FTPS(명시적 · 암묵적) · WebDAV(HTTP · HTTPS) · SMB(\\\\서버\\공유) · **ClientNow 고속 연결**
- ClientNow 연결: TLS 위 전용 프로토콜, 64 MB 넘는 파일은 연결 여러 개로 조각내 동시에 (임시 이름으로 받고 끝나면 바꿈)
- 이어받기 · 이어 올리기, 같은 이름이면 묻기 · 덮어쓰기 · 이어서 · 건너뛰기 · 더 새 것만 · 새 이름으로 ("모두 적용")
- 처음 보는 서버 키 · 인증서는 지문을 보여 주고 기억, 바뀌면 경고 (known_hosts 와 같은 방식)
- 여러 서버에 동시에 연결(탭마다 폴더 · 전송 대기열), 두 창(커맨더) / 한 창(탐색기) 보기
- 사이트 › 가져오기 · 이 PC 의 ServerNow 연결 (NowLink)
- 사이트 저장(비밀번호는 Windows 계정으로 암호화), 네트워크에서 ServerNow 찾기
- 심플 다크 / 라이트 외 추가 테마, 한국어 / English

## 속도 (같은 PC 안에서 잰 값 · 300 MB 1개 + 작은 파일 33개)
| ClientNow → ServerNow | 올리기 | 받기 |
|---|---|---|
| FTP (암호화 없음) | 1.15 GB/s | 1.15 GB/s |
| ClientNow (TLS, 조각 4개) | 380 MB/s | 570 MB/s |
| FTPS | 580 MB/s | 570 MB/s |
| WebDAV (HTTP) | 380 MB/s | 230 ~ 740 MB/s |
| SFTP | 280 MB/s | 290 MB/s |

같은 PC 안(루프백)에서 잰 값이라 CPU · 디스크에 따라 꽤 달라집니다. 실제 네트워크에서는 대개 회선 속도(1 GbE ≈ 110 MB/s)가 한계입니다. ClientNow 연결은 큰 파일을 연결 여러 개로 나눠 암호화 부담을 여러 코어에 나누므로, 빠른 회선(2.5 · 10 GbE)이나 지연이 큰 회선에서 하나짜리 암호화 연결보다 유리합니다.

## CLI
```
ServerNow serve                                  # 설정대로 서버를 켜고 이 창에서 실행
ServerNow user add family --path D:\Photos --write
ServerNow mount add family E:\Movies --name Movies
ServerNow set sftp-port 2222 · ServerNow set dav on · ServerNow set lan-only off
ServerNow smb add Photos D:\Photos --write        # Windows 공유 (관리자)
ServerNow status · fingerprint · log -n 50 · autostart on
ServerNow nowlink pair --json                    # 이 PC 의 ClientNow 를 비밀번호 없이 (LauncherNow '앱 연결' 이 씀)

ClientNow ls sftp://me@nas.local/Photos
ClientNow get now://192.168.0.10 /Work/render.mov --to D:\Down
ClientNow put STUDIO-PC D:\Projects --to /Work --resume     # 저장한 사이트 이름도 됨
ClientNow sites add NAS "\\nas\media" · ClientNow discover · ClientNow trust list
ClientNow sites import nowlink.json · ClientNow sites has-local
공통: --json  -q  -y
```

## 앱 성격
| 항목 | ServerNow | ClientNow |
|---|---|---|
| 관리자 권한 | O | X |
| 자동 실행 | O (로그온할 때 알림 영역) | X |
| LauncherNow 실행 버튼 | O | O |
| LauncherNow 관리 · 업데이트 | O · O | O · O |
| 앱 자체 자동 업데이트 | O | O |
| 추가 테마 · 클로드 에디션 | X · X | O · X |
| CLI | O | O |

## 빌드
.NET SDK 6 이상: `dotnet build -c Release` (`ServerNow\` · `ClientNow\` 각각) → .NET Framework 4.8, 런타임 설치 불필요.
`Shared\` 는 두 앱이 함께 쓰는 SSH · NOW 프로토콜 코드, `src\Kit` 는 NowKit(NAMU.LABS 공용 UI · 업데이트 · CLI)에서 옵니다.

## English
ServerNow is a Windows file server: one user list for SFTP/SCP, FTP/FTPS, WebDAV (HTTP/HTTPS) and the ClientNow protocol, with per-user folders and read-only/read-write access, plus Windows SMB share management. Its SSH stack is written from scratch with post-quantum mlkem768x25519 key exchange and strict-kex. SFTP users can sign in with public keys (Ed25519, ECDSA, RSA-SHA2). It runs in the notification area, can start at logon, logs activity and blocks brute-force attempts.
ClientNow is a dual-pane transfer client (like WinSCP/FileZilla) for SFTP, FTP/FTPS, WebDAV, SMB and a fast TLS link to ServerNow that splits large files across several connections. It resumes transfers, remembers server keys (warns on change), saves sites with DPAPI-encrypted passwords, finds ServerNow on the LAN, signs in to SFTP with ssh-agent or key files, and has a full CLI. Windows 10/11.

MIT License · NAMU.LABS
