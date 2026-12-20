# Round-12 독립 리뷰 처분 (F1–F10, §20)

| ID | 처분 | 근거 |
|---|---|---|
| F1 | fixed | 실패 case에서 baseline htable을 활성화하고 install state를 무효화한 뒤 iOS back-off recovery를 실행한다. 회귀 테스트가 baseline → back-off → CLR → REGISTER 200 순서를 확인한다. |
| F2 | fixed | recovery 뒤 `previous_fingerprint`를 초기화하므로 `--no-group --repeat`의 다음 반복이 mutation을 다시 설치한다. 두 반복의 실제 install 동작을 검증한다. |
| F3 | fixed | baseline 설치 fallback 뒤 `installed_group`을 초기화해 다음 grouped case가 전체 dispatch를 재설치한다. 후속 htable index에 대응하는 branch를 검증한다. |
| F4 | fixed | `core status`는 PyYAML로 들여쓰기된 `hss.use_mongodb_change_stream`을 읽고, HSS 로그의 `Change Streams are Enabled.` / `Change Stream Error` 상태를 출력한다. 렌더된 HSS 설정과 양쪽 로그 상태를 검증한다. |
| F5 | fixed | `core up`은 replica set의 PRIMARY를 기다리고 HSS change-stream 활성 로그를 확인한다. 로그가 없거나 오류이면 HSS를 한 번 재시작하고 재확인하며, 계속 실패하면 명확한 오류를 낸다. 가짜 runner로 대기·재시작·실패 경로를 검증한다. |
| F6 | fixed | registration recovery가 capture뿐 아니라 P-CSCF 로그도 oracle에 전달한다. ESP를 디코드하지 못한 상황에서 log-only authenticated REGISTER와 200으로 복구 성공을 확인한다. |
| F7 | fixed | Detach Request와 S1AP DownlinkNASTransport가 같은 tshark packet block 안에 있을 때만 확인한다. UE-originated detach와 무관한 downlink NAS의 조합은 거짓 양성으로 잡지 않는다. |
| F8 | fixed | HSS CLR 로그만으로 reset 완료를 선언하지 않는다. capture 또는 대상 IMSI의 MME detach 로그를 기다리고, timeout은 `cancel_location_not_delivered`가 된다. recovery에서는 reset 실패 즉시 REGISTER 대기를 생략하고 나머지 case를 중단한다. |
| F9 | fixed | iOS provenance는 `CarrierBundleInfoArray`를 먼저 읽고 비었거나 사용할 수 없으면 `CarrierBundleInfo`로 fallback한다. 순서와 fallback을 테스트한다. |
| F10 | fixed | reboot REGISTER wait에 남은 deadline만 전달한다. case error도 recovery registration을 실행하며, `inconclusive_reasons` 목록에 여러 사유를 누적하고 첫 `inconclusive_reason`은 보존한다. 각 동작을 회귀 테스트한다. |

# Round-11 구현 처분 (§19.1–19.3)

| 항목 | 처분 | 근거 |
|---|---|---|
| §19.1 HSS Cancel Location | fixed | `IMSEPTION_HSS_CHANGE_STREAMS=1`일 때만 Compose override가 MongoDB를 `rs0`로 시작하고 HSS init hook이 `hss.use_mongodb_change_stream: true`를 추가한다. round-12에서는 PRIMARY readiness와 HSS 활성 로그를 `core up`에서 확인한다. CLR reset은 Mongo field를 false → true로 바꾸고, CLR 송신 로그가 아니라 S1AP/NAS Detach 또는 대상 IMSI의 MME detach 로그를 확인한 뒤 false로 되돌린다. |
| §19.2 iOS back-off | fixed | 프로필의 `backoff_markers`로 전체 syslog를 검사한다. 감지된 case는 `inconclusive`로 기록한다. 선택적 iOS reboot는 `idevice_id -l`에서 분리 후 재등장을 확인하고 남은 wait budget 안에서 REGISTER 200을 기다리며, 실패 시 operator prompt를 사용한다. `after_failure`는 baseline → back-off recovery → CLR detach delivery → REGISTER 200 순서다. baseline recovery는 다음 case 전 install state를 무효화한다. |
| §19.3 logs, preflight, provenance | fixed | iOS preflight는 도구, UDID, pairing을 확인하고 full syslog를 `--no-colors`로 저장한다. sanity/all-cases에 iOS 또는 Android 모델 및 빌드 provenance를 저장한다. 초기 iOS attach 대기는 operator prompt 한 번을 제공한다. |

# Round-10 독립 리뷰 처분 (F1-F8, §18)

# Fast downlink switching

- Default `downlink` groups expanded cases by `mutator.modparams`, installs and
  restarts once per group, then selects the active rendered case through the
  `imseption_case` htable. Per-case artifacts remain single-case snippets.
  `downlink --restart-per-case` keeps the prior restart behavior for comparison.
- P-CSCF restarts use `docker restart -t 1`; the configured P-CSCF warmup is
  three seconds, with Cx readiness still polled. The post-registration wait can
  end on UE-leg registered-state traffic after a matching REGISTER 200, or
  after a two-second grace when no such traffic appears. MESSAGE flows retain
  their full wait.
- With no restart between cases, P-CSCF registration and IPsec state may carry
  over between cases. This must be checked on the shared hardware testbed; no
  extra state flushing has been added without evidence that it is needed.
- Kamailio `-c` was not run here because the reviewer prohibits Docker in this
  worktree. In particular, grouped runtime dispatch and status macro expansion
  still need validation against the deployed Kamailio build.

| ID | 처분 | 근거 |
|---|---|---|
| F1 | fixed | forced 401의 `spi-s`로 들어온 UE-leg ESP와 해당 dialog의 P-CSCF 복호화 REGISTER 부재를 주 증거로 분류한다. 실패 카운터 경로는 bytes 증가에 의존하지 않는다. real-kernel 형태의 `failed` 0→3, bytes 0 테스트를 추가했다. |
| F2 | fixed | 카운터가 움직이지 않는 ealg 불일치도 forced `spi-s` ESP와 P-CSCF log REGISTER 부재로 `weak` 처리한다. `ipsec_3des_sha1` 회귀 테스트를 추가했다. |
| F3 | fixed | `extract_gtp_sip`에 `--no-duplicate-keys`를 넣고, inner IP tuple과 함께 outer destination이 `.env`의 `SRS_ENB_IP`인지 확인한다. tshark 배열 JSON으로 전체 전달 및 UPF→SGW-U 단독 복사본 테스트를 추가했다. |
| F4 | fixed | P-CSCF log의 `Security-Verify` echo는 수용 증거에서 제외했다. 두 번째 REGISTER가 복호화되어 log에 있고 bytes만 증가한 oracle_scen2 형태가 `weak`가 아님을 테스트한다. |
| F5 | fixed | UE-bound 캡처 401의 `Security-Server`가 강제 `ealg`/`alg`와 다르면 `inconclusive` 및 `mutation_not_applied`로 기록한다. 변경되지 않은 401 형태를 테스트한다. |
| F6 | fixed | 첫 xfrm snapshot에 없던 SA의 실패 카운터 baseline을 0으로 처리한다. 새 SA가 처음 보일 때 `failed=3`인 회귀 테스트를 추가했다. |
| F7 | fixed | offer mechanism에서 `ealg`가 빠지면 `null`로 처리하고, capture와 P-CSCF log에서 반복된 `Security-Client` 값 및 comma-separated mechanism을 병합한다. scenario (f)/(g)와 반복 header를 테스트한다. |
| F8 | fixed | sender 인자를 `--name=value`로 전달하고, 생성 후 실제 SIP 헤더에서 Call-ID/CSeq를 읽는다. 불필요한 `send_message`의 `sock_factory` 인자를 제거했다. 각 plaintext send 전에 `sudo -n -v`를 실행하며 route 설치도 `sudo -n`과 구체적 실패 사유를 사용한다. |

# Round-9 구현 처분 (§17.1 algorithm mismatch, §17.2 plaintext MESSAGE)

| 항목 | 처분 | 근거 |
|---|---|---|
| §17.1 algorithm mismatch | fixed | minimum suite의 기존 6개 ID를 `Security-Server` `ealg`/`alg` header param 강제값으로 바꿨다. 실제 UE offer와 일치하는 조합은 `forced_matches_offer` control로 기록하고, mismatch fallback/accepted/safe/missing evidence를 oracle에서 분류한다. 별도 `ipsec_preference.yaml`은 기존 `sa:` 조합을 유지하며 offer에 없는 조합을 `not_applicable`로 기록한다. |
| §17.1 amendment (offered pair → `sa:`) | fixed | sanity가 기록한 UE offer에 있는 조합은 `downlink`가 `sa:` preference로 바꿔 P-CSCF가 실제로 그 조합을 협상하게 한다(DW1, `ipsec_mode: preference`). offer에 없는 조합은 401 header mismatch로 남는다(DV6-b). `ipsec_preference.yaml`은 삭제했다. |
| P-CSCF SA preference 미적용 (Pixel run) | fixed | upstream `parse_sec_agree`는 `ipsec_preferred_ealg`·`ipsec_preferred_alg`가 둘 다 있으면 매 파라미터마다 일치 플래그를 지워 헤더의 마지막 alg/ealg를 쓴다(하네스로 재현). `ims_base/patches/`의 패치로 mechanism 단위로 판정한다. 재시작 직후 TCP 5060 RST로 Pixel이 수 분 재등록하지 않던 문제는 UE 리셋 전 5060 listen 대기와 `htable.flush` 재시도로 막는다. |
| §17.2 plaintext MESSAGE delivery | fixed | sanity/downlink 시작 때 `.env`의 `PCSCF_IP`, `UE_IPV4_IMS`, `UPF_IP`로 host route를 한 번 설치하고 `ip route get`의 next hop을 확인한다. 실패하면 unprotected SMS만 `delivery_path_unavailable`로 건너뛴다. raw sender는 `sudo -n`과 현재 Python interpreter로 별도 모듈을 실행하며, MESSAGE의 Call-ID/CSeq/IP ID를 이용해 UPF 이후 eNB 방향 GTP 복사본을 확인한다. |
| pcscf namespace 송신 대안 | rejected | P-CSCF namespace 안에서 보내면 Kamailio의 5060/protected port와 bind가 충돌할 수 있고 xfrm 정책이 port-c → port-s 트래픽을 ESP로 암호화해 plaintext 검증을 바꾼다. |

# Round-6 하드웨어 sanity 리뷰 처분

| 항목 | 처분 | 근거 |
|---|---|---|
| Fix 1: `auts=` 인증 판정 | fixed | `_has_auth_response`는 `auts=`가 있으면 false를 반환한다. 실제 CSeq 2 resync REGISTER도 회귀 fixture에서 비인증으로 확인한다. |
| Fix 2: 2nd REGISTER 선택 | fixed | 같은 dialog에서 첫 401 뒤에 온 첫 non-empty `response=` / no-`auts` REGISTER를 고르며, 첫 CSeq보다 큰 CSeq를 허용한다. 저장된 Galaxy S22 flow에서 CSeq 3이 선택된다. |
| Fix 3: 최신 `Security-Client` 포트 | fixed | over-ESP 로그 증거는 답변된 401 직전의 최신 `port-c`와 일치시키고, 그 401의 `spi-s`에 맞는 UE→P-CSCF ESP를 확인한다. SMS 목적 포트는 최신 non-empty `Security-Client`를 쓰며 로그 fallback은 마지막 `port-c`/`port-s` 값을 쓴다. |
| Fix 4: capture | fixed | 추출 필터가 `sip && !gtp`를 적용하고 inner/last IP의 `(src, dst, ip.id, transport, sport, dport)`로 중복 제거한다. IPv6는 50 ms SIP signature fallback을 쓰며 TCP CSeq는 SIP 헤더에서만 읽는다. `via_esp`를 유지한다. |
| Fix 5: UE-leg oracle 및 runner | fixed | UE IP는 P-CSCF REGISTER `source=` 또는 첫 captured REGISTER에서 찾고, oracle과 sanity checks는 UE IP에 닿는 메시지만 쓴다. `ts=` 로그를 capture와 시간 병합하며 `_wait_complete`는 Call-ID/CSeq가 맞는 UE-leg 또는 P-CSCF 로그 200을 인정한다. |
| Fix 6: provisional 응답 | fixed | 1xx는 final status나 failure로 세지 않는다. 테스트에서 100 뒤 401이 final이고 failure가 아님을 확인한다. |
| Fix 7: 등록 후 트래픽/MESSAGE 범위 | fixed | registered-state traffic과 MESSAGE 요청/응답은 UE leg만 계산한다. 내부 Mw SUBSCRIBE 및 MESSAGE fixture는 verdict를 바꾸지 않는다. |
| Fix 8: sanity pcscf 로그 저장 | fixed | sanity가 `[imseption]` 줄을 `<run_dir>/pcscf_log/sanity.log`에 보관하고 경로를 sanity JSON에 기록한다. |
| Fix 9: Android Wi-Fi 및 device log | fixed | airplane reset 전에 Wi-Fi를 best-effort로 끄고 실패를 warning으로 기록한다. reset 직후와 분석 전에 `wifi_on`을 다시 읽고 run fact와 Samsung 설정 안내를 기록한다. 각 로그 캡처 전에 `logcat -c`를 실행한다. |

회귀 검증은 실제 SIP/pcscf 로그 fixture와 별도의 scrubbed ESP SPI projection을 사용한다. 개인 식별자, IMEI, Digest response 및 `auts` 값은 fixture에서 지우되, 응답이 비어 있는지와 존재하는지는 보존한다. 이전 합성 oracle 테스트의 SIP 메시지는 UE-leg IP를 명시하도록 채웠고, log-only protected REGISTER 테스트에는 일치하는 Security-Server `spi-s`와 ESP 증거를 추가했다.

# Round-5 독립 리뷰 추가 finding 처분

| ID | 처분 | 근거 |
|---|---|---|
| R5-1 | fixed | Kamailio `$TV(Sn)`의 정수부와 소수부 timestamp를 파싱하고 float 기준으로 정렬한다. timestamp가 없는 로그는 기존 line-order fallback을 쓴다. real-format 로그만 사용한 null-ESP 등록은 `no_ipsec_register`에서 `safe`, 3DES/MD5 등록은 xfrm 증거와 함께 `weak`인 테스트를 추가했다. |
| R5-2 | fixed | `--clear-marker`는 인자 검증과 dry-run 반환 뒤에만 marker를 삭제한다. 잘못된 IMSI와 dry-run 각각에서 marker가 남는 테스트를 추가했다. |
| R5-3 | fixed | lint는 `set`/`add`의 빈 `value`를 거부한다. POSIX emulator는 빈 값이어도 `Header: \r\n`을 추가하도록 `add_hf_helper` 동작을 모델링하며, lint 및 wire-output 테스트를 추가했다. |

# Round-5 코드 리뷰 finding 처분

| ID | 처분 | 근거 |
|---|---|---|
| F1 | fixed | header replacement는 현재 값을 `$var`에 읽고 계산한 뒤 `remove_hf` → `append_hf` → `msg_apply_changes()`로 다시 렌더한다. `assign_hf_value`의 `[1]` 값 인덱싱을 제거해 `WWW-Authenticate`의 comma-separated challenge가 보존된다. 해당 7개 golden은 새 route 출력 순서와 값을 반영한다. |
| F2 | fixed | 생성 route에서 `remove_hf_idx` 및 `while`을 제거했다. Kamailio `textops.c:1820–1855`의 `remove_hf_f`는 각 일치 헤더에 deletion lump를 추가하고, 발견 시 `1`, 미발견 시 `-1`을 반환한다. `textops.c:1858–1921`의 `remove_hf_idx`는 헤더 미발견 때도 `2`를 반환한다. |
| F3 | fixed | baseline의 REGISTER/reply/status 로그에 `ts=$TV(Sn)`을 기록한다. oracle은 timestamp가 모두 있을 때 REGISTER와 reply를 timestamp 및 동률 시 line order로 정렬하고, timestamp가 없으면 원래 line order를 사용한다. timestamp를 역순으로 배치한 log-only 정상 null-ESP 테스트는 `safe`다. |
| F4 | fixed | oracle의 `has_200_ok`와 runner의 `_wait_complete`는 마지막 유효 REGISTER의 Call-ID, CSeq 번호, CSeq method를 모두 맞춘다. 같은 Call-ID de-REGISTER의 200 뒤 unanswered 2nd REGISTER가 있는 테스트는 `final_200_ok=False`이고 completion 대기를 계속한다. |
| F5 | fixed | 빈/없는 Authorization `response=`를 가진 초기 retry는 `Security-Client`와 `sec-agree`를 다시 제안하면 `safe`, 그렇지 않으면 plain retry로 판정한다. 401 뒤 `Security-Verify` 누락은 non-empty `response=`가 있는 authenticated REGISTER에만 적용한다. Authenticated 2nd REGISTER는 `Security-Verify`와 ESP 또는 matching source-port 증거가 모두 있으면 safe하며, 보호 증거가 없으면 취약하다. 이 해석은 s1d와 log-only normal null-ESP의 기대값도 보존한다. s8, s5/s9/s10/d1 및 s1b/s1c/s1d 기대값을 단위 테스트한다. |
| setup: compose up 실패 | fixed | 새 `.env`로 첫 `compose up`이 실패하면 기존 `.env`의 bytes/mode를 복원한 뒤 core recreate를 한 번 다시 시도하고 성공/실패를 출력한다. fake compose 테스트에서 첫 up은 실패, 복원된 MCC의 두 번째 up은 성공한다. |
| setup: provisioning 실패 후 remove | fixed | 이전 subscriber 제거 뒤 provisioning이 실패하면 오류가 삭제된 이전 IMSI를 명시하고 `.setup_in_progress` marker를 남긴다. 성공 재시도 또는 `setup --clear-marker`로 복구할 수 있으며 fake 테스트가 marker 유지와 복구를 확인한다. |

텍스트 조작 함수 근거는 `docker run --rm --entrypoint cat docker_kamailio`로 읽은 Kamailio source다. `textops.c:3687–3786`의 `add_hf_helper`는 `append_hf`의 lump 위치를 선택하고 성공 때 `1`, 실패 때 `-1`을 반환하며, 1-인자 wrapper는 `textops.c:3789–3792`다. `textopsx.c:269–280`의 `msg_apply_changes` wrapper는 `sip_msg_apply_changes`를 반환한다. `core/msg_translator.c:3737–3766`은 SIP reply buffer를 다시 생성해 message buffer를 갱신하고, `:3772–3778`은 reply/request route 제약을 검사한 뒤 이를 호출한다.

`tests/posix_emul.py`는 사용된 `remove_hf`, `append_hf`, `msg_apply_changes`의 return value 및 pending-lump 동작과 `$hdr`의 첫 instance value 읽기를 모델링한다. `assign_value` negative-path 모델은 `[1]`을 header instance가 아닌 첫 comma-separated value로 처리한다 (`textopsx.c:938–965`, `:979–1005`). 임시로 `digest_md5`의 새 remove/append rendering을 구형 `assign_hf_value("WWW-Authenticate[1]", ...)`로 바꾼 negative check는 golden byte 비교에서 실패했다. 그 임시 변경은 저장소에 남기지 않았다.

# Round-4 코드 리뷰 finding 처분

| ID | 처분 | 근거 |
|---|---|---|
| R1 | fixed | de-REGISTER를 pcap/log oracle, 캡처 트리거, `_wait_complete`, sanity 및 `send_message`의 첫 REGISTER 탐색에서 제외했다. baseline 로그에 Expires와 Contact를 기록한다. 선행 null-ESP de-REGISTER 시나리오에서 sanity PASS, `no_ipsec_register` 평문 2차 REGISTER는 `vulnerable`, 정상 `200_before_401`은 `safe`이며 `_wait_complete`가 de-REGISTER와 200만으로 종료하지 않는 테스트를 추가했다. |
| R2 | fixed | mutated non-401 뒤 첫 후속 REGISTER에 `Security-Client`가 없을 때만 평문 재등록으로 판정한다. Security-Client와 sec-agree를 갖춘 5060 재시도 뒤 IPsec 등록하는 s2c는 `safe`; s2/s2b는 `vulnerable`인 테스트를 추가했다. |
| R3 | fixed | 로그만으로 ESP를 인정하려면 두 번째 REGISTER의 기록 포트가 첫 Security-Client의 `port-c`와 일치해야 하며 같은 Call-ID/CSeq의 평문 pcap 복사본이 없어야 한다. 로그 전용 평문 5060(s10)은 `vulnerable`; 포트 일치 및 캡처된 ESP 사례는 `safe`다. |
| R4 | fixed | `check_cases`는 Kamailio stderr의 `ERROR`/`CRITICAL`을 종료 코드 0이어도 실패로 처리한다. rc=0 오류 로그 fake 테스트와 `$ctx` 잘못된 PV one-off 검사 테스트를 추가했다. `subst.re`는 `{`와 `}`를 거부한다. |
| setup atomicity | fixed | `.setup_in_progress` marker가 기존 setup 재실행을 거부한다. 실패 경로는 `BaseException`까지 `.env` bytes/mode를 복구하고, compose `up` 성공 뒤에는 복구된 `.env`로 core를 다시 만든다. core 복구가 실패하면 상태 불일치 안내와 marker를 남긴다. Cx readiness 대기 중 Ctrl-C 테스트에서 bytes/mode 복구와 core 재생성을 확인했다. |
| N7 residue | fixed | `subst.re: 'AKAv1}'`를 일반 lint에서 오류로 거부하며 테스트한다. |
| Golden order | fixed | `apply_ops_text`는 기존 헤더 위치에서 수정하고 새 헤더는 header block 끝에 추가한다. 손으로 작성한 golden 14개 중 순서가 달라진 것만 갱신했다. 선택적 glibc `regcomp`/`regexec` ctypes 에뮬레이션이 렌더된 Kamailio route를 비교한다. 최종 결과는 14/14 일치다. |

# Round-2 코드 리뷰 finding 처분

| ID | 처분 | 근거 |
|---|---|---|
| N1 | fixed | P-CSCF/I-CSCF의 `kamcmd cdp.list_peers`에서 open peer를 확인하며 이미 열린 peer는 즉시 통과한다. `setup`은 새 `.env`를 먼저 쓰고 core recreate/readiness 실패 시 기존 bytes와 mode를 복구한다. 이전 subscriber 제거는 readiness 성공 뒤에만 수행한다. |
| N2 | unchanged | orchestrator가 commit 시 index를 관리한다. baseline 파일은 `BASELINE`과 같은 내용으로 유지하고 index는 변경하지 않는다. |
| N3 | fixed | tshark가 ESP에서 decode한 SIP 메시지에 `via_esp`를 기록하고 oracle이 이를 사용한다. |
| N4 | fixed | 빈 `Authorization response=""`는 인증 REGISTER가 아니며, over-ESP 판단은 P-CSCF 로그 또는 ESP decode와 plaintext 미관측으로 결정한다. XFRM counter는 보강 증거다. |
| N5 | fixed | mutated non-401 뒤 같은 UE에서 오는 모든 plaintext REGISTER를 CSeq/Call-ID와 무관하게 판정한다. |
| N6 | fixed | source IP별 마지막 Call-ID/CSeq를 htable에 기록해 재전송은 제외하고, `Expires: 0` 및 Contact `expires=0`은 카운트하지 않는다. runner de-REGISTER 재-flush를 제거했다. |
| N7 | fixed | lint가 braces, `$`, 제어문자, unescaped `/` 및 POSIX ERE 제한을 검사한다. `lint --kamailio-check`는 one-off `docker_kamailio` 구문 검사를 제공한다. |
| N8 | fixed | `no_reply`는 마지막 Call-ID/CSeq htable로 중복 요청에 같은 동작을 적용하고 attempt 수는 재전송마다 증가하지 않는다. |
| N9 | fixed | 개별 tc 오류는 `inconclusive`와 오류 텍스트를 기록하고 다음 tc를 진행한다. P-CSCF 설치/readiness 오류만 run을 중단한다. |
| N10 | fixed | sanity 종료 경로에서 baseline을 복원하고 backup manifest를 inactive로 만든다. |
| N11 | fixed | REGISTER 성공 응답은 CSeq method `REGISTER` 및 같은 Call-ID를 함께 맞춘다. |
| N12 | fixed | Digest challenge의 추가 parameter는 `, name=value`, Security-Server는 `;name=value`로 출력하며 첫 Digest parameter도 교체한다. Kamailio renderer와 Python applier 모두 적용한다. |
| N13 | fixed | pcscf/icscf 및 Mongo/MySQL container 이름을 `testbed.yaml`에서 가져오며 실행 코드에 이름 기본값을 두지 않는다. |
| N14 | fixed | `.env`는 이미 tracked라 `.gitignore` 규칙이 효력이 없어 해당 줄을 삭제했다. |
| N15 | fixed | 비어 있던 `dl_framework/templates/` 디렉터리를 삭제했다. |

# Round-1 코드 리뷰 finding 처분

| ID | 처분 | 근거 |
|---|---|---|
| B1 | fixed | baseline과 렌더 결과의 모든 route에 실행문이 있으며 Kamailio `-c` 검사를 통과했다. |
| B2 | deferred | `pcscf/route/imseption_mutate.cfg`를 working tree에 만들고 상대 경로 `include_file`을 연결했다. 다만 “git state를 바꾸는 git command 금지” 제약 때문에 새 파일을 index에 stage하지 않아 현재 `git status`에는 untracked로 표시된다. |
| B3 | fixed | reply route에서 `msg_apply_changes()`로 lumps를 반영한 뒤 Security-Server를 읽고 변경한다. |
| B4 | fixed | `msg_apply_changes()`로 각 header op 뒤 현재 값을 반영한다. 상태 변경은 `onreply_route` 안에서 확장되는 매크로로 실행해 helper route의 context 제한을 피하고 문법 검사를 통과했다. |
| B5 | fixed | nonce는 한 번 resolve하고 따옴표와 `/`를 올바르게 렌더한다. lint가 `$`, unescaped `/`, 빈 reason, 잘못된 `has_header`, 상태 class 변경, Python 정규식 오류를 거부한다. |
| B6 | fixed | null ESP heuristic와 xfrm byte counter를 쓰고, P-CSCF `[imseption]` 로그를 sanity oracle의 REGISTER/최종 응답 증거로 연결했다. 직접 보내는 200 응답도 로그한다. |
| M1 | fixed | baseline에서 `ipsec_preferred_alg`를 제거했다. `sa.preferred_alg`가 지정된 경우에만 추가하고 baseline 복구 때 제거한다. |
| M2 | fixed | `no_ipsec_register`와 `invalid_ealg_alg`는 두 번째 REGISTER가 해당 ESP SA로 보호되지 않으면 `vulnerable`로 분류한다. |
| M3 | fixed | 캡처 명령을 `ip -s xfrm state`로 바꾸고, SPI별 byte counter 변화만 활성 트래픽으로 인정한다. |
| M4 | fixed | 합의된 ealg/alg는 두 번째 REGISTER의 Security-Verify와 xfrm에서 가져오며 Security-Client offer는 제안값으로만 기록한다. |
| M5 | fixed | 실제 로컬 `tshark -T json` 출력으로 fixture를 만들고 `*_tree` 하위 필드가 일반 헤더값을 덮지 않도록 파싱한다. |
| M6 | fixed | `smsc_http_url`은 `.env`의 `SMSC_IP`로 `http://…:7090`에 resolve된다. `mongo`/`mysql` container 이름도 설정에서 읽는다. |
| M7 | fixed | `drop_reply`를 제거하고 `no_reply`를 요청 route의 `exit;`로 구현했다. suite, lint, README, 테스트를 갱신했다. |
| M8 | fixed | Python applier와 Kamailio renderer가 CRLF, 현재 헤더값, 모든 param 일치, quoted value, 반복 민감 헤더에서 같은 동작을 하도록 맞추고 built-in 전체를 sample 401 oracle과 비교한다. |
| M9 | fixed | runner가 tc마다 random nonce를 resolve해 저장한 뒤 fingerprint와 설치에 재사용한다. |
| M10 | fixed | lint가 `$`, unescaped `/`, 누락된 reason, `target: 200`의 class 변경, 컴파일 불가 `subst.re`를 거부한다. |
| M11 | fixed | core 재생성 후 Mongo/MySQL 및 Cx readiness를 기다린 뒤 provisioning한다. 기존 PyHSS AUC는 API `PATCH /auc/{auc_id}`로 갱신한다. |
| M12 | fixed | tc 순서를 capture 시작 → attempt counter flush → UE reset으로 맞췄다. reset 직후 de-REGISTER가 먼저 관측되면 다시 flush한다. |
| M13 | fixed | UE reset/operator prompt 전에 packet capture, xfrm watchdog, 기기 로그를 시작한다. |
| M14 | fixed | 각 downlink tc의 `[imseption]` P-CSCF 로그를 `pcscf_log/tc_XXXX.log`에 저장한다. |
| m1 | fixed | inactive backup manifest는 다음 install에서 현재 baseline 파일로 갱신한다. |
| m2 | fixed | Cx readiness 정규식을 실제 peer state 형식에 맞추고 `docker logs --since`로 새 로그만 확인한다. |
| m3 | fixed | `message_delivered`는 연관된 SIP 200/202 또는 설정된 기기 로그 marker로만 인정한다. |
| m4 | fixed | xlog의 `<null>`/`null`을 헤더 부재로 정규화한다. |
| m5 | fixed | `render --dry-run` 안내를 추가하고 `--against` 입력을 newline 변환 없이 읽어 CRLF를 보존한다. |
| m6 | fixed | `--verbose`가 stderr에 명령/렌더 정보를 출력한다. |
| m7 | fixed | 사용되지 않던 `templates/` 파일을 삭제하고 현재 렌더 방식을 DESIGN에 반영했다. |
| m8 | fixed | matrix list index가 잘못되면 명시적인 `ValueError`를 발생시킨다. |
| m9 | fixed | capture 후 `extract_sip` 실패를 기록하고 나머지 oracle 입력으로 계속 진행한다. |
| m10 | fixed | `final_result.json`의 `values`에 관측된 algorithm, response 등의 값을 기록한다. |
| m11 | fixed | `xfrm_sa_present`와 over-ESP 판정에 tc 중 byte counter가 실제 증가한 상태만 사용한다. |
| m12 | rejected | 대문자 ID는 DESIGN §3의 `[A-Za-z0-9_-]+` 규칙에 맞고 built-in `401_MD5_sms`에 필요하다. 해당 finding은 결함이 아니다. |
| m13 | fixed | Mongo/MySQL container 이름을 `testbed.yaml`에서 읽어 provisioning/removal 요청에 전달한다. |
| m14 | fixed | Kamailio 정규식의 공백을 POSIX `[[:blank:]]`로 표현한다. |
| m15 | fixed | sanity JSON에 UE가 제안한 값과 Security-Verify/xfrm에서 확인한 선택 ealg/alg를 모두 기록한다. |
| m16 | fixed | SMSC 요청은 UE와 다른 `SMSC_FROM_MSISDN`(기본 `10000`)에서 UE의 MSISDN으로 보낸다. 성공한 HTTP 요청은 `message_sent`로 기록한다. |
| m17 | fixed | attempt htable을 `WITH_IPSEC` 바깥에 두어 unconditional request hook과 함께 동작시킨다. |
| m18 | deferred | `packet_capture/`를 ignore하고 README에 `.env` 경고를 추가했으며 `.env.example`은 placeholder만 쓴다. 다만 `.env`는 이미 tracked이고 허용된 파일 범위에 포함되지 않으며 git state 변경도 금지되어 있어 기존 파일을 untrack할 수 없다. |
| m19 | fixed | README의 임의 DV/DW label을 삭제하고 `vulnerable`/`weak`/`safe`/`inconclusive` 및 case별 rule로 대체했다. |
| m20 | rejected | 리뷰가 informational로 표시한 `provisioning_subscriber.sh`의 MNC 인덱스 이슈다. `dl_framework/` 결함이 아니며 해당 파일은 허용된 수정 범위 밖이다. |

## 검증 근거와 제한

- 로컬 `docker_kamailio` 버전은 `kamailio 6.2.0-dev1 (x86_64/linux) 987459`다. baseline과 built-in 27개 rendered route 전부를 `kamailio -c`로 검사했다. `change_reply_status()`는 helper route에서 거부되지만 inline `onreply_route` macro expansion은 통과했다.
- `tshark_register.json`은 `sender.build_udp_packet`으로 만든 로컬 SIP pcap을 실제 `tshark -T json`으로 읽어 만든 합성 fixture다. UE나 네트워크 하드웨어는 사용하지 않았다.
- `.env`는 기존 tracked 상태를 유지했고 읽은 값을 출력하거나 변경하지 않았다. m18의 남은 부분은 위 제한에 따라 deferred다.
- 수정하지 않은 외부 제한: m20의 `provisioning_subscriber.sh` MNC 인덱스 문제는 이번 허용 범위 밖이다.
