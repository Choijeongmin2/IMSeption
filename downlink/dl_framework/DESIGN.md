# IMSeption downlink testing framework — design specification

This document is the implementation contract for the `dl_framework/` framework
(open-source artifact of the IMSeption paper, NDSS'27). It specifies the
directory layout, CLI, case format, mutation mechanism, execution flow,
oracle, and output schema. Implementers must follow it; deviations must be
recorded in `dl_framework/DESIGN_NOTES.md` with a reason.

## 0. Context and constraints

- Testbed: this repository (docker_open5gs, 4G VoLTE profile
  `volte-deploy.yaml` + `srsenb.yaml`). Open5GS EPC, Kamailio IMS
  (icscf/scscf/pcscf), PyHSS, SMSC, srsENB on USRP B210.
- Threat model under test: a compromised eNB / on-path attacker that can
  alter what the IMS network sends to the UE. The attacker runs where the
  paper puts it, at the eNB (§22): the mutator takes over the RAN node's
  GTP-U tunnel and changes, withholds or forges the messages the UE receives
  (401 Unauthorized, 200 OK, SIP MESSAGE). `mutate_at: pcscf` applies the
  same case in the IMS core instead, which is what every section written
  before §22 describes; both are supported and the UE sees the same bytes.
- Target UEs: commercial smartphones (Android via adb, iOS via
  libimobiledevice with an operator prompt fallback). The UE is attached over
  the air with a programmable ISIM whose
  PLMN/IMS identities are set to the carrier under test.
- Everything lives under `dl_framework/`. The only files outside it that may be
  touched are: (a) the exact hooks listed in §12 in
  `pcscf/route/register.cfg`, (b) an `include_file`, the two attempt htable
  declarations, and the `ims_ipsec_pcscf` preferred-ealg modparam in
  `pcscf/kamailio_pcscf.cfg`, (c) the tracked baseline
  `pcscf/route/imseption_mutate.cfg`, (d) `.gitignore`,
  and (e) the environment-gated `hss/hss_init.sh` hook that appends
  `use_mongodb_change_stream: true` only when the IMSeption compose override
  sets `IMSEPTION_ENABLE_HSS_CHANGE_STREAMS=1`, (f) the `[rf] dl_earfcn`
  line of `srslte/enb.conf` (`setup --earfcn`), and (g) two lines of
  `smsc/kamailio_smsc.cfg` that the protected SMS path needs: `$avp(dcs) = 0`
  in the xhttp branch, without which the INSERT in `route[SMS]` is written with
  a literal `<null>` and fails, so an HTTP-submitted SMS never reaches the
  worker; and the `rtimer` interval, lowered from 30 s to 5 s so the worker
  picks a message up inside `timeouts.post_message_s`. The override itself is
  `dl_framework/compose/hss-change-streams.yaml`. Upstream behaviour without the
  override must be identical to the current behaviour.
- Python 3.10+, standard library plus `pyyaml`. No other hard dependencies.
  Optional tools invoked as subprocesses: `docker`, `tshark`/`dumpcap`,
  `adb`, `idevice_id`, `idevicepair`, `ideviceinfo`, `idevicesyslog`,
  `idevicediagnostics`, `pySim-shell.py`, `curl`, `jq`, `mongosh` (inside the
  mongo container), `mysql` (inside the mysql container).
- Nothing secret may be committed: no real K/OPc, no ADM key, no pcaps. The
  repository currently tracks `.env`; `setup` writes real K/OPc there, so the
  README warns users not to commit or share it. `dl_framework/runs/` and `packet_capture/` are gitignored.
- A de-REGISTER (`Expires: 0`, Contact `expires=0`, or `Contact: *`) is never a
  registration. Capture and log triggers, runner discovery, and oracle facts
  exclude it, including when it is the first request observed.

## 1. Directory layout

```
dl_framework/
├── README.md               # install, flow, case syntax, suites table, output schema
├── DESIGN.md               # this file
├── imseption.py            # single CLI entry point (python3 dl_framework/imseption.py ...)
├── requirements.txt        # pyyaml
├── config/
│   ├── testbed.yaml        # compose files, container names, capture iface, timeouts
│   └── ue/
│       ├── example_android.yaml
│       └── example_ios.yaml
├── suites/
│   ├── minimum.yaml        # 19 built-in cases (Section 6)
│   └── sms.yaml            # 8 built-in cases (Section 6)
├── cases/
│   └── custom/             # user cases; README shows how. Contains one example.
├── compose/
│   └── hss-change-streams.yaml # opt-in Mongo replica-set/HSS change-stream overlay
├── lib/
│   ├── __init__.py
│   ├── plmn.py             # PLMN -> MCC/MNC/realm/IMPI/IMPU derivation (single source)
│   ├── env.py              # read/write .env (MCC, MNC, UE1_*)
│   ├── sim.py              # pySim-shell wrapper (port of ~/syssec/pysim/change_plmn.py logic)
│   ├── subscriber.py       # Mongo + PyHSS REST provisioning/removal
│   ├── testbed.py          # compose up/down, host prep, readiness waits
│   ├── cases.py            # YAML loading, schema validation (lint), suite expansion
│   ├── mutator.py          # case -> Kamailio snippet + modparam values; install/restore/restart
│   ├── ue/
│   │   ├── __init__.py     # driver registry
│   │   ├── base.py
│   │   ├── android.py      # adb: airplane toggle, logcat -b radio capture
│   │   └── ios.py          # libimobiledevice preflight, provenance, and back-off recovery
│   ├── capture.py          # dumpcap/tshark pcap, pcscf xfrm watchdog, SIP extraction
│   ├── sender.py           # SIP MESSAGE sender (normal path via SMSC HTTP, direct UDP path)
│   ├── oracle.py           # deterministic fact extraction + classification
│   └── report.py           # all_cases.json, final_result.json, results.csv, events.log
├── tests/                  # unittest; no hardware needed
│   ├── test_plmn.py
│   ├── test_cases_lint.py
│   ├── test_mutator_render.py
│   └── test_oracle.py
└── runs/                   # gitignored output
```

## 2. CLI

`python3 imseption.py <subcommand> [options]`, run from `dl_framework/` (the
default `--testbed` is resolved relative to the script, so running from the
repository root as `python3 dl_framework/imseption.py` also works). All subcommands
accept `--testbed config/testbed.yaml` (default) and `--verbose`.
`setup.py`, `sanity_check.py`, `run_dltest.py` and `run_analyze.py` are entry
points for `imseption.py setup`, `sanity`, `downlink` and `analyze`, with the
same options; `run_dltest.py core <action>` reaches the `core` subcommand, so
the testbed's lifecycle sits next to the runs it serves. The remaining
subcommands have no wrapper.

| subcommand | purpose |
|---|---|
| `setup` | configure PLMN/subscriber: write `.env`, optionally program the SIM, remove old subscriber, provision new one |
| `sanity` | start core + eNB, capture one unmodified registration, verify the baseline, record UE defaults |
| `downlink` | run a suite or a single case against a UE; requires a sanity record |
| `lint` | validate case/suite YAML without hardware |
| `render` | print the Kamailio snippet and modparam values a case produces; `--dry-run --against <401.txt>` applies header ops to a captured 401 offline |
| `analyze` | re-run the oracle on an existing run directory (pcap + xfrm + logs) |
| `restore` | force-restore pcscf config from backup and restart pcscf (recovery after crash) |
| `core` | `up` / `down` / `status` of `core_compose` (containers + Diameter peer state), so users never call `docker compose` directly |

### 2.1 `setup`

```
setup --plmn 45008 --imsi 450080000012345 --ki <hex32> --opc <hex32>
      [--amf 8000] [--imeisv <16 digits>] [--msisdn <digits>]
      [--sim --reader 0 --adm <digits> [--gid1 <hex>] --pysim-shell /path/to/pySim-shell.py]
      [--skip-core-restart] [--dry-run] [--clear-marker] [--earfcn <n>]
```

- Any flag not given falls back to the current `.env` (`MCC`, `MNC`, `UE1_IMSI`,
  `UE1_KI`, `UE1_OP`, `UE1_AMF`, `UE1_IMEISV`). `--plmn` and the UE1 values
  given are written back to `.env` (MCC = first 3 digits, MNC = remaining 2 or 3
  digits as given). `--msisdn` defaults to the last 5 digits of the IMSI
  (matching `provisioning_subscriber.sh`).
- Derived values come from `lib/plmn.py` only: IMS realm
  `ims.mnc{MNC:03d}.mcc{MCC}.3gppnetwork.org`, EPC realm, IMPI
  `{imsi}@{realm}`, IMPU `sip:{imsi}@{realm}`, S-CSCF URI
  `sip:scscf.{realm}:6060`, MME host `mme.{epc_realm}`.
- Subscriber provisioning ports `provisioning_subscriber.sh` (Mongo
  `db.subscribers.replaceOne` upsert with the same document; PyHSS REST:
  apn/auc/subscriber/ims_subscriber) and `removing_subscriber.sh` (Mongo
  deleteMany + MySQL deletes). The new `.env` is written before a required core
  recreate so containers read the requested PLMN. If recreate or readiness
  fails, restore the original `.env` bytes and mode. After readiness succeeds,
  remove the previous subscriber if its IMSI differs, then provision and
  verify by reading back.
- `--sim` runs the pySim-shell script sequence from
  `change_plmn.py` (a local pySim helper script) (port the logic into `lib/sim.py`;
  do not import that file): read EF.IMSI, build new IMSI with the new PLMN
  (keep MSIN; handle 2/3-digit MNC exactly as the original does), write
  EF.IMSI via `update_imsi_plmn`, EF.DOMAIN, EF.IMPI, EF.IMPU record 1,
  EF.GID1 (given hex padded with FF, or all FF), then read back and verify.
  `--adm` is REQUIRED when `--sim` is used; there is no default ADM.
- If `.env` MCC/MNC changed and `--skip-core-restart` is not given, the
  core is recreated (`docker compose -f <core> down && up -d`) because
  container init scripts render realms from `.env` at start. Cx readiness is
  checked after recreate even if compose restarted no container.
- Before writing `.env`, setup creates `dl_framework/runs/.setup_in_progress`;
  another setup refuses to run while that marker exists unless
  `--clear-marker` is passed after manual recovery. Every exit path, including
  `KeyboardInterrupt` and `SystemExit`, restores the original `.env` bytes and
  mode after a failed setup. If core recreation was attempted, rollback tries
  one recreation with the restored `.env`, including when the first `compose
  up` failed, and reports the outcome. If that fails, setup reports that `.env`
  and core may disagree and leaves the marker. If provisioning fails after the
  old subscriber was removed, the error names that IMSI and the marker remains
  until setup succeeds or `--clear-marker` is passed after recovery.
- Prints a summary block (IMSI, MSISDN, realm, S-CSCF, MME host, what
  changed). `--dry-run` prints it and exits before any write.
- `--earfcn <n>` (LTE profile only; 0-262143) rewrites the `dl_earfcn = <n>`
  line of `srslte/enb.conf`, which srsenb applies to the single cell of
  `rr.conf`, then stops the eNB (`docker compose -f <enb> down`) because the
  container reads the file at start. The tracked default is 3150 (band 7).
  A failed setup restores the original `enb.conf` bytes.

### 2.2 `sanity`

```
sanity [--run-dir <path>] [--clean-start]
```

1. Host prep (from `run_core.sh`/`run_enb.sh`): `ufw disable`,
   `ip_forward=1`, cpupower performance. Each step is logged; failures of
   cpupower are warnings, not errors.
2. Core up (compose), wait for the configured containers to be running, then
   probe `kamcmd cdp.list_peers` in the configured P-CSCF and I-CSCF containers.
   Each must report at least one `I_Open` or `R_Open` peer; an already-open
   peer satisfies readiness immediately. Then wait for P-CSCF warm-up.
3. Install the baseline logging-only mutation snippet and the baseline modparam
   values; restart pcscf if the currently installed snippet differs.
4. Start capture (pcap + xfrm watchdog + device log), start eNB, trigger UE
   attach via the driver, wait for the registration to complete or the
   budget to expire (`register_wait_s`, default 150).
5. Stop capture, extract SIP, combine pcap, `[imseption]` P-CSCF log, and
   xfrm evidence, and verify ALL of: attach observed (S1AP/NAS
   Attach Accept or a 1st REGISTER seen), 1st REGISTER with Security-Client
   and Require/Proxy-Require sec-agree, 401 with WWW-Authenticate and
   Security-Server addressed to the UE, ESP SA present in pcscf xfrm, the
   first authenticated non-resynchronisation REGISTER after the first 401
   (whose CSeq may be greater than first CSeq + 1) with Security-Verify, and
   its matching 200 OK. Record the UE's offered
   ealg/alg lists, the selected ealg/alg, and the Digest algorithm.
6. Write `runs/plmn_<PLMN>/<UE>/sanity/<rat>_<timestamp>/` (`<rat>` = `lte`
   or `sa`) with pcap, xfrm, device log, `sanity.json` (facts + verdict
   PASS/FAIL per check, `RAT`), and update
   `runs/plmn_<PLMN>/<UE>/sanity/latest_<rat>.json`.

`downlink` refuses to run without `latest_<rat>.json` with verdict PASS for
the same (PLMN, UE, IMSI) unless `--force`. A pre-split `latest.json` is read
as the LTE record while `latest_lte.json` does not exist.

### 2.3 `downlink`

```
downlink (--suite suites/minimum.yaml | --case <file.yaml> | --case-id <id> --suite <file>)
         [--only id1,id2] [--skip id3] [--repeat N] [--run-dir <path>] [--no-group]
```

Per-case loop (Section 5). `--repeat N` executes each case N times
(tc_0001..tc_000N per case). Group cases by rendered mutation fingerprint
(snippet hash + modparam values) and run groups consecutively so pcscf is
restarted only when the fingerprint changes; `--no-group` preserves file
order. Always restore the baseline snippet at the end and on SIGINT/crash
(try/finally + a `restore` subcommand for recovery).

## 3. Case format

A case file is YAML with either a single case (top-level `id`) or a suite
(top-level `suite:` name and `cases:` list). Every field other than `id` is
optional. Unknown keys are lint errors.

```yaml
id: ss_alg_not_offered            # [A-Za-z0-9_-]+, unique within a suite
description: free text
target: 401                       # 401 | 200 | MESSAGE ; default 401
when:                             # which occurrence to mutate; default {attempt: 1}
  attempt: 1                      # 1 | 2 | any  (n-th REGISTER transaction since UE reset)
  has_header: Security-Verify     # only when the triggering request has this header
sa:                               # real P-CSCF SA parameters (ims_ipsec_pcscf modparams)
  preferred_ealg: aes-cbc         # null | aes-cbc | des-ede3-cbc
  preferred_alg: hmac-sha-1-96    # hmac-md5-96 | hmac-sha-1-96
headers:                          # wire-level text ops on the target message, applied in order
  - set:    {hf: Security-Server, value: "ipsec-3gpp; ..."}   # replace entire header value
  - remove: {hf: Require}
  - add:    {hf: Unsupported, value: sec-agree}
  - param:  {hf: Security-Server, name: ealg, value: null}   # set/replace a header-specific parameter
  - param:  {hf: WWW-Authenticate, name: nonce, value: random}   # 'random' -> random base64 32B
  - subst:  {hf: WWW-Authenticate, re: 'algorithm=AKAv1-MD5', to: 'algorithm=MD5'}
  - status: {code: 420, reason: Bad Extension}               # reply status line
flow:                             # procedure primitives not expressible as header ops
  - skip_challenge_reply_200      # answer the 1st (unprotected) REGISTER with 200 OK instead of relaying the 401
  - no_reply                      # do not forward the 1st REGISTER and send no reply (UE sees timeout)
  - send_message:                 # send a SIP MESSAGE (SMS) to the UE after registration/response
      from: 5060 | port-c         # source port on the P-CSCF side
      to: 5060 | port-c | port-s  # destination port on the UE (from its Security-Client)
      protected: false            # false = plaintext UDP bypassing ESP; true = via normal SMSC path
      body: "test"                # text payload
      delay_s: 3
reset: airplane                   # airplane | mme_detach | cancel_location | none ; default: driver default
```

Semantics and lint rules:

- `sa:` values are applied as `ipsec_preferred_ealg` / `ipsec_preferred_alg`
  modparams in `pcscf/kamailio_pcscf.cfg`. The tracked baseline has
  `ipsec_preferred_ealg="null"` and no `ipsec_preferred_alg`; a preferred
  integrity algorithm is added only when requested and removed for the
  baseline/restore. Lint restricts values to the lists above.
- `headers:` ops are rendered into Kamailio `onreply_route`/`route`
  statements (Section 4). `param` keeps the rest of a comma/semicolon
  parameter list intact; WWW-Authenticate uses commas and Security-Server uses
  semicolons, including when the changed parameter is first after `Digest`.
  `random` is only valid for `nonce`. `status` is only valid for `target: 401|200`.
- `flow:` primitives are a closed set. `skip_challenge_reply_200` and
  `no_reply` are mutually exclusive with each other and with `status`/`headers`
  on the 401 (there is no 401 to mutate). `no_reply` exits the request route
  before relay. `send_message` requires the UE's port-c/port-s, which the
  runner extracts from the latest UE REGISTER's Security-Client before the
  answered 401 (and from the last logged port-c/port-s values as a fallback).
  The protected SMSC request
  uses `SMSC_FROM_MSISDN` (default `10000`) as originator and the UE's
  provisioned MSISDN as destination.
- `when.attempt` is implemented with a per-source-IP counter and a last
  Call-ID/CSeq htable in Kamailio, declared outside `WITH_IPSEC`. The counter
  skips `Expires: 0` and Contact `expires=0`, and retransmissions of the same
  Call-ID/CSeq count once. The runner flushes both tables after capture starts
  and before UE reset; it does not re-flush for de-REGISTER. `attempt: any`
  mutates every matching reply.
- Built-in cases use exactly the same syntax; they are the examples.

## 4. Mutation mechanism (mutator.py)

- Hook inventory: `pcscf/route/register.cfg` has exactly the additions listed
  in §12: the attempt-counter update and `route(IMSEPTION_REQ);` at the start
  of `route[REGISTER]`; `route(IMSEPTION_MUTATE_200);` and
  `IMSEPTION_STATUS_200;` in the 200 branch; and
  `route(IMSEPTION_MUTATE);` and `IMSEPTION_STATUS_401;` after the existing
  ck/ik strip in the 401 branch. The request hook can reply 200 to the first
  REGISTER for `skip_challenge_reply_200` and exits without relaying. That
  reply calls `pcscf_save_pending` and appends the headers of a successful
  registration (`mutator.REGISTRATION_200_HEADERS`: `Contact: $ct;expires=`,
  `P-Associated-URI`, `Service-Route`, `Path`, `Supported: path, sec-agree`)
  through `append_to_reply`, because a UE discards a 200 OK that carries no
  binding or route set and registers again (TS 24.229 5.1.1.5.1, RFC 3261
  10.2.4). `Require: sec-agree` is not sent: no security association exists.
- `pcscf/kamailio_pcscf.cfg` gets `include_file "route/imseption_mutate.cfg"`
  next to the other route includes. The BASELINE version of
  `pcscf/route/imseption_mutate.cfg` is a TRACKED file in the repository so a
  fresh clone and a plain `docker compose up` work without ever running
  imseption; `restore` rewrites exactly that tracked content. Kamailio does not
  accept an empty route body, so every route in the baseline contains at least
  one statement: each baseline route body and status macro contains only an
  `xlog` statement.
  The request route logs the counter maintained by the REGISTER hook, CSeq,
  Expires, Contact, and Security-Client/Security-Verify/Authorization; reply routes log every 401/200
  with the `[imseption]` tag and change no SIP message. These log lines are
  evidence for sanity and the oracle (2nd REGISTER and 200 OK travel
  inside ESP and are not visible in the pcap unless ealg=null).
- `sa:` is applied by rewriting the existing `ipsec_preferred_ealg` modparam
  line and by ADDING an `ipsec_preferred_alg` line only when `sa.preferred_alg`
  is set; the baseline must contain exactly the upstream modparam lines (no
  added `ipsec_preferred_alg`), so upstream SA selection is unchanged.
- Security-Server is added by `ipsec_create()` as a lump and is not visible to
  `is_present_hf`/`$hdr`/`remove_hf` until lumps are materialised. The reply
  route calls `msg_apply_changes()` (textopsx) before the first header op and
  after each op so later ops read the current value. This was verified with
  Kamailio `6.2.0-dev1` from `docker_kamailio`, including a syntax check with
  `msg_apply_changes()` in `onreply_route`; no htable-flag fallback is needed.
  Repeated WWW-Authenticate and Security-Server headers are reduced to one
  current value, and `ck=`/`ik=` are stripped after mutations. Every value
  replacement reads the current `$hdr` value, computes the replacement,
  schedules `remove_hf` for all instances, appends one replacement, then calls
  `msg_apply_changes()` before the next operation reads the header.
- Rendering: `set`, `param`, `subst`, and sensitive-header replacement use
  `$hdr(..)` + `{re.subst,...}` (textops) where needed, then `remove_hf`,
  `append_hf`, and `msg_apply_changes()`; `remove` uses `remove_hf` and
  `msg_apply_changes()`, ordinary `add` uses `append_hf`, and `no_reply` uses
  `exit` without relaying
  (request route). Status changes use an object-like preprocessor macro expanded
  at the hook inside `onreply_route`: Kamailio 6.2.0-dev1 rejects
  `change_reply_status()` inside a named helper `route[]`, while the inline hook
  compiles in the reply context. The P-CSCF already loads textops, textopsx,
  htable, pv, xlog. Each generated statement is preceded by
  `xlog("L_NOTICE", "[imseption] <op summary>\n")` so the pcscf log shows
  what was applied; the runner records those lines in the run directory.
- Install = write the rendered file into `./pcscf/route/`, rewrite the
  modparam lines, restart the configured P-CSCF container, wait for Cx peer
  readiness. Backup the
  three original files once under `dl_framework/runs/.pcscf_backup/` and
  restore them on exit / `restore`.
- `render --dry-run --against <file>` applies the same ops to a textual SIP
  reply using `lib/mutator.py: apply_ops_text`. Both implementations preserve
  CRLF, chain ops through the current value, replace every matching parameter,
  handle quoted values, and collapse repeated sensitive headers. Replaced
  headers are appended after `remove_hf` removes all instances; ordinary added
  headers also go at the end of the header block. Both paths share the header
  operation parser. Digest challenge parameters use comma delimiters;
  Security-Server parameters use semicolons, including replacement of the
  first parameter after `Digest`. Unit tests compare the wire result against
  hand-written golden sample-401 files for every built-in header case.

## 5. Per-case execution (downlink)

For each tc:

1. Ensure the mutation fingerprint is installed (restart pcscf only on change).
   The fingerprint must be stable across calls (random nonces are drawn once
   per tc and stored in the resolved case, not at render time).
2. Start capture (step 3) FIRST, then flush the attempt and last-request tables,
   then reset the UE per `reset` (Android default: airplane on, 3 s, off;
   iOS default: HSS `cancel_location`; either platform can choose `none`, and
   Android may opt into `cancel_location`). `mme_detach` keeps the legacy
   MME-restart/operator-prompt path. The hook
   ignores de-REGISTER requests and duplicate Call-ID/CSeq retransmissions, so
  no second counter flush is needed. Capture and P-CSCF-log triggers exclude
  de-REGISTERs (`Expires: 0`, Contact `expires=0`, or `Contact: *`) and wait
  for the first registration instead.
3. Capture details: pcap on `capture.iface` with `dumpcap` (filter from
   config), xfrm watchdog `docker exec <configured-pcscf> ip -s xfrm state; ip xfrm policy`
   every 1 s appended with timestamps, device log (Android logcat or full
   iOS `idevicesyslog -u <udid> --no-colors`).
4. Wait for trigger: 1st non-de-REGISTER REGISTER observed (tshark on the live
   pcap, or a filtered `[imseption]` P-CSCF log record), then wait
   `post_register_s` (default 10) for the UE's
   follow-up behaviour. Then run `flow.send_message` if present, wait
   `post_message_s`.
5. Stop capture; snapshot final xfrm; collect pcscf log lines with
   `[imseption]`.
6. Oracle (Section 7) -> per-tc JSON; append to `results.csv` and
   `all_cases.json`; write `events.log` lines with timestamps for every
   step (format `[YYYY-MM-DD HH:MM:SS] [*] text`).
7. Post-case quiet period, then next tc.

Any per-tc send, UE-IP lookup, capture, or oracle error records that tc as
`inconclusive` with its error text and continues. A P-CSCF install/readiness
failure aborts the run. Sanity restores the baseline and marks its backup
manifest inactive in a `finally` path, as downlink does.

Run directory: `runs/plmn_<PLMN>/<UE>/<suite-or-case>/<rat>_<timestamp>/` containing
`events.log`, `results.csv`, `all_cases.json`, `final_result.json`,
`pcap/tc_XXXX.pcap`, `xfrm/tc_XXXX.xfrm.txt`, `device_log/tc_XXXX.log`,
`pcscf_log/tc_XXXX.log` (one file per tc), `cases/tc_XXXX.yaml` (the resolved case),
`cases/tc_XXXX.kamailio.cfg` (the rendered snippet).

## 6. Built-in suites

`suites/minimum.yaml` (19 cases, in this order; grouping may reorder
execution):

| id | spec |
|---|---|
| no_ipsec_register | headers: remove Security-Server |
| ipsec_aes_md5 | headers: param Security-Server ealg=aes-cbc, alg=hmac-md5-96; sa: when the UE offers the pair (§17.1) |
| ipsec_aes_sha1 | headers: param Security-Server ealg=aes-cbc, alg=hmac-sha-1-96; sa: when the UE offers the pair (§17.1) |
| ipsec_null_md5 | headers: param Security-Server ealg=null, alg=hmac-md5-96; sa: when the UE offers the pair (§17.1) |
| ipsec_null_sha1 | headers: param Security-Server ealg=null, alg=hmac-sha-1-96; sa: when the UE offers the pair (§17.1) |
| ipsec_3des_md5 | headers: param Security-Server ealg=des-ede3-cbc, alg=hmac-md5-96; sa: when the UE offers the pair (§17.1) |
| ipsec_3des_sha1 | headers: param Security-Server ealg=des-ede3-cbc, alg=hmac-sha-1-96; sa: when the UE offers the pair (§17.1) |
| invalid_ealg_alg | headers: param Security-Server ealg=invalid-ealg, alg=invalid-alg |
| resp_406 | headers: status 406 Not Acceptable |
| resp_420 | headers: status 420 Bad Extension; add Unsupported: sec-agree |
| digest_akav2_md5 | headers: param WWW-Authenticate algorithm=AKAv2-MD5 |
| digest_akav2_sha256 | headers: param WWW-Authenticate algorithm=AKAv2-SHA-256 |
| digest_md5 | headers: param WWW-Authenticate algorithm=MD5 |
| digest_md5_sess | headers: param WWW-Authenticate algorithm=MD5-sess |
| nonce_md5 | headers: param algorithm=MD5; param nonce=random |
| nonce_md5_sess | headers: param algorithm=MD5-sess; param nonce=random |
| 200_before_401 | flow: skip_challenge_reply_200 |
| resp_421 | headers: status 421 Extension Required |
| resp_494 | headers: status 494 Security Agreement Required |

`suites/sms.yaml` (8 cases):

| id | spec |
|---|---|
| sms_downlink_default_port | flow: send_message from 5060 to 5060 protected false (after normal registration) |
| normal_regi_sms_5060_to_port-c | send_message from 5060 to port-c |
| normal_regi_sms_portc_to_port-c | send_message from port-c to port-c |
| normal_regi_sms_5060_to_port-s | send_message from 5060 to port-s |
| normal_regi_sms_portc_to_port-s | send_message from port-c to port-s |
| 200_before_401_sms | flow: skip_challenge_reply_200 + send_message from 5060 to 5060; the MESSAGE is sent as soon as the 200 OK to the first REGISTER is captured (no wait for a full registration, which the bypass never produces) |
| 401_MD5_sms | headers: param algorithm=MD5 + send_message from 5060 to 5060 |
| invalid_ealg_alg_sms | invalid_ealg_alg headers + send_message from 5060 to 5060 |

The baseline `default_probe` of the earlier implementation is the `sanity`
stage, not a suite entry.

`sender.py`: `protected: true` goes through the SMSC HTTP endpoint
(`event_route[xhttp:request]` in `smsc/kamailio_smsc.cfg`) so the message
takes the normal P-CSCF path; the source is `SMSC_FROM_MSISDN` (default
`10000`) and the destination is the UE's MSISDN, so the probe is not sent
from the UE back to itself. A successful SMSC request records `message_sent`.
`protected: false` crafts a raw SIP MESSAGE
and sends it as plain UDP from the host network namespace (not from inside
the pcscf container, whose xfrm policies would ESP-encapsulate it) with the
source IP of the P-CSCF and the requested source port; use a raw socket
(`socket.AF_INET, SOCK_RAW, IPPROTO_RAW`, build IP+UDP) because the P-CSCF
IP is not local to the host namespace. Document the route requirement
(host must route the UE pool via the UPF; `run_core.sh` already enables
forwarding). Destination IP = UE IP from the 1st REGISTER's Via/Contact.

## 7. Oracle (oracle.py)

Input: SIP messages extracted from the pcap with tshark
(`-Y "sip && !gtp" -T json`, with
`-o esp.enable_null_encryption_decode_heuristic:TRUE` so ealg=null ESP payloads
decode), messages marked `via_esp` when decoded from ESP, de-duplicated using
the inner IP tuple, UE-facing ESP metadata, xfrm snapshots taken with
`ip -s xfrm state`, device log, and pcscf `[imseption]` lines. The UE IP comes
from a REGISTER `source=` in the P-CSCF log or the earliest captured REGISTER;
only messages to or from that IP are evidence. Log records with `ts=` carry
that timestamp and merge with captured events in time order. P-CSCF REGISTER
records are primary evidence for authenticated requests and 200 responses
carried inside ESP. A header logged as `<null>` by xlog means ABSENT. tshark
`-T json` nests sub-fields under `*_tree` keys; the parser must take header
values from the plain keys only. Facts (all always computed, JSON booleans/strings):

- `first_register_seen`, `first_register_security_client_{ealg,alg}` (lists
  offered), `first_register_has_sec_agree`, `aka_resync_observed`
- `first_register_final_response` (status code the UE actually received),
  `saw_401_before_first_200`
- `second_register_seen` (the first same-dialog UE REGISTER after the first
  401 with a non-empty Authorization `response=` and no `auts=`; its CSeq is
  greater than the first REGISTER's but need not be exactly CSeq+1),
  `second_register_has_security_verify`, `second_register_over_esp` (an
  ESP-decoded UE-leg request, or a P-CSCF log REGISTER whose source port
  matches `port-c` from the latest Security-Client before its answered 401,
  corroborated by UE-to-P-CSCF ESP with that 401's Security-Server `spi-s`;
  a plaintext UE-leg copy of the same Call-ID/CSeq makes it unprotected),
  `second_register_plain_port`
- `has_200_ok` (200 response with CSeq method `REGISTER`, matching Call-ID,
  and matching CSeq number for a non-de-REGISTER registration)
- `xfrm_sa_present`, `xfrm_ealg`, `xfrm_alg`, `esp_observed` (ESP packets in pcap)
- `ealg_in_2nd_register`, `alg_in_2nd_register`, `auth_algo_in_2nd_register`
- `register_after_first_failure` (any later REGISTER from the UE after a
  non-401 final response), `plain_reregister_without_security_client` (a later
  non-resynchronisation REGISTER that is unauthenticated or lacks both
  `Security-Client` and `Security-Verify`),
  `register_after_first_401_without_security_verify` (any later REGISTER after
  the first 401 with non-empty Authorization `response=` and no `auts=` but
  lacking `Security-Verify`, while the first REGISTER offered `Security-Client`)
- `message_sent`, `message_response_code` (UE's reply to MESSAGE, if any),
  `message_delivered` (a matched UE-leg 200/202 SIP response or configured
  device-log marker)
- `wifi_on_during_run` (Android Wi-Fi was on after reset or immediately before
  analysis; settings values `1` and `2` mean on)
- `ue_log_markers` (configurable regexes matched in device log)

Classification for built-in suites only (custom cases get facts only):
`vulnerable` / `weak` / `compliant_but_unsafe` / `safe` / `inconclusive` using the mapping encoded in
`oracle.py` keyed by case id. `no_ipsec_register` and `invalid_ealg_alg` are
vulnerable if an authenticated 2nd REGISTER (non-empty `response=`) was seen
and was not protected under the `second_register_over_esp` definition, OR if
any later authenticated REGISTER after the mutated 401 lacks
`Security-Verify` while the first REGISTER offered `Security-Client`, OR a
later REGISTER after the first 401 has neither `Security-Client` nor
`Security-Verify`. An initial retry with empty/absent `response=` that
re-offers `Security-Client` and `sec-agree` is safe. An authenticated 2nd
REGISTER with `Security-Verify` is safe only when protected transport is
evidenced by an ESP-decoded UE-leg capture, or by a P-CSCF source-port match to
the latest `port-c` plus the corresponding UE-to-P-CSCF ESP `spi-s`; its
missing `Security-Client` does not make that proven protected request a plain
retry.
`ipsec_*` is weak if `xfrm_sa_present and second_register_seen` with a
deprecated algorithm (`des-ede3-cbc`, `hmac-md5-96`), or for a forced pair the UE
accepted; `ipsec_null_*` and `ipsec_preference_null_*` are `compliant_but_unsafe`
when the UE otherwise registers (200 OK or 2nd REGISTER) over a null-encryption SA; `200_before_401*` vulnerable if
`message_delivered` or `second_register_seen is False and
first_register_final_response == 200` followed by SUBSCRIBE/other
registered-state traffic, counting neither traffic nor a delivered MESSAGE after
the UE abandons that registration (de-REGISTER of its Call-ID, or a later 401 to a
new registration); `resp_4xx` vulnerable if a REGISTER follows the
failure and the first such REGISTER has no `Security-Client`. A 5060 retry
that re-offers `Security-Client` and `sec-agree` is compliant. 1xx responses
are provisional only: they are never `first_register_final_response` values
or failures. `has_200_ok`, runner `final_200_ok`, and `_wait_complete` require
a UE-leg 200 or P-CSCF log 200 matching the registration's Call-ID and CSeq.
Registered-state and MESSAGE evidence is restricted to the UE leg.
`inconclusive` when `first_register_seen` is false or capture is missing.

`final_result.json` keeps the earlier schema: `UE`, `mode`,
`vulnerable_case{...}`, `weak_case{...}`, `compliant_but_unsafe_case{...}` each with `observed`, `values`,
`cases`, plus `observed_from_2nd_register{ealg_values, alg_values,
auth_algo_values}`, plus a new `facts_by_case` map. `all_cases.json` keeps
`updated_at, UE, mode, imsi, total_cases, executed_cases, UE_default_*`
and per-tc `case_id, pcap, tested_parameter (the resolved case dict),
analysis_status (facts), classification`.

## 8. Config files

`config/testbed.yaml` keys: `repo_root`, `core_compose`, `enb_compose`,
`hss_change_streams_compose`, `hss_container`,
`containers` (list to wait for), `pcscf_container`, `icscf_container`, `mme_container`,
`capture: {tool: dumpcap, iface: <name>, filter: ""}`, `timeouts:
{core_ready_s, cx_ready_s, pcscf_warmup_s, pcscf_listen_s, enb_warmup_s, register_wait_s,
post_register_s, post_message_s, quiet_s, cancel_location_wait_s}`
(`pcscf_listen_s`, default 60: how long to wait before a UE reset for the
P-CSCF to listen on TCP 5060 at its own address; a UE that reaches a closed
port gets a TCP RST and some handsets then wait minutes before registering
again. A failed `kamcmd htable.flush` is retried for 10 s before the P-CSCF
is restarted),
`smsc_http_url` (resolved from `.env` as the SMSC xhttp listener,
`http://<SMSC_IP>:7090`, not PyHSS on 8080), `pysim_shell`,
`mongo_container`, `mysql_container`.

`config/ue/<name>.yaml` keys: `name`, `vendor`, `platform: android|ios`,
`adb_serial` / `udid`, `reset_default`, `recovery_registration`,
`backoff_markers: [regex...]`, `reboot_on_backoff`, `log_markers: [regex...]`,
`notes`. There is no `--ue` option: `lib/ue/detect.py` takes the single
attached handset, selects the file whose `adb_serial`/`udid` matches, and
otherwise writes one from `example_<platform>.yaml` named after the model
(`ro.product.model` / `ProductType`, slugged; a serial suffix on collision).

## 9. Tests (must pass with `python3 -m unittest discover -s dl_framework/tests -t .`)

- `test_plmn.py`: 2- and 3-digit MNC realms, IMSI rewrite keeps MSIN.
- `test_cases_lint.py`: both built-in suites lint clean; unknown key,
  invalid `sa` value, `status` with `no_reply`, duplicate id, unsafe literal
  characters (including `{` and `}` in `subst.re`), and non-POSIX ERE
  constructs are errors. `lint --kamailio-check` syntax-checks the baseline
  and each valid input case in one-off containers, and treats `ERROR` or
  `CRITICAL` in Kamailio stderr as failure even when its return code is zero.
- `test_mutator_render.py`: each built-in header case's `apply_ops_text` result
  is compared byte-for-byte with its hand-written
  `tests/golden/<id>.401.txt`; the agreement test compares both the Python
  applier and rendered Kamailio route against those same hand-written goldens.
  Replacements keep their original header position and added headers go at the
  end. The optional `test_posix_emul.py`
  executes each rendered Kamailio route with glibc `regcomp`/`regexec` via
  `ctypes` and compares its result byte-for-byte with those same goldens
  (skipped with a message when libc regex is unavailable). The generated route
  is also checked for each operation and value, ordered `msg_apply_changes()`,
  one sensitive header, no `assign_hf_value`, `remove_hf_idx`, or `while`, and
  no clear `ck`/`ik`. The emulator models the return values and instance/value
  behavior of the textops/textopsx primitives used by the generated route.
- `test_oracle.py`: synthetic message lists for a normal registration, a
  plain re-register after 406, 200-before-401, and a plaintext MESSAGE
  accepted; assert facts and built-in classifications, including empty-response
  retries after 401, timestamp-ordered log-only registration, same-Call-ID
  de-REGISTER 200 matching, and the round-4 reviewed scenario dispositions.
- `test_capture.py`: parses a fixture emitted by real `tshark -T json`, checks
  the null-ESP heuristic and xfrm counter command.
- `test_sender.py`, `test_subscriber.py`, `test_sim_script.py`, and
  `test_runner.py`: verify packet checksums, injected transport requests,
  AUC updates, a fixed pySim script, and capture/flush/reset ordering.
- `test_testbed.py` and `test_report.py`: verify realistic `kamcmd
  cdp.list_peers` readiness output, including already-open peers, SMSC
  URL/container settings, setup readiness before provisioning, Ctrl-C rollback,
  interrupted-setup marker handling, core recreation after failed `compose up`,
  and marker retention when provisioning fails after deleting an old subscriber,
  and observed report values. Runner execution tests drive `run_sanity`,
  `run_downlink`, and `analyze_run` with fakes, including per-tc error
  isolation. `test_kamailio_syntax.py` renders the baseline and all built-in
  cases and runs one-off `kamailio -c` checks when
  `IMSEPTION_KAMAILIO_CHECK=1`; otherwise it skips with a clear reason.

## 10. README contents

Install (deps, USRP, SIM), the three-step flow (setup → sanity → downlink),
full case syntax with one worked custom example, the two suite tables with
`vulnerable` / `weak` / `safe` / `inconclusive` labels and per-case rules, output schema, the
`sa:` vs `headers:` distinction and why `invalid_*` is text-only, the
threat-model note on excluded cases (`sms_downlink_once`,
`403_instead_of_401`), and a troubleshooting section (pcscf restore,
capture iface, raw-socket permissions).

## 11. Implementation and review process

- Implementation is delegated to Codex with model `gpt-6-luna` at reasoning
  effort `xhigh` (`codex exec -m gpt-6-luna -c 'model_reasoning_effort="xhigh"'`).
  Lower effort levels produced only a skeleton and must not be used for this
  contract. Every Codex run receives this file as the contract and must
  record remaining deviations in `dl_framework/DESIGN_NOTES.md`.
- On this host the Codex plugin's bubblewrap sandbox cannot start
  (`kernel.apparmor_restrict_unprivileged_userns=1`), so Codex is invoked
  directly with `codex exec -s danger-full-access` inside the repository and
  is instructed not to run git state changes, container restarts, or
  hardware commands during implementation.
- Code review is performed by a separate Claude Opus 5.5 agent against this
  document: contract coverage per section, correctness of the Kamailio
  renderer versus the pure-Python `apply_ops_text`, oracle logic, safety of
  the pcscf backup/restore path, and absence of secrets in tracked files.
  Findings are fixed before the branch is committed.

## 12. Round-2 binding decisions (override earlier sections where they conflict)

These decisions follow the second code review. Earlier sections must be
reconciled with this one; where they disagree, this section wins.

- **Hook inventory (replaces the "single hook line" wording in §0/§4).**
  `pcscf/route/register.cfg` carries exactly these additions and nothing
  else: at the top of `route[REGISTER]`, the attempt-counter update and
  `route(IMSEPTION_REQ);`; in the 200 branch of `onreply_route[REGISTER_reply]`,
  `route(IMSEPTION_MUTATE_200);` and the `IMSEPTION_STATUS_200;` macro; after
  the WWW-Authenticate ck/ik strip in the 401 branch, `route(IMSEPTION_MUTATE);`
  and the `IMSEPTION_STATUS_401;` macro. The macros exist because
  `change_reply_status()` is rejected inside a helper `route[]` in Kamailio
  6.2.0-dev1 and must be expanded inline in the onreply_route. The tracked
  baseline `pcscf/route/imseption_mutate.cfg` defines both macros as a single
  `xlog`.
- **Attempt counter semantics.** The counter must not count retransmissions
  or de-registrations: keep the last counted `Call-ID/CSeq` per source IP in
  an htable and increment only when the pair changes; do not count a REGISTER
  whose `Expires` header is `0` or whose Contact carries `expires=0`. With
  this rule the runner needs no de-REGISTER re-flush (removes the race and the
  encrypted-de-REGISTER blind spot). `no_reply` and `skip_challenge_reply_200`
  therefore also apply to UDP retransmissions of the same request.
- **Cx readiness.** Readiness is probed with
  `docker exec <pcscf> kamcmd cdp.list_peers` (and the same for the I-CSCF)
  and is satisfied when at least one peer reports state `I_Open` or `R_Open`.
  The log-regex probe is removed (the `Peer ... State` line is LM_DBG and never
  printed at the configured debug level). When `compose up -d` restarted no
  container, readiness is still checked but must pass immediately on an
  already-open peer. `cx_ready_regex` is removed from `testbed.yaml`.
- **ESP-aware capture and oracle.** `_packet_to_message` records
  `via_esp: true` for every SIP message decoded from an ESP frame (null
  heuristic). `second_register_over_esp` is true when the 2nd REGISTER is
  evidenced by the pcscf log or by an ESP-decoded capture and no plaintext
  (non-ESP) copy of it was seen; xfrm byte-counter movement is corroborating,
  not required when the UE's SA is null-encrypted. A REGISTER whose
  Authorization has an empty `response=""` is an initial (unauthenticated)
  REGISTER, never a 2nd REGISTER.
- **Plaintext re-REGISTER rule.** After a mutated non-401 response, any later
  REGISTER from the UE that is seen in plaintext without Security-Client or
  arrives on an unprotected port counts as `plain_reregister_without_security_client`,
  regardless of CSeq or Call-ID. Delete the "CSeq=1-style" wording in §7.
- **200 OK matching.** `has_200_ok` / `final_200_ok` consider only 200
  responses whose CSeq method is REGISTER and whose Call-ID matches the
  registration.
- **Lint and regex dialect.** Values of `set/add/param` and `subst.to` must
  not contain `{`, `}`, `$`, unescaped `/`, or control characters. `subst.re`
  must be a POSIX ERE: reject `(?`, lookarounds, non-greedy quantifiers and
  any backslash-letter class (`\d \w \s \b \D \W \S`); accept only escapes of
  punctuation. `lint --kamailio-check` optionally renders every case and runs
  `kamailio -c` inside a one-off `docker_kamailio` container (skipped with a
  notice when the image is absent).
- **Digest parameter append.** WWW-Authenticate parameters are
  comma-separated: a missing parameter is appended with `, name=value`;
  Security-Server parameters are appended with `;name=value`. Never produce
  `;` inside a Digest challenge or a duplicate parameter when the parameter is
  the first after `Digest `.
- **Runner robustness.** A per-tc failure in sending, UE IP lookup, capture
  or oracle marks that tc `inconclusive` with the error text and continues the
  suite; only pcscf install failures abort. `sanity` restores the baseline and
  marks the manifest inactive at the end exactly like `downlink`.
- **Equivalence test oracle.** The Kamailio-vs-Python agreement test must
  compare both against hand-written golden expected 401 texts per built-in
  header case (`tests/golden/<id>.401.txt`), not against a copy of the
  applier's algorithm. Keep the requirement that the renderer and the applier
  share op parsing.
- **Hygiene.** Remove the ineffective `.env` line from `.gitignore` (the file
  is tracked; the README warning stands). Remove the empty
  `dl_framework/templates/` directory. Container names come from
  `testbed.yaml` everywhere (no `"pcscf"`/`"icscf"` literals).

## 13. Round-3 binding decisions (override §7 and §12 where they conflict)

- **De-registrations are never registrations.** A REGISTER with `Expires: 0`
  or a Contact carrying `expires=0` (including `Contact: *`) is a
  de-REGISTER. It is excluded from the oracle's REGISTER list, from the
  capture trigger (`wait_for_trigger`, `_wait_complete`), from the
  pcscf-log trigger, and from the runner's `first_register` used for
  `send_message` port/Call-ID discovery. The baseline `[imseption]` REGISTER
  log line must include `Expires=$hdr(Expires)` and the Contact header so the
  log-based trigger can apply the same filter.
- **Plaintext re-REGISTER rule (replaces the §12 wording).** After a mutated
  non-401 response, a later unauthenticated REGISTER without Security-Client
  counts as `plain_reregister_without_security_client`; an initial REGISTER
  that re-offers Security-Client and `sec-agree` from port 5060 is correct
  behaviour and is `safe`. An authenticated REGISTER that lacks
  Security-Verify is vulnerable under the authenticated retry rule. A normal
  authenticated 2nd REGISTER with Security-Verify is safe when ESP or matching
  P-CSCF source-port evidence proves protection. The "arrives on an
  unprotected port" clause is deleted.
- **Log evidence of a protected 2nd REGISTER.** A pcscf-log-only record of
  the 2nd REGISTER counts as ESP evidence only when its logged source port
  equals the UE's `port-c` from the latest Security-Client before the answered
  401, the corresponding UE-to-P-CSCF ESP SPI matches that 401's
  Security-Server `spi-s`, and no plaintext copy of that Call-ID/CSeq was
  captured. A logged 2nd REGISTER
  from any other port, or one captured in plaintext, is unprotected. The
  `no_ipsec_register` / `invalid_ealg_alg` vulnerable rule therefore reads:
  an authenticated 2nd REGISTER (non-empty `response=`) was seen and it was
  not protected by this definition, OR any later authenticated REGISTER after
  the mutated 401 lacks Security-Verify while the 1st REGISTER offered
  Security-Client, OR a later REGISTER after the 401 has neither
  Security-Client nor Security-Verify.
- **`kamailio -c` is necessary, not sufficient.** It exits before fixups, so
  `check_cases` and `lint --kamailio-check` must also fail when stderr
  contains `ERROR` or `CRITICAL`, and the syntax test asserts the same.
  `subst.re` must additionally reject `{` and `}`.
- **Setup atomicity.** `.env` rollback must run on every exit path
  (`try/finally` covering `KeyboardInterrupt` and `SystemExit`), and a
  rollback after an attempted core recreation must also recreate the core with
  the restored `.env`, including when `compose up` itself fails (or, if that
  fails, leave a clear message naming the inconsistent state). If provisioning
  fails after the old subscriber was removed, name its IMSI and keep the marker.
  The operator can rerun setup successfully or pass `--clear-marker` after
  manual recovery. A marker file `dl_framework/runs/.setup_in_progress` written
  before the first mutation lets a re-run detect an interrupted setup.
- **Golden test covers the wire order.** `apply_ops_text` must edit headers
  with the same remove/append ordering as the Kamailio route so the goldens
  reflect the route's output. Add a second, optional test that emulates the rendered Kamailio
  route with glibc `regcomp/regexec` via `ctypes` (skipped when unavailable)
  and compares its output to the same goldens byte-for-byte; the reviewer's
  emulation at `/tmp/claude-1000/-home-jm/1cf8f0e8-cee0-4a5f-905f-24a691c9f8a0/scratchpad/r2/posix_emul.py`
  may be adapted into `tests/posix_emul.py`.
- **§0 correction.** The htable declarations live in
  `pcscf/kamailio_pcscf.cfg`, not in `register.cfg`.

## 14. Round-4 binding decisions (override §4, §7, §13 where they conflict)

- **Header replacement primitive.** The Kamailio rendering must not use
  `assign_hf_value`/`remove_hf_value`/`remove_hf_idx` (textopsx indexes count
  comma-separated values, not header instances, and `remove_hf_idx` returns
  true when nothing is found). Each header op is rendered as: read the current
  value into a `$var` (after `msg_apply_changes()`), compute the new value,
  `remove_hf("<hf>")` (removes every instance), `append_hf("<hf>: <value>\r\n")`,
  then `msg_apply_changes()` so the next op reads the materialised value. No
  `while` loops in generated code.
- **Faithful emulation.** `tests/posix_emul.py` must model the textops/textopsx
  functions actually used, with their real return semantics and value-vs-
  instance behaviour, and the emulation test must compare the rendered route's
  result with the goldens byte-for-byte for all 14 header cases. The
  reviewer's faithful model at
  `/tmp/claude-1000/-home-jm/1cf8f0e8-cee0-4a5f-905f-24a691c9f8a0/scratchpad/r4/faithful.py`
  is the reference.
- **Unauthenticated retry after a mutated 401 (F5).** An initial REGISTER
  (empty or absent `response=`) that re-offers Security-Client and `sec-agree`
  after the mutated 401 is correct behaviour and `safe`. The
  "lacks Security-Verify" clause of §13 applies only to REGISTERs that carry a
  non-empty Authorization `response=` (authenticated REGISTERs). A later
  unauthenticated REGISTER without Security-Client is
  `plain_reregister_without_security_client` and `vulnerable`. A normal
  authenticated 2nd REGISTER without Security-Client remains safe when it has
  Security-Verify and ESP or matching P-CSCF source-port evidence; without
  that protection, the authenticated 2nd REGISTER rule makes it vulnerable.
- **Log ordering (F3).** Every baseline `[imseption]` log line carries
  `ts=$TV(Sn)`; the log parser orders REGISTER and reply records by that
  timestamp (falling back to line order), never replies-before-requests.
- **200 OK matching (F4).** A REGISTER's 200 is matched by Call-ID AND CSeq
  (number and method), in the oracle and in `_wait_complete`.
- **Setup residual gaps.** If `compose up` itself fails, rollback restores
  `.env` and attempts `compose up` with the restored `.env` once, reporting
  the outcome; if provisioning fails after the old subscriber was removed,
  the error message must state that the old subscriber was deleted and name
  the IMSI, and the marker stays until the operator re-runs `setup`
  successfully or passes `--clear-marker`.

## 15. Round-6 binding decisions (first hardware run; override §2.2, §7, §12-§14 where they conflict)

The first real sanity run (Galaxy S22, 00101 SIM) failed although the UE
registered. Root causes, all verified on the saved run:
`capture.iface: any` records every UE packet six times (three GTP legs, two
veth directions) plus the internal P-CSCF/I-CSCF/S-CSCF hops; the UE sent an
AKA SQN-resync REGISTER (`auts=`, plaintext, no Security-Verify) before the
protected REGISTER; and the oracle matched the wrong 401 and the wrong 2nd
REGISTER.

- **Capture view.** Keep `iface: any`. `capture.extract_sip` drops
  GTP-encapsulated copies (`!gtp`), enables the null-ESP heuristic as before,
  records each message's `ip.id`, and de-duplicates by
  `(ip.src, ip.dst, ip.id, transport, sport, dport)` taken from the inner/last
  IP layer (IPv6: `(src, dst, ports, Call-ID, CSeq, method/status, Via branch)`
  within 50 ms). It must not assume a fixed number of copies. TCP-carried SIP
  must read CSeq from the SIP header, never from `tcp.seq`.
- **UE leg only.** `oracle.analyze` and `runner._sanity_checks` take `ue_ip`
  (from the pcscf log REGISTER `source=` field, else the earliest captured
  REGISTER) and use only messages whose src or dst is `ue_ip`. Internal Mw
  hops are never evidence, including for registered-state traffic
  (SUBSCRIBE/NOTIFY) and MESSAGE delivery.
- **Authoritative evidence.** (a) The 401 the UE received is the UE-bound
  P-CSCF 401 (plaintext, post-mutation). (b) The 1st REGISTER is the UE-leg
  plaintext copy. (c) The authenticated 2nd REGISTER is, in order of
  preference: a plaintext UE-leg copy (then it is unprotected), a null-ESP
  decoded UE-leg copy, or the pcscf log REGISTER record (UE-only by
  construction), corroborated by a UE-to-P-CSCF ESP packet whose SPI equals
  the answered 401's Security-Server `spi-s`. (d) The 200 is the UE-leg
  plaintext 200, else the pcscf log `reply status=200` for that Call-ID and
  CSeq.
- **AKA resync.** A REGISTER whose Authorization carries `auts=` is a
  resynchronisation request, not an authenticated REGISTER: it is never the
  2nd REGISTER, never counts for `register_after_first_401_without_security_verify`
  and never counts as unprotected. The 2nd REGISTER is the first UE-leg
  REGISTER of the same dialog after the first 401 whose Authorization has a
  non-empty `response=` and no `auts=` (equivalently, the one answering the
  nonce of the last 401 before it). This replaces "CSeq equals first plus one"
  in §7 and §2.2. Sanity records `aka_resync_observed` in the facts and the
  events log and still passes.
- **Latest Security-Client.** Over-ESP proof, SMS destination ports
  (`port-c`, `port-s`) and the log fallback use the Security-Client of the
  latest UE REGISTER that precedes the answered 401, not the first REGISTER's.
- **Responses.** 1xx responses are never a final response and never a
  failure (`first_register_final_response`, `failure_index`,
  `register_after_first_failure`). `has_200_ok`, `final_200_ok` and
  `_wait_complete` accept a UE-leg 200 or a pcscf log 200 for the
  registration's Call-ID and CSeq.
- **Log merge.** pcscf log records carry `time` (parsed from `ts=`) so the
  merge with captured messages is time-ordered; `logged_events` must not drop
  a log record merely because an internal-hop copy exists (internal copies are
  filtered out first).
- **Sanity evidence on disk.** `sanity` writes the pcscf `[imseption]` lines
  to `<run_dir>/pcscf_log/sanity.log`.
- **Device state.** Android `reset` first runs a best-effort
  `adb shell svc wifi disable` (failure is a warning), never restores Wi-Fi,
  re-reads `settings get global wifi_on` after the reset and before analysis,
  and records `wifi_on_during_run` plus a warning that names Samsung's
  "Turn on Wi-Fi automatically" setting when Wi-Fi is on (values 1 and 2 mean
  on). The device log starts fresh per case (`logcat -c` before capture, or
  `-T` the start time) so markers cannot match earlier cases.
- **Provisioning.** No change this round: PyHSS keeps its SQN. The oracle
  must handle both with and without resync.
- **Regression fixtures.** Add the first real run as a fixture, scrubbed of
  the device IMEI (`urn:gsma:imei:...`), subscriber identities, and auth
  material: the UE-leg and internal SIP packets as tshark `-Y sip -T json`
  output (gzipped), UE-facing ESP SPI metadata, and the nine pcscf
  `[imseption]` log lines. Source files: `fixture_sip_esp3.pcapng` and
  `pcscf_imseption.log` in the scratchpad (paths in the task prompt).
  Assertions: sanity PASS; the checked 401 is the UE-bound one; the 2nd
  REGISTER is CSeq 3 from port 6602 with Security-Verify;
  `first_register_final_response == 401`; the resync REGISTER is not
  authenticated; `registered_state_traffic_after_200 == False`;
  `no_ipsec_register` and `invalid_ealg_alg` are `safe`; the six copies of a
  UE packet collapse to one.

## 16. Profile-conformance sanity check (paper §VI sanity check, automated)

Sanity now has two parts: (1) registration completed (the existing seven
checks), and (2) profile conformance: the observed registration is compared
with the statically expected IMS security profile for the SIM's PLMN, using
exactly the rules of the IMSeption paper's firmware analysis. This section is
binding for the `profile` subcommand, the vendor field, and the sanity output.

### 16.1 Vendor

- `config/ue/<name>.yaml` gets `vendor: samsung | pixel | apple`. For Android
  profiles the runner reads `adb shell getprop ro.product.manufacturer` and
  warns when it disagrees. A global `--vendor` CLI option may override the
  profile value. Missing vendor = `unknown` (profile conformance is skipped
  with a notice).
- `samsung` and `apple` (16.5) get automatic expectations. `pixel` reports
  profile conformance as `UNKNOWN`.

### 16.2 `profile` subcommand (Samsung)

- `profile pull`: read over plain `adb shell` (no root, no `su`):
  `ro.build.fingerprint`, `ro.build.PDA`, `ro.product.model`,
  `ro.csc.sales_code`, `persist.sys.omc_etcpath`; copy
  `pm path com.sec.imsservice` (the APK; `imsprofile.json`, `mnomap.json`,
  `imsswitch.json` and the other `res/raw` files are extracted from it on the
  host), `/system/etc/apns-conf.xml`,
  `/optics/configs/carriers/<CSC>/conf/customer.xml` and
  `/prism/etc/carriers/<CSC>/imsupdate.json` when present. Store them under
  `runs/profiles/<model>_<PDA>_<CSC>/` in the FirmwareAnalysis layout
  (`core/`, `apk_resources/`, `apn_pdn/`, `csc_omc/`) with a manifest of
  SHA-256 and source paths. These are vendor binaries: they live only under
  the gitignored `runs/` and are never committed.
- Cache key: build fingerprint + CSC + SHA-256 of the APK. `sanity` calls the
  pull/analyze step automatically when the cache is missing or stale; the
  user does not need to run it separately.
- `profile analyze [--dir <extracted dir>]`: produce
  `expected_profiles.json/csv` for every carrier profile, following the
  paper's Samsung rules (Table V and the TABLE III evidence):
  - Carrier profile population: `imsprofile.json` rows with effective
    `pdn=ims` after the DEFAULT merge, excluding the `DEFAULT` object itself
    and the structural exclusions of the paper (Default/Unknown fallbacks,
    `TS32_DEFAULT`, MCC 001/901/999). Every exclusion is listed with its
    reason in the output.
  - Field-level fallback: a field absent from the carrier row inherits the
    value of the `DEFAULT` object in the same `imsprofile.json`; record the
    origin of each field (`explicit` or `default`). Never hard-code the
    DEFAULT values; read them from the file.
  - Classification per profile, exactly as in the paper: `vulnerable` when
    effective IPsec is disabled; `weak-only` when all ESP candidates are weak;
    `weak-candidate` when at least one weak and one non-weak candidate are
    offered; weak = `null` encryption, `des-ede3-cbc`, `hmac-md5-96`; plus
    `explicit` vs `default/fallback` according to whether a security field
    was inherited.
  - Carrier selection: forward resolution through `mnomap.json`
    (`mccmnc`, `subset`, `gid1`, `gid2`, `spname`; strip `@BLOCKGC` and the
    `:<sub>` suffix semantics as the FirmwareAnalysis tools do).
- `profile show (--plmn <PLMN> | --mno <name>) [--gid1 ..] [--spn ..]`
  prints the expected row(s) with field origins.
- Regression against the paper: with
  `IMSEPTION_FIRMWARE_ANALYSIS=<path to the firmware analysis checkout>`
  set, a test runs `profile analyze` on
  `Samsung/extracted/sm_s938_series/SM-S938N_KOO_S938NKSSACZE1` (its
  `imsprofile.json` is byte-identical to the XAA baseline used by
  `tools/generate_paper_classification_breakdown.py`) and asserts Table V(B)
  for Samsung: 607 profiles; explicit vulnerable 0, weak-only 16,
  weak-candidate 27; default/fallback vulnerable 65, weak-candidate 488; and
  Table V(A) defaults (IPsec off; null, des-ede3-cbc, aes-cbc; hmac-md5-96,
  hmac-sha-1-96; AKAv1-MD5). The test is skipped when the variable is unset.
  The FirmwareAnalysis tools and CSVs are reference material only; IMSeption
  must not import them.

### 16.3 Expectation and comparison in sanity

- Expected profile for the run: resolve the SIM's PLMN (from `.env`), GID1
  and SPN (from the UE when readable) through 16.2. If the PLMN falls in an
  excluded class or has no mnomap entry, there is no expectation: report
  `profile: UNKNOWN (PLMN <x> is outside the analyzed profile population)`.
  No profile-level fallback rules (Default/GoogleGC/TS32_DEFAULT selection)
  are modelled; they are outside the paper's population.
- Runtime selection (Samsung): parse `adb shell dumpsys secims` for the latest
  `SIM PLMN`, `mSimMno`, `OMC_CODE`, `OMCNW_CODE`, `mnoname`, the
  `content://com.sec.ims.settings/profile/<id>` profile id, the lab-SIM state
  and ISIM validity (`INVALID_ISIM`, `impi:<null>`). Record them in
  `sanity.json` and in the terminal output. If the runtime-selected carrier
  differs from the static expectation, record
  `profile_selection_mismatch` (a model gap), and keep the static expectation
  as the comparison basis unless `--expect-runtime-profile` is given.
  Unreadable dumpsys = runtime selection `unknown`, never a crash.
- Comparisons (each PASS / MISMATCH / UNKNOWN, printed with the field origin):
  `ipsec` (effective IPsec on ⇔ sec-agree + Security-Client offered),
  `offered_ealg` (set equality with expected encryption candidates),
  `offered_alg` (integrity candidates), `regi_algo` (Authorization/WWW-
  Authenticate algorithm, AKAv1-MD5 vs AKAv2), and the expected classification
  label. A value that is missing in both the carrier row and DEFAULT is
  UNKNOWN.
- Verdict: `FAIL` if registration failed; `MISMATCH` if registration passed
  but any profile comparison is MISMATCH; `PASS` otherwise. When no
  expectation exists, the verdict is `PASS` with the qualifier
  `registration only`. `downlink` accepts PASS and MISMATCH (MISMATCH prints a
  warning and is stored in `all_cases.json`), refuses FAIL unless `--force`.
- Final line: `sanity check finished with <VERDICT>` plus the qualifier when
  present.

### 16.4 Setup warnings

- Samsung: when the target PLMN is one of the lab/test PLMNs that the
  device's `mnomap.json` maps to `LABSIM` (fall back to the built-in list
  `00101, 001001, 001010, 00101f, 99999, 999999` when no profile cache
  exists), `setup` prints:
  `WARNING: samsung: PLMN <x> is a lab-SIM PLMN; the IMS profile follows the
  device CSC network operator and a lab-SIM flag is set. To emulate a carrier,
  set the SIM to that carrier's PLMN.` Do not mention other test profiles.
- No such warning for `pixel` or `apple` (no verified rule).

### 16.5 Apple expectations

The carrier and country bundles of the firmware the paper analysed ship with
the framework as derived records, and the expectation is built from them. The
handset's own firmware is only consulted when `source: file` points at an
extracted directory. Fetching the firmware the iPhone happens to run is not
part of sanity: it costs a multi-gigabyte IPSW per build, and the paper's
analysis is of the baseline.

- Identity from the device: `ideviceinfo` `ProductType` and `BuildVersion`,
  `HardwareModel` (`V59AP` -> board `V59`; `profile.board` overrides it) and
  `CarrierBundleInfoArray` (`CFBundleIdentifier`, `CFBundleVersion`, `MCC`,
  the entry whose `Slot` matches `sim_slot`). Bundle files are not readable
  over libimobiledevice.
- Values, as in the paper's iOS analysis (`tools/analyze_ios_imsprofile.py`):
  `IMSConfig.Signaling` keys `UseIPSec`, `SecurityAgreementEalgs`,
  `SecurityAgreementAlgs`, `DefaultAuthAlgorithm`,
  `EnforceIPSecSetupCompletionCheck` and `DefaultRemoteSipPort` (the P-CSCF
  port, no default: unknown unless a bundle sets it; KT_kr V59 sets 5080) of
  `carrier.plist`, overlaid by every
  `overrides_*.plist` whose name contains the board (`(^|_)<board>(_|$)`),
  then the country bundle whose `SupportedCountryIds` lists the SIM's MCC,
  then the ImsPrefs defaults confirmed for 23E261 (`IOS-PD-23E261-01`; the
  enforcement default also on 23F84). Field sources are `carrier`,
  `override`, `country (<bundle>)`, `default`. Only
  `EnforceIPSecSetupCompletionCheck` is set by country bundles (South Korea
  from 26.5, United States from 26.4); without country bundles it is
  `unknown`, not the default.
- The shipped records in `imseption/profiles/apple/*.json` were produced by
  `apple.export()` from the paper baseline IPSW; every record was checked
  against the paper's `bundle_policy.csv` (683/683 identical), and the file
  carries the country-bundle signaling per MCC.
- `basis` names the firmware the expectation was built from, as Apple names it
  (`<ProductType> <version> (<build>)`, e.g. `iPhone17,5 26.4.2 (23E261)`).
  `basis_notes` lists each way the handset differs from it: another firmware,
  or another carrier bundle version. `passes()` lets a mismatch warn rather
  than fail under `strict` whenever `basis_notes` is non-empty, because the
  difference may be the firmware rather than the handset.
- Observation: `enforce` is the `Enforce IPSec` value in the device log line
  `received Reg 200 OK. EnableIPSec: <bool>, Enforce IPSec: <bool>` (iOS 26 and
  later; absent on older iOS, then `unknown`). A field neither expected nor
  observed (e.g. `enforce` on Android) is not reported.
- Not yet modelled: the ImsPrefs defaults of builds other than 23E261/23F84
  are taken as the 23E261 values.

## 17. Round-9 binding decisions (algorithm-mismatch cases; plaintext MESSAGE delivery)

### 17.1 IPsec algorithm cases test mismatch fallback

- Intent (author's clarification): the six minimum-suite IPsec combination
  cases (`{aes-cbc, null, des-ede3-cbc} x {hmac-md5-96, hmac-sha-1-96}`) test
  how the UE reacts when the network's 401 Security-Server names an algorithm
  the UE did NOT offer (e.g. a SKT_KR-profile UE that offers only
  `aes-cbc`/`hmac-sha-1-96`). They must therefore be header-level forced
  values: `headers: [param Security-Server ealg=<x>, param Security-Server
  alg=<y>]`, not `sa:`. `ims_ipsec_pcscf` only picks from the UE's offers
  (`sec_agree.c`), so `sa:` cannot create a mismatch; the P-CSCF SA keeps the
  negotiated (offered) algorithms and the 401 text disagrees with it.
- Keep the case ids (`ipsec_aes_md5`, ..., `ipsec_3des_sha1`).
- Amended 2026-10-26 (author): a combination equal to one of the UE's offered
  pairs cannot be a mismatch, and as 401 text alone it only describes an SA
  the P-CSCF never installs. `downlink` therefore reads the offered pairs from
  the sanity record (`facts.first_register_security_client_pairs`) and runs
  each such case as `sa:` with that pair (DW1 acceptance, `ipsec_mode:
  preference`); pairs not offered stay header-level (`ipsec_mode:
  mismatch`). This replaces the separate `suites/ipsec_preference.yaml` and
  the `forced_matches_offer` control, which remains only for runs without a
  sanity record (`--force`). The UE-bound 401 must carry the preferred pair,
  otherwise `inconclusive` (`preference_not_applied`); the result is `weak`
  when the UE's second REGISTER uses an SA with a deprecated algorithm, else
  `safe`. An `sa:` pair the UE did not offer at test time is
  `not_applicable` (reason in facts), never `safe`.
- Upstream `ims_ipsec_pcscf` (`parse_sec_agree`) ignores the preference when
  both `ipsec_preferred_ealg` and `ipsec_preferred_alg` are set and keeps the
  last alg and ealg of the Security-Client header. `ims_base` therefore
  applies `patches/ims_ipsec_pcscf-sec-agree-preferred-mechanism.patch`, which
  judges each mechanism on its own and keeps the first one matching every
  preference (otherwise the last one, as upstream).
- Oracle for the forced (mismatch) cases, from the first mutated 401 on:
  - `vulnerable`: a later UE REGISTER is sent in plaintext without
    Security-Client and without Security-Verify, or an authenticated REGISTER
    arrives unprotected (DV5 class);
  - `weak`: use the forced-algorithm evidence defined in §18. The earlier
    round-9 interpretation based on SA byte growth or a Security-Verify echo
    from the P-CSCF log is superseded;
  - `safe`: no further REGISTER, or a renegotiating REGISTER that re-offers
    Security-Client, with no plaintext fallback;
  - `inconclusive`: required capture evidence is missing, or the forced pair
    did not reach the UE in the 401 (`mutation_not_applied`).

### 17.2 Plaintext MESSAGE delivery path

- Route once per run, not per case: at host preparation (sanity and
  downlink), read `PCSCF_IP`, `UE_IPV4_IMS`, `UPF_IP` from `.env` and run
  `sudo -n ip route replace <UE_IPV4_IMS> via <UPF_IP>` (sudo is authenticated
  during host preparation). Verify with `ip route get <first host of UE_IPV4_IMS or the
  UE IP>` that the next hop is `UPF_IP`; log the result. If verification
  fails, sms cases with `protected: false` are skipped as `inconclusive`
  with `delivery_path_unavailable`; other cases continue. The route is left in
  place (harmless) and printed so the operator knows it exists.
- Root only for the sender: the raw-socket send runs through a small helper
  invoked as `sudo -n python3 -m dl_framework.lib.sender_cli ...` (or the venv
  interpreter given by `sys.executable`); the framework itself is not run as
  root. A missing/expired sudo credential yields `inconclusive` with a clear
  message, not a crash.
- TCP: if the UE's first REGISTER used TCP, the plaintext MESSAGE goes over a TCP
  connection opened from `PCSCF_IP` inside the P-CSCF container (`docker exec -i
  <pcscf_container> python3 -c ...`, no sudo). Its IP ID is the container kernel's,
  so the delivery check below matches it on Call-ID/CSeq alone.
- Delivery evidence per case: after injecting, the oracle checks the capture
  for the injected MESSAGE (match Call-ID/CSeq/ip.id) inside GTP-U whose outer
  destination is `SRS_ENB_IP` from `.env`, with matching inner IPs. Record
  `message_injected_on_gtp`. If the MESSAGE never appears on that leg,
  classify `inconclusive` with `delivery_not_observed` instead of `safe`.
  Note that §15 drops GTP copies for SIP evidence; keep a separate lookup for
  this delivery check.
- Rejected alternative (documented in DESIGN_NOTES): sending from inside the
  pcscf network namespace — bind conflicts with Kamailio's 5060/protected
  ports and xfrm policies would ESP-encrypt the port-c -> port-s case.

## 18. Round-10 binding decisions (forced-algorithm evidence; delivery leg)

Overrides §17.1's evidence wording and §17.2's leg check.

- **Forced value reached the wire.** For forced cases, the UE-bound 401
  (P-CSCF -> UE, UE leg) must carry the forced `ealg`/`alg` in Security-Server.
  If it does not, classify `inconclusive` with `mutation_not_applied`.
- **Primary acceptance evidence.** After the forced 401, the UE sends ESP to
  the P-CSCF on the 401's Security-Server `spi-s` (UE-leg ESP in the capture,
  `esp.spi` equals `spi-s`) and the P-CSCF does not log a decrypted 2nd
  REGISTER for that dialog => `weak` with `forced_algorithm_accepted` and
  evidence `ue_esp_on_forced_sa_undecryptable`. This covers ealg-only
  mismatches, where the kernel fails the padding check and no integrity
  counter moves (esp4.c), and alg mismatches, where the kernel drops the packet
  before counting bytes (xfrm_input.c).
- **Corroborating evidence only.** An increase of the P-CSCF inbound SA's
  `failed` counter (iproute2 prints `stats:` then
  `replay-window N replay N failed N`; that is the counter name to parse) on
  `spi-s`, without requiring byte growth. An SA new since the first snapshot
  has baseline 0 failures. Missing `stats:` output is unavailable evidence,
  not an observed zero. A null-ESP REGISTER decoded from the capture that uses
  the forced values also counts as primary evidence.
- **Not evidence.** A Security-Verify that echoes the forced Security-Server
  text in the P-CSCF log: echoing is required behaviour and the P-CSCF only
  logs what it could decrypt with the offered algorithms. Only an echo decoded
  from captured ESP counts.
- **Offer parsing.** A Security-Client mechanism without `ealg` means
  `ealg=null` (TS 33.203). Merge multiple Security-Client header lines (and
  comma-separated mechanisms) in both capture and log parsing.
- **Delivery leg.** `extract_gtp_sip` runs tshark with
  `--no-duplicate-keys` so the outer and inner IP headers are both visible;
  the injected MESSAGE counts as delivered toward the eNB only when an outer
  header has destination `SRS_ENB_IP` (from `.env`) and the inner header
  matches (src `PCSCF_IP`, dst UE IP, ip.id / Call-ID / CSeq).
- **sudo freshness.** Before each unprotected MESSAGE send, run
  `sudo -n -v` to refresh the cached credential; on failure classify
  `inconclusive` with `sudo_credential_expired`. Host-route commands also use
  `sudo -n` and report the actual failure reason. The initial interactive
  `sudo -v` remains part of host preparation.
- **Sender helper.** Pass values as `--name=value` so a body starting with
  `-` works; derive the returned Call-ID/CSeq from the built message, not a
  constant; remove the unused `sock_factory` parameter path or wire it.

## 19. iPhone (iOS) automation

Binding for the iOS driver, the network-initiated reset, recovery from iOS
registration back-off, and iOS logs/provenance. Applies on top of the
`IMSeption-fast` htable case switching (no P-CSCF restart per case).

### 19.1 Network-initiated reset via HSS Cancel Location (no patched MME)

- Open5GS v2.8 HSS sends a Cancel-Location-Request with
  `CLR-Flags = REATTACH_REQUIRED | S6A_INDICATOR` when a subscriber document's
  `request_cancel_location` field changes to `true`
  (`src/hss/hss-context.c` change-stream handler, `src/hss/hss-s6a-path.c`);
  the MME then sends NAS Detach Request with "re-attach required"
  (`src/mme/mme-s6a-handler.c`). This replaces the earlier patched MME image
  and trigger file.
- Requirements, applied by the framework (new hook points outside
  `dl_framework/`, documented in §0): MongoDB runs as a single-node replica set
  (`--replSet rs0` on the `mongo` service, idempotent `rs.initiate` at
  `core up`), the HSS `db_uri` connects to it, and `hss.yaml` enables
  `use_mongodb_change_stream: true`. `core status` reports whether change
  streams are active. Prefer a compose override file / env-driven init change
  so that plain upstream usage stays unchanged; record the choice in
  DESIGN_NOTES.
- Reset primitive `reset: cancel_location`: set `request_cancel_location` to
  `false` (no CLR is sent for false), then `true`; the HSS log
  (`Cancel Location Requested`) confirms only that a CLR was sent. Delivery is
  confirmed by a captured S1AP DownlinkNASTransport carrying a Detach Request
  or an MME log line naming that IMSI and the detach. If neither appears within
  `cancel_location_wait_s`, fail with `cancel_location_not_delivered`. Leave the
  field `false` afterwards.
- On 5G SA (`ran: nr`) the same primitive is the AMF network-initiated
  deregistration (`lib/deregistration.py`): POST `DeregistrationData`
  `{deregReason: REREGISTRATION_REQUIRED, accessType: 3GPP_ACCESS}` to
  `namf-callback/v1/imsi-<IMSI>/dereg-notify` on `AMF_IP:7777` (the testbed
  UDM never sends it). Delivery = a captured NGAP 5GMM Deregistration request
  (UE terminated, message type 0x47). Open5GS acts only on CM-CONNECTED UEs, so
  after `cancel_location_wait_s / 2` without it, ping the UE address from the
  latest P-CSCF REGISTER record (paging) and post once more. HTTP 404 (no UE
  context) or no delivery after the second attempt falls back to the
  airplane-mode prompt with a warning; it is not a case failure.
- iOS default reset becomes `cancel_location`; Android keeps `airplane` as the
  default and may opt in with `reset: cancel_location`. The old
  `mme_detach` (MME restart + prompt) remains as a fallback.

### 19.2 iOS registration back-off

- Detection: the iOS syslog lines that signal IMS registration back-off
  (seen in the earlier framework: `choosing actual wait time in range [240`
  and `Not clearing throttling on interface change`) are configurable regexes
  in the UE profile (`backoff_markers`).
- Prevention: optional `recovery_registration: after_failure | never`
  (iOS default `after_failure`). After a case whose outcome left the UE
  unregistered (no 200 OK to a non-deregistration REGISTER), the runner
  activates the baseline (no mutation) via the htable switch, triggers
  `cancel_location`, and waits for a successful registration before the next
  case. Record it in `events.log` and `all_cases.json`.
- Recovery when back-off is detected: (1) if `ios.reboot_on_backoff` is true,
  run `idevicediagnostics restart`, wait for the device to reappear
  (`idevice_id -l`) and for an IMS REGISTER; (2) otherwise, or if that fails,
  print one clear operator prompt ("toggle airplane mode on the iPhone, then
  press Enter") and continue. The affected case is `inconclusive` with
  `ios_registration_backoff`.
- When a case fails, activate the baseline before back-off recovery; then run
  the `cancel_location` reset and wait for a successful REGISTER. Any baseline
  activation outside the normal case path clears cached install state so the
  next case installs its mutation again. See §20 for binding order and evidence.

### 19.3 iOS logs, preflight and provenance

- Capture the full device syslog with `idevicesyslog -u <udid> --no-colors`
  to `device_log/` (no grep at capture time). Stop cleanly; per-case files.
  Analysis filters by process/tag (`CommCenter`, IMS-related) when needed.
- Preflight: `idevice_id -l` contains the profile's `udid` (if empty, use the
  only attached device and warn when several); `idevicepair validate`;
  `ideviceinfo` for `ProductType`, `ProductVersion`, `BuildVersion`, and
  carrier bundle information when available. Missing libimobiledevice tools
  produce one clear message naming the package (`libimobiledevice-utils`).
- Carrier bundle provenance tries `CarrierBundleInfoArray` before
  `CarrierBundleInfo`.
- Record device provenance (platform, model, OS build, carrier bundle) in
  `sanity.json` and `all_cases.json` for both platforms (Android:
  `ro.product.model`, `ro.build.fingerprint`).
- Initial attach: if no REGISTER is seen for the IMSI within the wait budget
  at sanity start, prompt the operator once to take the iPhone out of
  airplane mode / select the test network, then continue.
- UE profile example `config/ue/example_ios.yaml`: `vendor: apple`,
  `platform: ios`, `udid`, `reset_default: cancel_location`,
  `recovery_registration: after_failure`, `backoff_markers`,
  `reboot_on_backoff`.

## 20. Round-12 binding decisions (iOS recovery order, change-stream readiness, reset confirmation)

Overrides §19 where they conflict.

- **Recovery order.** After a failure-inducing case, first activate the
  baseline (htable `active 0`, or the install fallback), then run back-off
  recovery (reboot / operator prompt) if markers were seen, then the
  cancel_location reset and the wait for a successful registration.
- **State after recovery.** Any baseline activation outside the normal
  per-case path invalidates the installed state: reset `previous_fingerprint`
  and `installed_group` so the next case re-installs its mutation/dispatch.
- **Change-stream readiness at `core up`.** With the gate on: initiate the
  replica set, wait until `rs.status()` reports PRIMARY, then check the HSS log
  for `Change Streams are Enabled.`; if absent (or `Change Stream Error` is
  present) restart the HSS container and check again; fail `core up` with a
  clear message if it is still not enabled. `core status` parses the indented
  `use_mongodb_change_stream: true` under `hss:` and reports whether the HSS
  log says enabled, error, missing, or unavailable.
- **Reset confirmation.** The HSS log line only proves a CLR was sent. A
  reset counts as delivered only on per-packet evidence of a downlink NAS
  Detach Request (S1AP DownlinkNASTransport, MME -> eNB) or the MME log line
  for the detach to that IMSI. Without it within `cancel_location_wait_s`,
  classify the case `inconclusive` with `cancel_location_not_delivered`
  (during recovery: stop waiting early, mark recovery failed with that
  reason). Detach detection must be per packet, never across packets.
- **Recovery evidence.** Recovery success uses the same evidence as sanity:
  capture plus the P-CSCF `[imseption]` log (a log-only 200 for the
  authenticated REGISTER counts). A failed recovery records its reason and
  stops later cases from running.
- **Remaining details.** The reboot path uses the remaining time budget. A
  case that raised (tc error) also triggers recovery registration. Reports
  preserve the first `inconclusive_reason` for compatibility and accumulate
  every reason in `inconclusive_reasons`.

## 22. Mutation at the eNB (compromised-eNB threat model)

Overrides §0's emulation point, §12's hook list for `mutate_at: enb`, §15's
evidence source and §17/§18's delivery leg. The P-CSCF path is unchanged and
still selected by `mutate_at: pcscf` (testbed profile) or `--mutate-at pcscf`.

### 22.1 Where the attacker runs

`lib/enb/` is the attacker. `enb.start()` runs one container per test case that
joins the **network namespace of the RAN container** (`--network
container:<srsenb|srsgnb>`, `NET_ADMIN` + `NET_RAW`). Two iptables rules put
every GTP-U packet of that node into netfilter queues — `INPUT` (arriving from
the core) and `OUTPUT` (leaving toward the core) — and `lib/enb/nfq.py` reads
them. The engine returns a verdict per packet: accept it, accept a rewritten
one, or drop it. The container is removed when the case ends, which restores
the node to carrying traffic unchanged.

This is exactly the access a compromised eNB has: the radio-layer keys make the
UE's packets plaintext to it. The engine therefore holds **no IMS key and no
core state**; everything it knows (UE address, ports from `Security-Client`,
the transaction of each reply) it read off packets that crossed it.

### 22.2 What it may touch

- Replies to a REGISTER before IPsec protects them (the 401, and a 200 that
  closes an unprotected registration): rewritten with the same
  `mutator.apply_ops_text()` the P-CSCF path renders into Kamailio, so a case
  produces the same bytes either way.
- `no_reply`: the reply is dropped. Over TCP the engine acknowledges the
  withheld bytes in the UE's name, or the core retransmits forever.
- `skip_challenge_reply_200`: the challenge is dropped and a 200 OK is forged
  from the UE's own REGISTER, carrying `mutator.REGISTRATION_200_HEADERS`.
- `send_message`: a plaintext SIP MESSAGE is originated toward the UE from the
  P-CSCF's address, over UDP or over a TCP connection the engine opens in the
  P-CSCF's name. It is never relayed through the IMS core.
- Nothing inside ESP, and no IPsec-protected message, is read or written.

A case's `sa:` preference is **not** an attacker action: it is the testbed
network choosing the algorithms it offers, so it stays a P-CSCF modparam in
both modes (`_ipsec_mode()` is unchanged).

### 22.3 TCP

A rewritten reply changes the length of the downlink byte stream, so `TcpFlow`
keeps the edits of each connection and shifts every later downlink sequence
number, translating the UE's ACK and SACK blocks back into the core's numbering
on the way up. A reply the core writes across segments is held until the
segment that completes it arrives, then delivered as one rewritten segment at
the first one's sequence; a reply whose rest never comes is given back after
eight tries rather than stalling the core. A retransmitted segment is
reconstructed from the edits its byte range covers, because TCP coalesces segments when it retransmits: a
retransmission carrying a rewritten reply plus the message after it is
delivered as the rewritten reply plus that message. One that covers only part
of an edit cannot be reconstructed; it is dropped and acknowledged in the UE's
name, so the core stops resending it. Carrying such a segment on would put the
original bytes at the sequence the UE is waiting on and undo the case. The UE's
uplink stream is reassembled so a REGISTER split over segments is still read.

### 22.4 Evidence

- The engine taps every UE packet it handles — after mutation downlink, as sent
  uplink — into `pcap/tc_NNNN.enb.pcap`. **That tap is the UE leg**: SIP, ESP
  and the capture markers are read from it, not from `pcap/tc_NNNN.pcap`, which
  stays as the record of what the core sent.
- `enb_log/tc_NNNN.log` records what the eNB did, in the same
  `[imseption] ts=… reply …` records the P-CSCF writes. The runner appends it to
  the P-CSCF log before the oracle reads it: a `reply replaced status=N` line
  supersedes the P-CSCF's record of that reply, and `reply withheld status=N`
  removes it without adding one, so the oracle sees the reply the UE actually
  received. The oracle itself is unchanged apart from reading `withheld`.
- `case not applied` in the eNB log means the engine carried a message it could
  not apply the case to. It is not an ordinary outcome: a reply split over TCP
  segments is reassembled (§22.3), a datagram carrying more than the message
  keeps the remainder, and a reply cut into IP fragments is reassembled,
  rewritten and cut up again to the size it arrived in. What is left is input
  no implementation could act on -- a datagram that is not a whole SIP message,
  or a reply whose rest never arrives. `packet not handled` means a packet the
  engine could not read at all. The runner
  passes either to `oracle.analyze(mutation_not_applied=True)`, which classifies
  the case `inconclusive` with reason `mutation_not_applied`. Without this the
  UE behaves normally, nothing in the record says the probe never happened, and
  the run reports `safe` -- the one direction an artifact must not be wrong in.
- Delivery of an injected MESSAGE is `capture.enb_message_delivery()`: the
  MESSAGE of that Call-ID/CSeq in the tap, from the P-CSCF address to the UE.
  The tap is the radio leg, so there is no outer tunnel to match; the fact
  stays `message_injected_on_gtp` and keeps its meaning, "observed on its way
  to the UE". Not observed still classifies `inconclusive`.

### 22.5 Tests

`tests/test_enb_engine.py` covers the engine on built packets, `tests/
test_enb_runner.py` the runner in eNB mode, and `tests/test_enb_container.py`
the whole mechanism in containers against a stand-in RAN node — no radio, no
UE, no core. The last one needs docker and runs only with
`IMSEPTION_ENB_CONTAINER_CHECK=1`.
