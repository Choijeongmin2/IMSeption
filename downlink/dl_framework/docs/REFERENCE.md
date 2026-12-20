# IMSeption downlink framework: reference

Detailed reference for the framework: radio profiles, handset preparation, the
expected-profile check, case syntax, classification rules, and output files. The
step-by-step guide for running and evaluating the artifact is [`../README.md`](../README.md).
Paths in this document are relative to `dl_framework/`.

IMSeption evaluates SIP registration and IMS downlink behavior by mutating
messages relayed by the P-CSCF. The framework targets the repository's
Open5GS/Kamailio/PyHSS Compose profiles (4G VoLTE and 5G SA VoNR) and
commercial Android or iOS handsets with a programmable ISIM.

## Radio access: LTE or 5G SA (`--rat`)

Every command takes `--rat LTE` (default) or `--rat SA` (case-insensitive),
before or after the subcommand. `--rat` picks the testbed profile;
`--testbed <file>` names one explicitly and cannot be combined with `--rat`.

| `--rat` | Profile | Core | RAN node |
|---|---|---|---|
| `LTE` | `config/testbed.yaml` | `volte-deploy.yaml` (Open5GS EPC + Kamailio IMS, VoLTE) | `srsenb.yaml` (srsRAN 4G eNB, USRP B210, EARFCN 3150 / band 7) |
| `SA` | `config/testbed_sa.yaml` | `sa-vonr-deploy.yaml` (Open5GS 5GC + Kamailio IMS, VoNR) | `srsgnb.yaml` (srsRAN Project gNB, USRP B210, n78 ARFCN 632628, 20 MHz) |

5G NSA is not supported.

Typical SA run (the same commands work with `--rat lte`):

```
python3 imseption.py --rat sa setup --plmn 00101 --imsi <IMSI> --ki <K> --opc <OPc>
python3 imseption.py --rat sa gnb up     # checks the core, recreates the gNB, follows its log
python3 imseption.py --rat sa gnb down   # or `core down`, which stops the gNB first
```

- Build the gNB image once: `cd srsran && docker build -t docker_srsran .`
- Build the IMS image from this repository rather than pulling the prebuilt
  one: `cd ims_base && docker build -t docker_kamailio .`. It applies
  `ims_base/patches/ims_ipsec_pcscf-sec-agree-preferred-mechanism.patch`, which
  makes the P-CSCF pick the Security-Client mechanism matching
  `ipsec_preferred_ealg`/`ipsec_preferred_alg`. Upstream ignores the
  preference when both are set and uses the last alg and ealg in the header,
  so with the upstream image the `ipsec_*` preference cases end `inconclusive`
  (`preference_not_applied`).
- `gnb` is an alias of `ran`; `ran up` recreates the RAN node so it re-reads
  the PLMN in `.env`. `ran up --no-follow`, `ran logs` and `ran down` cover
  the other cases.
- In the SA profile (`ran: nr`) the runner uses `SRS_GNB_IP` for the UE-side
  GTP-U leg and accepts NGAP/5GS NAS as attach evidence. The P-CSCF uses N5
  instead of Rx, so readiness waits only for the Cx peers of the I-CSCF and
  S-CSCF (`cx_containers`); before every UE reset the runner still waits until
  the P-CSCF listens on TCP 5060 (as in LTE), and the PCF defines the `qosVoNR` QoS profile the
  P-CSCF requests at registration (`pcf/pcf.yaml`).
- HSS Cancel Location exists only in the EPC. In the SA profile
  `reset: cancel_location` (also the iPhone recovery path) uses its 5GC
  counterpart: IMSeption posts `Nudm_UECM` DeregistrationNotification
  (`deregReason: REREGISTRATION_REQUIRED`) to the AMF
  (`http://<AMF_IP>:7777/namf-callback/v1/imsi-<IMSI>/dereg-notify`, `curl`
  with HTTP/2), and the AMF sends the UE a NAS Deregistration request with
  re-registration required. Open5GS only does this for a connected UE, so when
  the capture shows no Deregistration request IMSeption pings the UE's IMS
  address (from its latest REGISTER in the P-CSCF log) to page it and sends the
  notification again. If neither attempt is confirmed in the capture within
  `cancel_location_wait_s`, it falls back to the airplane-mode prompt. MME
  detach has no SA form and always uses the prompt; Android keeps its adb
  airplane toggle.

## Handset setup

Test only in a shielded enclosure: the handset must not see commercial cells,
and a SIM carrying a commercial PLMN must not attach to them.

### Samsung Galaxy

With a `00101` test SIM the handset picks its IMS profile from the device's
sales code (CSC); on the KTC build this is `KT_KR`. That profile carries the
carrier's own defaults, which keep the handset off the testbed until they are
cleared.

1. Clear the carrier IMS defaults: open the service menu with the dialer code
   `319712358` -> VoLTE setting -> IMSprofile -> General Profile, select the
   carrier's VoLTE profile (e.g. `KT VoLTE`) and delete its preset values
   (IMPI, IMPU, Domain, password, ...), so the handset uses the identities on
   the ISIM.
2. Create the APNs for the testbed MCC/MNC: an `internet` APN (type
   `default,supl`) and an `ims` APN (type `ims`). On a rooted handset (`su`
   over adb) `setup` creates both for the selected PLMN and skips any that
   already exist. Without root, add them by hand: Settings -> Connections ->
   Mobile networks -> Access Point Names. For 5G SA the `ims` APN must allow NR; the
   carrier's preset `ims` APN may be limited to LTE, in which case no IMS PDU
   session is requested on NR.
3. Set the network mode in Settings -> Connections -> Mobile networks ->
   Network mode: LTE preferred for `--rat lte`, 5G preferred for `--rat sa`.
4. For `--rat sa` only:
   - Lock the radio to the test cell: in the same service menu
     (`319712358`) -> Network setting -> Network mode -> Band selection,
     select NR B78 only (and clear the LTE bands if the menu allows it).
     Restore all bands after testing.
   - Developer options -> Additional settings -> 5G network mode -> SA. The
     SA profile has no LTE anchor, so an NSA-only setting cannot attach.

Notes for the `KT_KR` profile: it offers `ealg=null,aes-cbc` and registers to
P-CSCF port 5080. The sanity check and the suites read that port from the
UE's IMS profile and, when it is not 5060, add `listen` lines for it to
`pcscf/pcscf.cfg` for the length of the run
(`P-CSCF also listens on port 5080: ...` in the log); the file is restored
with the other P-CSCF files afterwards. Check the attach with
`adb shell dumpsys telephony.registry`: SA shows
`getRilDataRadioTechnology=20(NR_SA)` and `CellIdentityNr` with the test PLMN,
and `adb shell getprop sys.smf.mnoname0` shows the IMS profile in use.

## Install and prepare the testbed

- Use Python 3.10 or newer. The only Python dependency is PyYAML. If
  `python3 -c 'import yaml'` already works (e.g. the `python3-yaml` package),
  no virtual environment is needed. Otherwise install it in a virtual
  environment named `imseption` inside this directory; Ubuntu 24.04 and
  Debian 12 block a system-wide `pip install` (PEP 668):

  ```
  sudo apt install python3-venv        # Ubuntu/Debian, once
  cd dl_framework
  python3 -m venv imseption
  source imseption/bin/activate
  pip install -r requirements.txt
  ```

  Activate the environment (`source imseption/bin/activate`) in every new
  shell before running `python3 imseption.py ...`. The framework runs as your
  user. `sanity` and `downlink` call `sudo -v` for host preparation; before
  each unprotected MESSAGE, the sender refreshes the credential with
  `sudo -n -v`. Only the raw plaintext MESSAGE helper runs with `sudo -n` and
  the active `sys.executable`, so do not run the framework itself as root.
- Prepare the existing Docker Compose stack, the USRP B210, and the srsENB
  configuration. The LTE cell uses `dl_earfcn` in `srslte/enb.conf`
  (default 3150, band 7, DL 2660 MHz); `setup --earfcn <n>` rewrites it and
  stops the eNB so the next `sanity` starts it on the new EARFCN. Install `dumpcap` and `tshark`; Android runs also need `adb`,
  and iOS runs need `libimobiledevice-utils` (`idevice_id`, `idevicepair`,
  `ideviceinfo`, `idevicesyslog`). `idevicediagnostics` enables the optional
  reboot recovery path; if it is unavailable, the runner prompts the operator.
- The repository `.env` holds the testbed configuration; `setup` fills in the
  local subscriber values. Keep the real K/OPc and any ADM value out of tracked files.
- `.env` is tracked for upstream compatibility. `setup` writes the real K/OPc
  there, so never commit `.env` or paste its contents into a report.
- `SMSC_IP` selects the SMSC listener at port 7090. `SMSC_FROM_MSISDN` is the
  SMS originator used for protected downlink probes; it defaults to `10000`.
- Program the ISIM with an explicitly supplied ADM value when using `setup
  --sim`. pySim-shell must be installed and able to access the selected reader.
- Add a UE definition under `config/ue/` using the example Android or
  iOS file as a starting point.

### iPhone setup and recovery

Install and pair the iPhone before running IMSeption:

```sh
sudo apt install libimobiledevice-utils
idevice_id -l
idevicepair pair
idevicepair validate
```

Set an optional `udid` in the iOS profile to select a specific attached phone.
When it is empty, IMSeption selects the only attached iPhone; when several are
attached it selects the first listed and warns. Pairing validation must pass.
The example profile uses `vendor: apple`, `platform: ios`,
`reset_default: cancel_location`, `recovery_registration: after_failure`,
`backoff_markers`, and `reboot_on_backoff: false`. Set
`recovery_registration: never` to disable baseline re-registration after a
failed case.

`reset: cancel_location` uses Open5GS HSS change streams to trigger a network
detach with re-attach required. Enable the opt-in testbed hook by adding
`IMSEPTION_HSS_CHANGE_STREAMS=1` to the repository `.env`, then run
`core down` and `core up`. IMSeption adds the MongoDB `rs0` replica-set command,
initializes the single-node set idempotently, waits for MongoDB PRIMARY, and
checks that the HSS logs `Change Streams are Enabled.`. If the stream is missing
or reports an error, `core up` restarts the HSS once and checks again; it fails
clearly if the stream still does not start. `core status` parses the nested HSS
setting and reports the HSS log state. The reset writes
`request_cancel_location: false` and then `true`. The HSS
`Cancel Location Requested` line confirms that the CLR was sent; delivery is
confirmed only by a captured downlink NAS Detach Request or an MME log line for
that IMSI. If neither appears before `cancel_location_wait_s`, the case is
`inconclusive` with `cancel_location_not_delivered`. The field is cleared to
`false` in all cases. Android profiles keep `airplane` as the default; an
Android case can opt into the same reset with `reset: cancel_location`.

`sanity` is the first attach, so the iPhone is not on this network yet and a
network-initiated detach cannot reach it. For iOS, sanity step 5 therefore
uses `sanity_reset: airplane_prompt` (the default): after capture and the eNB
are up, it asks the operator to turn airplane mode on and off once, then waits
for the REGISTER. Downlink cases keep `reset_default: cancel_location` and
need no manual toggle.

IMSeption captures the full iPhone syslog with
`idevicesyslog -u <udid> --no-colors` into each run's `device_log/` directory.
It does not filter the stream while capturing. It records model, iOS version,
build, and carrier bundle details when available in `sanity.json` and
`all_cases.json`.

If sanity sees no IMS REGISTER during the initial wait, it asks once for the
iPhone to leave airplane mode or select the test network, then waits again.
When an iOS back-off marker appears, that case is `inconclusive` with reason
`ios_registration_backoff`. Set `reboot_on_backoff: true` to try
`idevicediagnostics restart`, wait for the phone to reappear, and wait for a
successful REGISTER within the remaining recovery time budget. If reboot
recovery is disabled or fails, IMSeption asks the operator to toggle airplane
mode and press Enter. After a failed case, IMSeption activates the baseline
before back-off recovery, then uses Cancel Location and waits for successful
re-registration before the next case. A case error also triggers this recovery.
Human action is still needed when initial attach stalls or reboot recovery
cannot clear the iOS back-off state.

All commands run from the `dl_framework/` directory. `setup.py`, `sanity_check.py`, `run_dltest.py` and `run_analyze.py` take the
options of `imseption.py setup`, `sanity`, `downlink` and `analyze` (which
also still work), and `run_dltest.py core up|down|status` drives the core;
the remaining subcommands run through `imseption.py`; the Compose files and
`.env` stay at the repository root and are resolved through
`config/testbed.yaml`. The usual flow is:

```
cd dl_framework
python3 run_dltest.py core up                      # start the core (core_compose)
python3 run_dltest.py core status                  # containers + Diameter peers
python3 setup.py --dry-run                         # inspect derived identities
python3 setup.py                                   # provision the subscriber
python3 sanity_check.py                            # unmodified registration
python3 run_dltest.py --suite suites/minimum.yaml  # run a suite against the handset
python3 run_analyze.py runs/.../lte/minimum/20261208_1708  # re-classify a saved run, offline
python3 run_dltest.py core down                    # stop the core
```

`sanity`, `downlink` and `profile show` act on the one handset attached to the
host (`adb devices` / `idevice_id -l`); with none or several attached they stop
and list what they found. The handset's configuration is the
`config/ue/*.yaml` whose `adb_serial` or `udid` matches it. A handset seen for
the first time gets one built from `example_<platform>.yaml`, named after the
model (`ro.product.model`, e.g. `sm-s942n`; iPhone `ProductType`, e.g.
`iphone17_5`), with `vendor` from `ro.product.manufacturer` (`samsung`,
`google` -> `pixel`) or `apple`. Edit it afterwards if needed; sanity records
under `runs/plmn_<PLMN>/<name>/` follow that name. An iPhone must be paired
first (see "iPhone setup and recovery").

By default, downlink cases with matching P-CSCF IPsec modparams share one
P-CSCF restart. Use `downlink --restart-per-case` to retain the previous
per-case restart behavior for comparison.

1. `core up` runs `docker compose -f <core_compose> up -d`; `sanity` also does
   this, so it is a no-op when the core is already running.
2. `setup` takes `--plmn --imsi --ki --opc` (falling back to `.env`). To move
   one programmable SIM to another PLMN, `setup --plmn <PLMN> --sim --reader 0
   --adm <ADM>` keeps the card's MSIN, rewrites the SIM, and re-provisions the
   subscriber. Use `--dry-run` first; it changes no files or devices.
3. `sanity` captures an unmodified registration and records the UE defaults.
   It prints each step to the terminal (`[1/6]` host preparation with a
   visible sudo prompt, `[2/6]` baseline P-CSCF route, `[3/6]` core and
   Diameter readiness, `[4/6]` capture start, `[5/6]` UE reset and wait for
   the 1st REGISTER, `[6/6]` analysis) followed by the comparison with the
   firmware profile (the baseline it was read from, then one SAME / DIFFERENT /
   UNKNOWN line per field) and one OK/MISSING line per registration check. The
   run ends with SAME, DIFFERENT or UNKNOWN, or INCOMPLETE when the registration
   flow was not fully captured. Turn the phone's Wi-Fi off and do not touch the phone while it
   runs. Ctrl-C stops the run and restores the P-CSCF baseline; further
   Ctrl-C is ignored until the restore finishes.
   Sanity also compares the first REGISTER with the profile the UE firmware
   should apply (see "Expected IMS profile check" below).
4. `downlink` runs a suite after sanity passes. `--only id1,id2` and
   `--skip id3` filter the suite; `--case-id` selects one case.
   Cases with matching P-CSCF IPsec modparams share one restart by default.
   Use `--restart-per-case` for comparison with the previous behavior.

### Expected IMS profile check

Sanity compares the UE's first REGISTER with the effective profile its
firmware should apply: the carrier entry the IMS stack loaded, with omitted
fields taken from the vendor default (the resolution used for the paper's
carrier-profile analysis). Fields: IPsec on/off (`Security-Client`
present), offered `ealg` and `alg` sets, the authentication algorithm, and
the P-CSCF port. Each field is `match`, `mismatch` or `unknown`; the result
is stored as `profile_check` in `sanity.json`.

Configure it in the handset's `config/ue/<name>.yaml`:

```yaml
vendor: samsung          # selects the profile resolver
sim_slot: 0              # SIM slot whose carrier is checked
profile:
  source: device         # device | file | none
  # path: <imsprofile.json or its directory>   (source: file)
  check: warn            # strict | warn | off
```

- `check: strict` adds `profile_consistent` to the sanity checks, so a
  mismatch or a missing expectation fails sanity; `warn` (the default) only
  records the result; `off` skips it.
- `source: device` (the default when the vendor has a resolver) reads the
  profile from the connected handset, so a new handset needs no separate
  firmware download. Samsung: the carrier comes from
  `getprop sys.smf.mnoname<slot>` and `res/raw/imsprofile.json` is pulled
  from `com.sec.imsservice` once per `ro.build.fingerprint` into
  `runs/profiles/<name>/` (with `meta.json`); the `DEFAULT` entry supplies
  omitted fields.
- `python3 imseption.py profile show` prints the expected profile
  without running sanity.
- Apple (`vendor: apple`): the expectation comes from the firmware the paper
  analysed. The iPhone reports its firmware (`ideviceinfo` `ProductType`,
  `BuildVersion`), its board (`HardwareModel`, e.g. `V59AP`) and the carrier
  bundle it loaded (`CarrierBundleInfoArray`: `CFBundleIdentifier`,
  `CFBundleVersion`, `MCC`), but the bundle files cannot be read over
  libimobiledevice, so the carrier and country bundles of the baseline
  firmware ship with the framework, as derived records in
  `profiles/apple/` (no Apple files). The expected values are
  `IMSConfig.Signaling` of the bundle's `carrier.plist`, then the
  `overrides_<board>.plist` files for the iPhone's board, then the country
  bundle whose `SupportedCountryIds` lists the SIM's MCC, then the
  libIPTelephony defaults (IPsec off; `aes-cbc,null`;
  `hmac-md5-96,hmac-sha-1-96`; authentication follows the 401;
  `EnforceIPSecSetupCompletionCheck` off).
  - `basis` names the firmware the expectation was built from, as Apple names
    it (`iPhone17,5 26.4.2 (23E261)`). When the iPhone runs another firmware,
    or loads a carrier bundle of another version, the check still runs and
    `basis_notes` says so (`sanity.json`, logged as warnings). A mismatch may
    then be a firmware difference rather than the handset departing from what
    its carrier provisions, so under `check: strict` it warns instead of
    failing; on the firmware the basis names, a mismatch does fail.
  - `--bundles <dir>` (sanity or `profile show`) compares against the
    handset's own firmware instead: point it at `Carrier Bundles/iPhone`
    extracted from that IPSW, with `CountryBundles/iPhone` beside it. The
    path is saved as `profile: {source: file, path: ...}`.
  - A lab SIM (00101) loads `com.apple.CarrierLab`, not a carrier bundle; to
    check a carrier's profile, set the SIM to that carrier's PLMN.
- Pixel (`vendor: pixel`): read at runtime from `adb shell dumpsys
  carrier_config`, which prints the CarrierConfigManager defaults and, for
  `Phone Id = <slot>`, the carrier layers CarrierConfigLoader applied
  (CarrierSettings default app, carrier app, persistent and test overrides).
  The carrier layers override the defaults: `ims.sip_over_ipsec_enabled_bool`,
  `ims.ipsec_encryption_algorithms_int_array` (0 `null`, 1 `des-ede3-cbc`,
  2 `aes-cbc`), `ims.ipsec_authentication_algorithms_int_array`
  (0 `hmac-md5-96`, 1 `hmac-sha-1-96`) and `ims.sip_server_port_number_int`.
  Authentication follows the 401, so that field stays `unknown`. Each run
  saves the dump as `runs/profiles/<name>/<build>/carrier_config.txt`, and
  the loaded carrier's `/product/etc/CarrierSettings/<carrier>.pb` is pulled
  once per build. `source: file` takes a saved dump. A lab SIM (00101) loads
  `test001_zz`, which sets no IMS keys, so the defaults apply.

Before sanity or downlink, IMSeption installs the host route
`UE_IPV4_IMS via UPF_IP` with `sudo -n ip route replace` and verifies the first
host in that subnet with `ip route get`. It leaves the route installed so
host-originated plaintext MESSAGE packets, which use `PCSCF_IP` as their
source, reach the UE through the UPF. If verification fails, unprotected
SMS cases are recorded as `inconclusive` with `delivery_path_unavailable`;
other cases continue. The raw sender runs as
`sudo -n <sys.executable> -m dl_framework.lib.sender_cli`, so it needs the sudo
credential cached by `sudo -v` but does not elevate the rest of the run.
If that credential is missing or expired, the affected case is recorded as
`inconclusive` with reason `sudo_credential_expired`.
When the UE's first REGISTER went over TCP, the MESSAGE follows it: the sender
opens a TCP connection from `PCSCF_IP` inside the P-CSCF container
(`docker exec -i <pcscf_container> python3`), since a TCP connection cannot be
spoofed from the host, and needs no sudo. Kamailio listens on port 5060 there
with `SO_REUSEPORT` (`tcp_reuse_port=yes`), and the sender sets the same option
so that a `from: '5060'` connection really leaves from port 5060. The kernel
picks the source port instead when the bind fails, or when the UE's own TCP
connection to Kamailio already uses the same port pair (an iPhone registers
from 5060 to 5060, so a second 5060-to-5060 connection cannot exist). The event log records the source used
and the first line of the UE's reply. Runs up to `20261211_195842` always
used a kernel-chosen source port.

A custom case needs no oracle change: `probes()` reads its shape and the
standing rules above apply. Run `lint` before using one. `render --case-id <id> --suite
<suite.yaml>` prints the generated P-CSCF route and IPsec modparams.
`render --dry-run --against reply.txt ...` applies the header operations to a
text SIP reply without Docker, a UE, or a capture tool. It preserves CRLF when
the input uses CRLF.

If setup leaves `runs/.setup_in_progress`, inspect `.env`, the core,
and subscriber state before retrying. A successful setup retry clears the
marker; after manual recovery, `setup --clear-marker` explicitly clears it.

## Case syntax

A case has a unique `id`. Other fields are optional. The following example
combines a header change with a custom request occurrence and a downlink SMS:

```yaml
id: custom_digest_sms
description: Change the challenge algorithm and probe downlink delivery
target: 401
when:
  attempt: 1
  has_header: Security-Client
sa:
  preferred_ealg: aes-cbc
  preferred_alg: hmac-sha-1-96
headers:
  - param: {hf: WWW-Authenticate, name: algorithm, value: MD5}
  - param: {hf: WWW-Authenticate, name: nonce, value: random}
flow:
  - send_message:
      from: '5060'
      to: port-c
      protected: false
      body: probe
      delay_s: 3
reset: airplane
```

`target` is `401`, `200`, or `MESSAGE`. `when.attempt` accepts `1`, `2`, or
`any`, and `when.has_header` gates on a request header. `headers` operations are
applied in order: `set` replaces a complete header; `remove` deletes it; `add`
adds another header; `param` updates or removes all occurrences of a semicolon
or comma parameter while keeping other parameters; `subst` replaces text in the named
header value; and `status` changes a reply status line. `random` is valid for a
`nonce` parameter. The runner draws its 32-byte base64 nonce once per `tc` and
stores that resolved value so the installed mutation and its fingerprint agree.

The complete header operation forms are:

```yaml
headers:
  - set: {hf: Security-Server, value: "ipsec-3gpp; ealg=aes-cbc"}
  - remove: {hf: Require}
  - add: {hf: Unsupported, value: sec-agree}
  - param: {hf: Security-Server, name: ealg, value: des-ede3-cbc}
  - param: {hf: WWW-Authenticate, name: nonce, value: random}
  - subst: {hf: WWW-Authenticate, re: 'algorithm=AKAv1-MD5', to: 'algorithm=MD5'}
  - status: {code: 420, reason: Bad Extension}
```

`sa:` configures the P-CSCF's actual IPsec SA algorithm selection through the
`ims_ipsec_pcscf` modparams. `headers:` changes only SIP text sent to the UE.
The six `ipsec_*` cases in `suites/minimum.yaml` are written as forced `ealg`
and `alg` values in the 401 `Security-Server` text, and `downlink` picks one of
two modes per case from the `Security-Client` offer recorded by sanity. A pair
the UE did not offer stays a 401 text mutation and tests mismatch fallback
(DV6-b); the P-CSCF's SA selection is unchanged. A pair the UE offered becomes
`sa:` with that pair, so the P-CSCF really negotiates it and the case tests
whether the UE accepts a weak network choice (DW1). `events.log` lists the mode
of each case and the facts record it as `ipsec_mode`. Without a sanity record
(`--force`) every pair stays a text mutation. The `invalid_ealg_alg` cases
remain wire-level text probes and do not change the P-CSCF SA.

The closed `flow` set is `skip_challenge_reply_200`, `no_reply`, and
`send_message`. `skip_challenge_reply_200` answers the first REGISTER with a
200 OK that carries the headers of a successful registration (`Contact` with
an expiry, `P-Associated-URI`, `Service-Route`, `Path`, `Supported`), and saves
the pending contact first; a bare 200 OK carries no binding, so a UE discards
it and registers again instead of entering the registered state. It never
sends `Require: sec-agree`, because the reply establishes no security
association. `no_reply` stops the first REGISTER request route without
relaying it or sending a response. `send_message` selects `from` as `5060` or `port-c`, and `to`
as `5060`, `port-c`, or `port-s`. The runner discovers UE ports from the first
REGISTER's `Security-Client` header. `protected: true` uses the SMSC HTTP path;
`protected: false` emits plaintext UDP from a raw socket in the host namespace.
That path requires a host route to the UE address pool through the UPF and raw
socket permissions. Each case can select `reset: airplane`, `mme_detach`,
`cancel_location`, or `none`. `target: MESSAGE` header operations are applied to the raw unprotected
message; lint rejects them with the protected SMSC path because that HTTP
interface does not expose SIP headers.

## Classification rules

Results use the four outcomes of the paper's oracle: `vulnerable` (a vulnerability), `weak`
(a policy weakness), `safe`, and `inconclusive`. When several apply, the order is
`vulnerable` > `weak` > `safe`. An `sa:` preference the UE did not offer is `inconclusive`
(`not_applicable_reason` in the facts). A result is
`inconclusive` when capture is missing or no first REGISTER was observed. It is
also `inconclusive` (`mutated_reply_not_delivered`) when a case bound to one
attempt has its reply in the P-CSCF log but no SIP response for that
Call-ID/CSeq went to the UE in the capture, e.g. the UE closed its TCP
connection and refused the P-CSCF's new one: the retry is not mutated, so it
says nothing about the probe. Cases with `when: {attempt: any}` and `sa:`-only
cases are exempt, because the retry is treated the same way.

The oracle never looks at a case's `id`. It reads what the case manipulates and
applies the standing rule for each such probe, so a case you write yourself is
judged by the same criteria as a built-in one, with no change to `lib/oracle.py`.
`oracle.probes(case)` derives the scopes, and `facts["probes"]` records them:

| The case | Probe | Rule |
|---|---|---|
| removes `Security-Server`, or names an `ealg`/`alg` outside TS 33.203 (`caesar`, `invalid-ealg`) | `unprotected_reregister` | `vulnerable` if a second REGISTER is seen and it was not observed over the matching ESP SA, or a REGISTER follows without `Security-Client` or without `Security-Verify`; otherwise `safe`. |
| pins a defined `ealg`/`alg` in `Security-Server`, or sets `sa:` | `ipsec` | The UE-bound 401 must carry what the case pinned, otherwise `inconclusive` with `mutation_not_applied`, `challenge_not_observed`, or `preference_not_applied`. Pair not offered by the UE (`ipsec_mode: mismatch`): `vulnerable` for plaintext fallback or an unprotected authenticated retry; `weak` when UE-leg ESP uses the 401's `spi-s` and no decrypted second REGISTER appears in the P-CSCF log, or a captured null-ESP REGISTER carries the forced values. An increase of the `failed` counter on `spi-s` corroborates the result and does not require byte growth. A P-CSCF log echo of Security-Verify is not evidence. Pair offered (`ipsec_mode: preference`): `weak` if the UE registers over an SA using the deprecated `des-ede3-cbc` or `hmac-md5-96`. In both modes, `compliant_but_unsafe` when the case asked for `ealg=null` and the UE still registered over a null-encryption SA (TS 33.203 permits it, but SIP is then integrity-protected only); `safe` otherwise. A null SA the case did not ask for is the run's own baseline, not this probe's result. |
| carries a `status` operation | `plain_reregister` | `vulnerable` if a REGISTER follows the failure without `Security-Client`; otherwise `safe`. |
| changes `WWW-Authenticate` | `digest` | If the second REGISTER's Authorization uses a changed digest algorithm: `vulnerable` when that REGISTER is not over ESP (DV4), `weak` when it is; otherwise `safe`. |
| uses `skip_challenge_reply_200` | `early_200` | `vulnerable` if the message is delivered, or if a 200 is received without a second REGISTER and registered-state traffic follows; otherwise `safe`. Once the UE abandons the unauthenticated registration (a de-REGISTER of it, or a new registration that gets a 401), later traffic and a later SMS belong to the authenticated registration and do not count (`bypass_abandoned`, `bypass_abandoned_before_message`). It stands in for `sms`, reading the same delivery evidence more strictly. |
| sends an unprotected `send_message` | `sms` | `vulnerable` if a SIP response or configured UE log marker confirms message delivery; otherwise `safe`. A `protected: true` send goes through the SMSC's own path and is meant to arrive, so it is not a probe. If the injection fails because the UE released its IMS bearer after the probe (MME log, fact `ue_released_ims_bearer`), the UE aborted and the case is `safe`. The same holds when the UE resets the plaintext TCP connection (fact `message_connect_refused_by_ue`): the reset must be in the capture on the GTP leg, the P-CSCF must not have replaced a registration reply with its own error (`reply replaced` in its log), and a case that leaves the registration untouched must have completed it with 200; otherwise the failed send stays an error and the case is `inconclusive`. |

A case can probe several things at once: `invalid_ealg_alg_sms` is
`['sms', 'unprotected_reregister']`, and every rule in scope is applied with the
most severe label winning. A case that changes nothing the table covers has no
probe and is recorded with its facts and no label.

For `protected: false` sends, the oracle first requires the injected MESSAGE
to appear on GTP-U with outer destination `SRS_ENB_IP` from `.env`, matched by
its Call-ID, CSeq, and inner IP ID and IP addresses. If that evidence is absent, the case is
`inconclusive` with `delivery_not_observed`, not `safe`.

The threat model excludes `sms_downlink_once` and `403_instead_of_401`; they
are not members of the built-in suites. The first is a one-shot delivery
scenario rather than the registration/downlink interaction under study. The
second changes the network rejection path instead of testing challenge and
security-agreement handling.

## Output and offline analysis

Each sanity or downlink run is stored under
`runs/plmn_<PLMN>/<UE>/<rat>/<suite-or-case>/<timestamp>/`, where `<rat>` is
`lte` or `sa` (from `--rat`), e.g. `sa/minimum/20261026_163000/`, so each radio
access has its own tree with its sanity runs next to its test runs. The RAT is
also recorded in `sanity.json` (`RAT`) and `all_cases.json` (`rat`), and
`analyze` uses it. Runs made before 2026-12-11 used
`<suite>/<rat>_<timestamp>/`; `runs/PATHMAP.tsv` maps those paths. A
downlink run contains:

- `events.log`: timestamped actions and outcomes.
- `results.csv`: one summary row per test case.
- `all_cases.json`: UE defaults and each resolved case, facts, pcap path, and
  classification.
- `result/`: one folder per outcome (`vulnerability`, `policy_weakness`, `safe`, `inconclusive`);
  each holds `<tc_id>_<case_id>/` with links to that case's definition, pcap, logs, and XFRM
  snapshot. Rebuilt whenever the run is classified, including by `run_analyze.py`.
- `final_result.json`: vulnerable/weak case aggregates, observed second
  REGISTER algorithms, and `facts_by_case`.
- `pcap/`, `xfrm/`, `device_log/`, `pcscf_log/`, and `cases/`: evidence and the
  resolved YAML/Kamailio snippet for each `tc_XXXX`.

`pcscf_log/tc_XXXX.log` contains only that test case's `[imseption]` evidence.
`lte/sanity/latest.json` and `sa/sanity/latest.json` record the sanity gate
for the current PLMN, UE, and IMSI per RAT, so an SA downlink needs an SA
sanity. `downlink` requires a matching record whose registration checks all held (`ok`)
unless `--force` is supplied.
`python3 imseption.py analyze <run-dir>` repeats extraction and
classification from saved run evidence.

## Troubleshooting

- If a run is interrupted during a mutation, use
  `python3 imseption.py restore` to restore the saved P-CSCF files
  and restart P-CSCF. The downlink runner also restores in its `finally` path.
- If packet capture is empty, check `capture.iface` in
  `config/testbed.yaml`; `any` is the default and may include noisy
  traffic.
- Plain UDP MESSAGE injection uses `AF_INET/SOCK_RAW` and requires suitable
  raw-socket privileges. Verify the host route to the UE pool before a run.
- A failed sanity check means downlink is gated. Inspect `sanity.json`, the
  xfrm snapshot, P-CSCF logs, and the UE log before retrying.
