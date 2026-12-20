## IMSeption_dl - An Over-the-Air Testing Framework for IMS Security on Commercial UEs

**IMSeption_dl** is an over-the-air testing framework that checks whether a commercial UE keeps its IMS signaling protected when the network side misbehaves. IMS (VoLTE/VoNR, SMS over IMS) protects SIP with IMS-AKA authentication and IPsec, and this protection is meant to hold even when the base station is compromised. IMSeption_dl runs a controlled LTE or 5G SA network with an IMS core, lets the UE register, and plays the compromised base station: from the eNB it changes what the UE receives during registration (the 401 challenge, an error response, a direct 200 OK), withholds it, or injects a plaintext SIP MESSAGE, then classifies how the UE reacts. Before testing, it compares the UE's unmodified registration with the IMS profile recovered from its firmware. In the evaluation of 13 commercial UEs from Samsung, Google and Apple, IMSeption_dl uncovered UE implementations that permit IMS-AKA bypass, accept plaintext SIP on IPsec-protected ports, and fall back to unprotected registration.

For more details, please refer to our paper (NDSS 2027).

This folder contains the **downlink testing framework** of the paper (`dl_framework/`) and the testbed it drives. The testbed builds on [docker_open5gs](https://github.com/herlesupreeth/docker_open5gs).

## Table of Contents
- 1. [Hardware Requirements](#hardware-requirements)
- 2. [Software Requirements](#software-requirements)
- 3. [Installation](#installation)
- 4. [Run IMSeption_dl](#run-imseption_dl)
- 5. [IMSeption_dl's Output](#imseption_dls-output)
- 6. [Test cases and the bugs they reproduce](#test-cases-and-the-bugs-they-reproduce)
- 7. [Writing your own test case](#writing-your-own-test-case)

### Hardware Requirements
- **Software-Defined Radio (SDR):** USRP B210.
- **Target UE:** A VoLTE/VoNR-capable smartphone. Android UEs need the ADB interface; iPhones need to be paired with the host.
- **SIM Card:** A programmable SIM card with an ISIM application (e.g., [sysmoISIM-SJA2][sim-card] or SJA5) that enables the radio connection and allows the UE to attach to the test core network and register to its IMS.
- **SIM Reader:** A PC/SC smart card reader to program the SIM card.
- **USB cable:** Connects the UE to the host PC for ADB (Android) or libimobiledevice (iPhone).
- **Shield box:** A Faraday cage or shield box that isolates the test cell from commercial networks. It is required: the test cell transmits on a licensed band, and a test SIM that carries a commercial PLMN must never reach a commercial cell.

### Software Requirements
- **Operating System:** Ubuntu 24.04 LTS
- **Docker Engine** with the Compose plugin (Compose 2.14 or newer)
- **Python** 3.10 or newer with PyYAML
- **Wireshark tools** 4.2 or newer (`tshark`, `dumpcap`, `editcap`)
- **adb** for Android UEs, **libimobiledevice** for iPhones
- **pySim** to program the SIM card

UHD, srsRAN, Open5GS and Kamailio run inside Docker images, so none of them is installed on the host.

### Installation
#### 1. Install the host packages
```bash
sudo apt update
sudo apt install git python3-yaml tshark wireshark-common adb libimobiledevice-utils \
                 linux-tools-common linux-tools-generic pcscd pcsc-tools
```
Install Docker Engine and the Compose plugin as described in the [Docker documentation][docker-install], then allow your user to run Docker:
```bash
sudo usermod -aG docker $USER     # log out and in again
docker compose version
```

#### 2. Download IMSeption_dl and build the Docker images
```bash
git clone https://github.com/Choijeongmin2/IMSeption.git
cd IMSeption/downlink
```
Build the images from this repository. The Open5GS and Kamailio images carry patches that the framework needs (IMS over IPv6 on 5G SA, and the P-CSCF's choice of IPsec algorithms), so prebuilt upstream images do not work for every test case.
```bash
# Open5GS EPC/5GC
cd base && docker build --force-rm -t docker_open5gs . && cd ..

# Kamailio IMS (P-CSCF, I-CSCF, S-CSCF)
cd ims_base && docker build --force-rm -t docker_kamailio . && cd ..

# srsRAN 4G eNB (LTE)
cd srslte && docker build --force-rm -t docker_srslte . && cd ..

# srsRAN Project gNB (only for 5G SA)
cd srsran && docker build --force-rm -t docker_srsran . && cd ..
```
Build the remaining services (DNS, MySQL, PyHSS, RTPEngine, SMSC). The testbed configuration is already in `.env` in the repository:
```bash
docker compose -f volte-deploy.yaml build        # LTE
docker compose -f sa-vonr-deploy.yaml build      # only for 5G SA
```
The first build takes a while (about 20 GB of images). `.env` later receives the secret key (K) and OPc of your SIM card, so never commit or share it.

#### 3. Connect the USRP
Connect the USRP B210 to a USB 3.0 port and check that the host sees it:
```bash
lsusb | grep -i ettus
```
The eNB and gNB containers open the device through UHD; nothing else is needed on the host.

#### 4. Install pySim and program the SIM card
```bash
git clone https://gitea.osmocom.org/sim-card/pysim.git ~/pysim
cd ~/pysim
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
```
Insert the SIM card into the reader and check that it is detected with `pcsc_scan`.

IMSeption_dl makes the UE load a carrier's IMS profile by emulating that carrier's PLMN. One command writes the PLMN and the subscriber to `.env`, provisions the core (Open5GS and PyHSS), and programs the SIM card (IMSI and the ISIM domain, IMPI and IMPU):
```bash
cd IMSeption/downlink/dl_framework
python3 setup.py --plmn 26202 --imsi <IMSI> --ki <K> --opc <OPc> --sim --adm <ADM>
```
- `--plmn` is MCC followed by MNC, e.g. `26202` (Vodafone DE), `45008` (KT), `00101` (test network).
- `--imsi`, `--ki` and `--opc` come from the card's data sheet. The MSIN part of the IMSI is kept; the PLMN part is replaced by `--plmn`.
- `--adm` is the card's ADM1 key. Without `--adm` nothing is written to the card.
- The framework starts pySim with the command in `pysim_shell` of `dl_framework/config/testbed.yaml` and `testbed_sa.yaml`; set it to your pySim path (e.g., `~/pysim/venv/bin/python ~/pysim/pySim-shell.py`).

When you change the carrier later, only `--plmn --sim --adm` are needed: K and OPc are kept in `.env`, and the IMSI is read from the card in the reader.

#### 5. Prepare the UE
Insert the programmed SIM card, put the UE in the shield box, and connect it over USB. The framework acts on the single UE that is attached to the host, and creates `dl_framework/config/ue/<model>.yaml` for it the first time it sees it.

**Android (Pixel, Galaxy)**
- Enable Developer options: Settings > About phone > tap "Build number" 7 times.
- Enable USB debugging: Settings > System > Developer options > "USB debugging".
- Verify the connection:
  ```bash
  adb devices
  ```
- Create two APNs for the test PLMN: `internet` (type `default,supl`) and `ims` (type `ims`). On a rooted UE `setup.py` creates them; otherwise add them under Settings > Mobile network > Access Point Names.

**Google Pixel (additional steps)**
- Many carrier configurations in the Pixel firmware disable VoLTE for the emulated PLMN (`carrier_volte_available_bool = false`), and the UE then never starts an IMS registration. Enable VoLTE with [Pixel IMS](https://github.com/kyujin-cho/pixel-volte-patch) (requires [Shizuku](https://shizuku.rikka.app/)): open Pixel IMS, select the SIM and turn on "Enable VoLTE".
- Check: `adb shell dumpsys carrier_config | grep carrier_volte_available_bool` shows `true` for the SIM.

**Samsung Galaxy (additional steps)**
- Open the service menu with the dialer code `319712358#` (password `996412` or `774632`).
- VoLTE setting > IMSprofile > General Profile: select the carrier's VoLTE profile and delete its preset IMPI, IMPU and domain, so the UE uses the identities on the ISIM.
- If the UE does not find the test cell: Network setting > Network mode > Band selection, and select the band of the test cell (LTE band 7, or NR B78 for 5G SA). Restore all bands after testing.

**iPhone**
```bash
idevice_id -l
idevicepair pair
idevicepair validate
```
Tap "Trust" on the iPhone when asked. To reset an iPhone between test cases without touching it, the framework uses a network-initiated detach; enable it by adding `IMSEPTION_HSS_CHANGE_STREAMS=1` to `.env` before starting the core.

### Run IMSeption_dl
All commands run from `IMSeption/downlink/dl_framework/`. Every command works on LTE by default and on 5G SA with `--rat sa`.

The order for one UE and one emulated carrier is always: **start the core, run the sanity check, run the test suites, stop the core.**

#### 1. LTE (default)
**Start the core**
```bash
python3 run_dltest.py core up          # Open5GS EPC + Kamailio IMS
python3 run_dltest.py core status      # containers and Diameter peers
```
If you have not provisioned the subscriber yet, run `setup.py` as in [Installation step 4](#4-install-pysim-and-program-the-sim-card); it also starts the core.

**Run the sanity check**
```bash
python3 sanity_check.py
```
This starts the eNB, resets the UE, lets it register without any modification, and compares the IMS settings the UE presents with the profile recovered from its firmware. It takes about 2 minutes. An iPhone asks you to toggle airplane mode once. If the UE connects and registers successfully, you will see:
```
[1/6] host preparation (sudo may ask for your password)
[2/6] baseline P-CSCF route installed (no mutation)
[3/6] core up; waiting for containers and Diameter peers
[4/6] capture started (pcap, P-CSCF xfrm, device log)
[5/6] resetting UE (airplane); do not touch the phone
1st REGISTER seen; waiting up to 10s for 401 / 2nd REGISTER / 200 OK
registration completed (200 OK); finishing capture
  SAME      support_ipsec (ipsec): baseline: True (carrier), UE under test: True
  SAME      enc_algo (ealg): baseline: ['aes-cbc'] (carrier), UE under test: ['aes-cbc']
  SAME      auth_algo (alg): baseline: ['hmac-sha-1-96'] (carrier), UE under test: ['hmac-sha-1-96']
  SAME      regi_algo (auth): baseline: AKAv1-MD5 (default), UE under test: AKAv1-MD5
  SAME      port (pcscf_port): baseline: 5060 (default), UE under test: 5060
sanity check finished: all 5 settings SAME
```
| Verdict | Meaning |
|---|---|
| `all N settings SAME` | The UE applies the firmware profile at runtime |
| `K of N settings DIFFERENT` | The named settings differ from the firmware profile; the tests can still run |
| `INCOMPLETE` | The registration did not complete; fix the setup first (see the tips below) |

The test suites start only after a completed sanity check for the same PLMN, UE, SIM and radio access. Run it again whenever one of them changes.

**Run the test suites**
```bash
python3 run_dltest.py --suite suites/minimum.yaml    # 19 cases, about 15 min
python3 run_dltest.py --suite suites/sms.yaml        # 8 cases, about 5 min, asks for sudo once
```
For every case the framework installs one modification on the P-CSCF, resets the UE (Android: airplane mode over ADB; iPhone: network-initiated detach), waits for the registration, and classifies the result:
```
tc_0010: installing mutation for resp_420
tc_0010: capture started
tc_0010: resetting UE (airplane)
tc_0010: resp_420 classified vulnerable
```
Useful options: `--case-id <id>` runs one case of the suite, `--only`/`--skip` select several, `--repeat N` repeats each case. The P-CSCF configuration is restored when the run ends, also after Ctrl-C.

**Tips for enabling the UE connection**

If the UE does not attach or the sanity check ends `INCOMPLETE`, try the following:
- Check that both APNs (`internet` and `ims`) exist for the test PLMN and that VoLTE is enabled on the UE.
- Toggle airplane mode, or reboot the UE.
- Google Pixel: force the UE to LTE: open the dialer, enter `*#*#4636#*#*`, select "Phone information" and set the preferred network type to "LTE only".
- Samsung Galaxy: set the network mode to automatic: service menu `319712358#` > Network setting > Network mode > **Automatic**.
- Disable "Automatically select network" and select the test network by hand.
- Samsung: select the band of the test cell in the service menu ([Installation step 5](#5-prepare-the-ue)).
- Check the cell and the core: `python3 imseption.py ran logs` and `python3 run_dltest.py core status`.

#### 2. 5G SA
The 5G SA testbed uses the Open5GS 5GC and the srsRAN Project gNB on band n78 (ARFCN 632628, 20 MHz). Add `--rat sa` to every command:
```bash
python3 imseption.py --rat sa setup                         # starts the 5GC and provisions the subscriber from .env
python3 imseption.py --rat sa gnb up                        # optional, in a second terminal: follows the gNB log
python3 sanity_check.py --rat sa
python3 run_dltest.py --rat sa --suite suites/minimum.yaml
python3 run_dltest.py --rat sa --suite suites/sms.yaml
```
Prepare the UE for SA:
- Set the preferred network mode to 5G.
- **Samsung Galaxy:** SA must be switched on in Developer options: Settings > Developer options > "5G network mode" > **SA**. The test network has no LTE anchor, so a UE left in NSA mode never attaches. Then lock the radio to the test cell: service menu `319712358#` > Network setting > Network mode > Band selection > **NR B78** only.
- The `ims` APN must allow NR. A carrier's preset `ims` APN may be limited to LTE, in which case the UE requests no IMS session on 5G.
- **iPhone:** there is no network-initiated detach on SA, so the framework asks you to toggle airplane mode for every case.

**If the UE does not attach on SA, test with PLMN `00101`.** Whether a UE uses 5G SA depends on the carrier profile in its firmware, and many carrier profiles do not enable SA yet. With such a PLMN the UE ignores the test cell even though the hardware supports SA. The test PLMN `00101` enables SA on the UEs we tried:
```bash
python3 imseption.py --rat sa setup --plmn 00101 --sim --adm <ADM>
```
The gNB refuses a dual-stack (IPv4v6) IMS session. The SA sanity check therefore reads which type the UE asks for and sets the subscription to match (IPv4, or IPv6 for an IPv6 or IPv4v6 request), then resets the UE once more.

#### 3. Stopping the core, and switching between LTE and SA
```bash
python3 run_dltest.py core down              # LTE core (also stops the eNB)
python3 run_dltest.py --rat sa core down     # SA core (also stops the gNB)
```
- **Use the same `--rat` you started with.** `core down` without `--rat sa` while the SA core is running stops only the services both cores share and leaves the rest running (`Network ... still in use`). Run it again with `--rat sa` to finish.
- **Only one core can run at a time.** The LTE and SA cores share container names, the Docker network and the subscriber databases. A command that would start the second one stops with `the LTE core is running ...; stop it first`.
- **Run `setup` after every switch**, in either direction. Without arguments it reuses the PLMN and subscriber in `.env`:
  ```bash
  python3 run_dltest.py core down               # leaving LTE
  python3 imseption.py --rat sa setup           # entering SA
  ```
- Check what is running with `docker ps`.

#### 4. Emulating another carrier
```bash
python3 setup.py --plmn 45008 --sim --adm <ADM>     # new PLMN in .env, core and SIM card
python3 sanity_check.py
python3 run_dltest.py --suite suites/minimum.yaml
```
The UE loads the IMS profile of the new carrier after it reads the reprogrammed SIM card, so reinsert the card or reboot the UE. Some profiles register to a P-CSCF port other than 5060 (KT uses 5080); the framework reads the port from the UE's profile and opens it on the P-CSCF for the length of the run (`P-CSCF also listens on port 5080: ...`).

### IMSeption_dl's Output
Each run writes a new directory; nothing is overwritten.
```
dl_framework/runs/plmn_<PLMN>/<UE>/<lte|sa>/<suite>/<timestamp>/
├── results.csv            one line per case: label and key observations
├── all_cases.json         every observation the oracle used, per case
├── final_result.json      cases and observed values grouped by label
├── events.log             the terminal output with timestamps
├── result/                the cases sorted by outcome
│   ├── vulnerability/<tc>_<case>/
│   ├── policy_weakness/<tc>_<case>/
│   ├── safe/<tc>_<case>/
│   └── inconclusive/<tc>_<case>/
├── cases/<tc>.yaml        the case as executed, and the Kamailio route it produced
├── pcap/<tc>.pcap         core-side packet trace
├── xfrm/<tc>.xfrm.txt     IPsec state and policy on the P-CSCF, one snapshot per second
├── device_log/<tc>.log    Android logcat or iOS syslog
└── pcscf_log/<tc>.log     P-CSCF log lines of the case
```
The sanity check writes `runs/plmn_<PLMN>/<UE>/<lte|sa>/sanity/<timestamp>/`.

Each case gets one of four labels:

| Folder | Meaning |
|---|---|
| `vulnerability` | The UE bypassed a required protection or exposed an attack primitive |
| `policy_weakness` | The UE selected a removed or weak algorithm |
| `safe` | The UE rejected or aborted without an insecure fallback |
| `inconclusive` | Delivery or execution could not be confirmed |

Each case leaves two captures. `tc_NNNN.enb.pcap` is the UE leg as the eNB handled it: what
the UE really sent and really received. `tc_NNNN.pcap` is the core-side capture, which shows
the messages the IMS core sent before the eNB touched them. `enb_log/tc_NNNN.log` says what the
eNB did to each of them.
```bash
RUN=runs/plmn_26202/<UE>/lte/minimum/<timestamp>
tshark -r $RUN/result/vulnerability/tc_0010_resp_420/tc_0010.enb.pcap -Y sip \
       -T fields -e frame.time_relative -e sip.Method -e sip.Status-Code -e sip.CSeq
```
A finished run can be classified again without any hardware: `python3 run_analyze.py <run directory>`.

**Where the mutation happens.** The paper's adversary is a compromised eNB, and that is where
IMSeption_dl applies a case: a helper container joins the network namespace of the srsRAN node and
takes over its GTP-U tunnel, so it changes exactly the bytes that node is about to put on the
radio. It holds no IMS key and never touches an IPsec-protected message; everything it needs it
reads from the plaintext signaling that crosses it. It reassembles what it has to: a reply the
core writes across TCP segments, or cuts into IP fragments, is put back together, rewritten, and
sent on the way it arrived. Pass `--mutate-at pcscf` to apply the same
case in the IMS core instead. The algorithms the network offers are not an attacker action and
are set in the P-CSCF in both modes.

The mechanism can be checked without a radio, a UE or a core:
```bash
IMSEPTION_ENB_CONTAINER_CHECK=1 python3 -m unittest dl_framework.tests.test_enb_container
```

### Test cases and the bugs they reproduce
The two suites cover the downlink findings of the paper (Table VII). A finding is reproduced for a UE when one of its cases lands in `result/vulnerability/` (DV) or `result/policy_weakness/` (DW).

| No. | Description | Test cases | Suite |
|---|---|---|---|
| DV1 | IMS-AKA bypass via direct 200 OK | `200_before_401`, `200_before_401_sms` | minimum, sms |
| DV2 | Plaintext MESSAGE accepted on the default SIP port after IPsec establishment | `sms_downlink_default_port` | sms |
| DV3 | Plaintext MESSAGE accepted on a protected port (port-c/port-s) | `normal_regi_sms_*_to_port-c`, `normal_regi_sms_*_to_port-s` | sms |
| DV4 | Unprotected second REGISTER after a Digest MD5 challenge | `digest_md5`, `nonce_md5`, `digest_md5_sess`, `nonce_md5_sess`, `401_MD5_sms` | minimum, sms |
| DV5 | Unprotected second REGISTER after invalid IPsec parameters | `invalid_ealg_alg`, `invalid_ealg_alg_sms` | minimum, sms |
| DV6-a | Non-IPsec re-registration after 406 Not Acceptable | `resp_406` | minimum |
| DV6-b | ... after a security-negotiation failure | `ipsec_*` (pairs the UE does not offer) | minimum |
| DV6-c | ... after a 401 without Security-Server | `no_ipsec_register` | minimum |
| DV6-d | ... after 420 Bad Extension (sec-agree) | `resp_420` | minimum |
| DW1 | Acceptance of weak IPsec algorithms (`des-ede3-cbc`, `hmac-md5-96`, `null`) | `ipsec_3des_*`, `ipsec_*_md5`, `ipsec_null_*` | minimum |

### Writing your own test case
A test case is a short YAML file. This one offers an encryption algorithm that no stack implements:
```yaml
# cases/custom/custom1.yaml
id: custom1_ealg_caesar
description: Offer an unknown encryption algorithm (ealg=caesar) in the 401 Security-Server.
target: 401
when:
  attempt: 1
headers:
  - param:
      hf: Security-Server
      name: ealg
      value: caesar
reset: airplane
```
```bash
python3 run_dltest.py --case cases/custom/custom1.yaml
```
A case can change, add or remove headers of the 401, replace the response with another status code, skip the challenge, pin the IPsec algorithms the P-CSCF selects, and send a plaintext or protected SIP MESSAGE. The oracle derives its rule from what the case manipulates, so a hand-written case is classified by the same criteria as the built-in ones. The full syntax is in [`dl_framework/docs/REFERENCE.md`](dl_framework/docs/REFERENCE.md#case-syntax).

[sim-card]: https://sysmocom.de/products/sim/sysmousim/index.html
[docker-install]: https://docs.docker.com/engine/install/ubuntu/
