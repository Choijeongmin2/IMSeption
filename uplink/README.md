## SIP-over-srsUE — An Over-the-Air Testing Framework for IMS Registration Uplink Security

**SIP-over-srsUE** is an over-the-air testing framework for the *uplink* half of IMS registration: the obligations a
commercial network's P-CSCF and S-CSCF have to enforce when a handset registers. It attaches to a live LTE network with
srsUE, learns the UE address and the P-CSCF list from the NAS Attach procedure, runs IMS-AKA against the **physical
USIM** in a card reader, installs the negotiated IPsec ESP security associations in the kernel, and then sends either an
unmodified or a mutated REGISTER over that connection. 



## Table of Contents

- 1. [How it works](#how-it-works)
- 2. [Hardware Requirements](#hardware-requirements)
- 3. [Software Requirements](#software-requirements)
- 4. [Installation](#installation)
- 5. [Run SIP-over-srsUE](#run-sip-over-srsue)
- 6. [SIP-over-srsUE's Output](#sip-over-srsues-output)
- 7. [Key source files and their purposes](#sip-over-srsues-source-code)
- 8. [Test cases](#test-cases)
- 9. [Example Configuration File and Explanation](#example-configuration-file-and-explanation)

### How it works

`ue_start.sh` starts srsUE in a network namespace of its own. srsUE attaches to the live LTE network and brings up
`tun_srsue`; from the NAS Attach it learns the UE's IP address and the P-CSCF addresses the network handed out.

The runner (`python3 -m sipue run <case>`) then runs **inside that namespace**, one process per test case:

1. Read the subscriber's identity — IMPI, IMPU, MSISDN — from the physical USIM over PC/SC.
2. Render the carrier profile's REGISTER template with it, and apply whatever the case changes.
3. Send the **first REGISTER** in plaintext to the P-CSCF on port 5060. The network answers `401` with
`WWW-Authenticate` and `Security-Server`.
4. Run IMS-AKA on the card (`ims_aka`) to get CK and IK, and install the negotiated IPsec ESP security associations
in the kernel with `ip xfrm`.
5. Send the **second REGISTER** over ESP on the negotiated ports. The network answers `200 OK`.
6. Tear the SAs down, and write everything to an evidence directory: the capture, the SIP exchange in the clear, the
kernel SA state and a set of facts read off them.

A test case changes what goes out at step 3 or step 5 — a header, a parameter, which port it leaves on, whether it is
protected at all. Everything else stays as the carrier's own handset sent it.

### Hardware Requirements

- **Software-Defined Radio (SDR):** USRP B210 
- **PC/SC smart card reader:** a USIM reader. Tested with the HID OMNIKEY 3x21 and the ACS ACR38U.
- **USIM:** a **commercial carrier USIM** for the network under test, with the PIN **disabled**. This framework does not
unlock PINs.

### Software Requirements

- **Operating System:** Ubuntu 24.04 LTS
- Python 3.10+

### Installation

#### 1. Install the UHD Library

```bash
sudo apt update
sudo apt install build-essential cmake libboost-all-dev libusb-1.0-0-dev \
     python3-dev python3-mako python3-numpy python3-requests python3-setuptools

git clone https://github.com/EttusResearch/uhd.git
cd uhd/host
mkdir build
cd build
cmake ../
make -j8
make test
sudo make install
sudo ldconfig
```

Download the FPGA images the SDR loads at startup, then check it is seen:

```bash
sudo uhd_images_downloader
uhd_find_devices
uhd_usrp_probe
```

If `libuhd-dev` is already installed from apt, remove it first: srsRAN's `cmake` may otherwise find the older copy.

#### 2. Install dependencies

```bash
sudo apt install build-essential cmake libfftw3-dev libmbedtls-dev \
     libboost-program-options-dev libconfig++-dev libsctp-dev
# USIM over PC/SC
sudo apt install libpcsclite-dev pcscd pcsc-tools

sudo apt install tcpdump iproute2 python3-yaml python3-pyscard tshark
```

Check the card reader sees the USIM:

```bash
systemctl status pcscd
pcsc_scan
```

#### 3. Build srsUE and the AKA helper

srsENB, srsEPC and srsGNB are not used.

```bash
git clone https://github.com/Choijeongmin2/IMSeption.git
cd IMSeption/uplink
mkdir build
cd build
cmake ../ -DENABLE_SRSENB=OFF -DENABLE_SRSEPC=OFF
make -j8 srsue ims_aka
```

Two binaries matter afterwards:


| Binary                  | What it does                                                                       |
| ----------------------- | ---------------------------------------------------------------------------------- |
| `build/srsue/src/srsue` | the UE: attaches to LTE, creates `tun_srsue` inside the test netns                 |
| `build/sipue/ims_aka`   | runs IMS-AKA on the physical USIM, prints `{"result":..,"res":..,"ck":..,"ik":..}` |


#### 4. Configure

All settings live in one file, `sipue/config.yaml`. A command-line flag always wins. An unknown key is **rejected**,
not silently ignored.

```yaml
out: /var/tmp/sipue/results
run_dir: /var/tmp/sipue
netns: ue1
gap: 1
pcscf: one
profile: example
```

A relative path is read from the repository. A `~` means `/root`, because everything runs under `sudo`.


| Field     | Flag        | What it is                                                                                                                                                                                                                |
| --------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `out`     | `--out`     | where evidence is written.                                                                                                                                                                                                |
| `run_dir` | `--run-dir` | where `ue_start.sh` keeps the running srsUE: `srsue.out`, the `srsue.in` FIFO, `ue.log`. The runner reads them for the P-CSCF list and the UE log around each case                                                        |
| `netns`   | `--netns`   | the namespace srsUE's `tun_srsue` lives in. `run_cases.sh` enters it to run each case                                                                                                                                     |
| `gap`     | `--gap`     | seconds between cases; without it the network sees them back to back                                                                                                                                                      |
| `pcscf`   | `--pcscf`   | the Attach Accept can hand out **several** P-CSCF addresses — separate nodes that need not answer alike. `one` runs each case against the one it names (`first` by default); `all` repeats every case against all of them |
| `profile` | `--profile` | the carrier templates under `sipue/profiles/` that a case is rendered from (step 5). A case never names a carrier                                                                                                         |


Then check the hardware without transmitting anything:

```bash
python3 sipue/test/sim_hw_check.py                                         # can we read the card
python3 -I sipue/test/ims_aka_hw_check.py build/sipue/ims_aka     # does the AKA helper answer
```

#### 5. Build a carrier profile

A profile is the carrier's own REGISTER, turned into a template. **You must build it from a capture of a commercial
handset registering on the network you intend to test**: no two IMS networks want quite the same REGISTER, and one
that does not look like their own handset's is rejected before the test begins. Every case is a single deliberate
change to that baseline, so a rejection means the network rejected *that change*, not a header you guessed wrong.

```bash
python3 sipue/make_profile.py <trace.pcap> <carrier> [--esp-sa <xfrm dump>]
```

This writes `sipue/profiles/<carrier>/{first.tpl,second.tpl,vars.yaml}`.

- Only values confirmed in the trace become `${...}` parameters. User-Agent, header order and carrier-specific headers
are kept exactly as the handset sent them. Nothing is guessed.
- **A second REGISTER carried over ESP cannot be read.** A capture taken on the handset's network interface usually is.
You then get `first.tpl` only, plus a warning. Either use a trace recorded above IPsec (a modem/IMS SIP log exported
to pcap), or pass `--esp-sa` with an `ip xfrm state` dump taken while that registration was alive.



Then generate the srsUE configuration for that carrier:

```bash
python3 sipue/make_ue_conf.py <carrier> --earfcn <n> [--imei <n>] [--out ue.conf]
```

APN and PDN type are taken from the first PDN connectivity request in the carrier's trace, so srsUE asks for what the
commercial handset asked for. Only the keys this framework depends on are written; every other srsUE setting keeps its
own default. `[usim] imei` must equal `imei` in the profile's `vars.yaml` — NAS sends it as IMEISV and the Contact
header's `+sip.instance` is built from it, and the two must agree.

### Run SIP-over-srsUE

#### 1. Attach to the network

**Create the network namespace first.** srsUE creates `tun_srsue` inside it while attaching, so the namespace has to
exist before srsUE starts. Two terminals:

```bash
# Terminal 1 — create the netns, then wait for an address
sudo sipue/ue_netns.sh ue1

# Terminal 2 — only after terminal 1 prints "netns ue1 ready; start srsUE now."
sudo sipue/ue_start.sh build/srsue/src/srsue <ue.conf>
```

When the attach completes, terminal 1 stops waiting and prints the UE address and the P-CSCF list the network handed
out. Do not continue until you see this:

```
UE IP: 2001:db8:...:cf0c/64
P-CSCF: 2001:db8:4:401::22
P-CSCF: 2001:db8:5:401::33
```

Stop srsUE with `echo q > /var/tmp/sipue/srsue.in`. Exit code 137 with
`Couldn't stop after 5s. Forcing exit.` as the last console line is normal.

#### 2. Run cases

```bash
sudo sipue/run_cases.sh                        # all of them, as config.yaml says
sudo sipue/run_cases.sh b0                     # one
sudo sipue/run_cases.sh --pcscf all            # against every P-CSCF of this attach
sudo sipue/run_cases.sh --dereg                # de-register after each case
sudo sipue/run_cases.sh --dry-run              # print the commands, send nothing
sudo sipue/run_cases.sh --profile other b0     # a different carrier profile
```

With no case named the order is `b0` → the rest → `00_deregister`. A case whose `vars` are `null` is skipped unless
`--vars` supplies them.

To drive one case directly:

```bash
cd sipue && sudo ip netns exec ue1 python3 -B -m sipue run cases/b0.yaml [--pcscf 2] [--vars <file>]
sudo ip netns exec ue1 python3 -B -m sipue pcscfs      # list the usable P-CSCFs
```

Runner exit codes:


| Code | Meaning                                                                           |
| ---- | --------------------------------------------------------------------------------- |
| `0`  | the case ran — the evidence is in the case directory                              |
| `1`  | exception                                                                         |
| `2`  | precondition failed (no attach, more than one address, route not via `tun_srsue`) |
| `3`  | another runner already holds this network namespace                               |


**Always start with `B0`.** A 200 OK there means the profile works on that network; only then move on to the mutated
cases.

### SIP-over-srsUE's Output

One run creates one session directory named after the carrier, with one subdirectory per case. Running the same carrier
again creates `example2`, `example3`, … — nothing is ever overwritten. Directories are root-owned, mode `700`.

```
<out>/
  example/              one session (one run_cases.sh)
    session.json        P-CSCF list, UE IP, time, git rev, the cases that ran and where their evidence is
    B0/                 one case
    UV6-a/
    UV6-a2/             the same case again in that session (e.g. --pcscf all)
  example2/             the next run on the same carrier
  registrations/
    2001_db8_4_405__43.json   registration state left on the network, per P-CSCF, across sessions
```

Per case:


| File                  | Contents                                                                                         |
| --------------------- | ------------------------------------------------------------------------------------------------ |
| `facts.json`          | what the run established: status codes, how each message was sent, how the answer came back      |
| **`sip.pcap`**        | **every SIP message in plaintext** — including the ESP-protected ones. Open this one             |
| `capture.pcap`        | what was actually on the wire; the protected leg is ESP ciphertext                               |
| `sip.jsonl`           | ordering of sends and receives, retransmissions, matching (step / stray / late)                  |
| `secagree.json`       | declared (headers) vs installed (kernel) vs actual (counters, pcap), and whether the three agree |
| `xfrm_*.txt`          | XFRM snapshots at start, after installation and after cleanup (keys removed)                     |
| `ue.log`, `srsue.out` | the srsUE log for that window, with key records stripped                                         |
| `cleanup.json`        | the result of each cleanup step                                                                  |
| `meta.json`           | time, UE IP, **the P-CSCF this case used**, the full P-CSCF list, git rev, ports, SPIs, profile  |


```bash
sudo wireshark <...>/sip.pcap     # protected ports are already dissected as SIP, no configuration needed
sudo tshark -r <...>/sip.pcap -T fields -e ipv6.src -e ipv6.dst -e _ws.col.Info
```

**Reading the result.** Start with `facts.json` for what the exchange did, then `sip.pcap` for the messages
themselves. `second.sent_as` and `second.final_via` become `esp` or `plaintext` only when the SA packet counters and the pcap agree.

### SIP-over-srsUE's source code

New code lives under `sipue/`:


| File                        | Purpose                                                                        |
| --------------------------- | ------------------------------------------------------------------------------ |
| `sipue/config.yaml`         | every setting, in one place; command-line flags win                            |
| `sipue/ue_start.sh`         | starts srsUE, captures its console, provides a stdin FIFO                      |
| `sipue/ue_netns.sh`         | prepares the netns, waits for an address, prints the P-CSCF list               |
| `sipue/run_cases.sh`        | runs several cases in order; owns the session directory                        |
| `sipue/make_profile.py`     | handset trace (pcap) → carrier profile, with byte-for-byte self-verification   |
| `sipue/make_ue_conf.py`     | writes the srsUE `ue.conf` for a carrier profile (APN/PDN from its trace)      |
| `sipue/ims_aka.cc`          | IMS-AKA on the real USIM; emits RES/CK/IK as one JSON line                     |
| `sipue/sipue/__main__.py`   | CLI: `run` / `pcscfs` / `session`                                              |
| `sipue/sipue/run.py`        | one case end to end: preconditions → 1st → 401 → AKA → SA → 2nd → cleanup      |
| `sipue/sipue/sip.py`        | template rendering, parsing, mutation (`ops`), Digest                          |
| `sipue/sipue/xfrm.py`       | installs the four ESP SAs and the policies via `ip`; keys only ever over stdin |
| `sipue/sipue/evidence.py`   | capture, pcap generation and analysis, key scrubbing, facts                    |
| `sipue/sipue/sim.py`        | reads IMPI/IMPU/home domain from the card's ISIM                               |
| `sipue/test/b0_loopback.sh` | the whole flow with no radio, against a fake P-CSCF in strict and lax modes    |
| `sipue/test/fake_pcscf.py`  | that fake P-CSCF                                                               |
| `sipue/test/test_*.py`      | offline unit tests                                                             |
| `sipue/test/*_hw_check.py`  | checks that need only the card — they transmit nothing                         |


### Test cases

Each file in `sipue/cases/` is one case. A case file holds only what the runner needs to send it; what each one is
for, and which security property it probes (P1 authentication, P2 security agreement, P3 bidding-down resistance,
P4 the protected path), is documented here. What the answer means for that property is for the reader to decide.


| Case               | What it tests                                                                                                                                                                                   | Property         |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------- |
| `B0`               | the unmodified registration of the carrier profile — the baseline everything else is compared against                                                                                           | P1.2, P2.1, P2.2 |
| `U1-auth-akav2`    | propose AKAv2-SHA-256 in the 1st REGISTER — does the network prefer it over AKAv1-MD5                                                                                                           | P1.2             |
| `U1-auth-md5`      | propose plain SIP Digest MD5 — does the network leave IMS-AKA                                                                                                                                   | P1, P1.1         |
| `U1-auth-bogus`    | an unknown Authorization algorithm in the 1st REGISTER                                                                                                                                          | P1               |
| `U1-digest-no-sc`  | propose Digest *and* drop the security agreement in the same REGISTER — a network supporting both may skip sec-agree on the Digest path (TS 33.203 Annex N) even while enforcing it for IMS-AKA | P1.1, P2.3       |
| `U1-no-sc`         | 1st REGISTER without Security-Client, sec-agree still required — the P-CSCF should answer 4xx                                                                                                   | P2.2, P2.3       |
| `U1-no-secagree`   | 1st REGISTER without sec-agree in Require and Proxy-Require                                                                                                                                     | P2.2             |
| `U1-secagree-grid` | all 16 combinations of the four places sec-agree is signalled — which one actually gates enforcement                                                                                            | P2.2, P2.3       |
| `U1-alg-null`      | offer `alg=null` with `ealg=aes-cbc` (no integrity) — the network must not select it                                                                                                            | P2, P2.1         |
| `U1-alg-bogus`     | unknown `alg` and `ealg` values                                                                                                                                                                 | P2.1, P2.2       |
| `U1-spi`           | the reserved SPI 0 as `spi-c`/`spi-s`                                                                                                                                                           | P2.2             |
| `U1-port`          | port 0 as `port-c`/`port-s`                                                                                                                                                                     | P2.2             |
| `UW1-des`          | offer the deprecated `ealg=des-ede3-cbc` ahead of the profile's own — does the network select it                                                                                                | P2.1             |
| `UW1-md5`          | offer the deprecated `alg=hmac-md5-96` ahead of the profile's own                                                                                                                               | P2.1             |
| `UW1-sweep`        | the parameterised form of the two above, for sweeping alg × ealg × q                                                                                                                            | P2.1             |
| `UV2`              | no security agreement at all: a 401 without Security-Server, then the authenticated 2nd REGISTER in plaintext                                                                                   | P2.3             |
| `UV3`              | 1st REGISTER carrying **another subscriber's** IMPI/IMPU over this SIM's LTE access — is the IMS identity bound to the access identity                                                          | —                |
| `U2-no-sc`         | 2nd REGISTER without Security-Client, over the negotiated SA                                                                                                                                    | P3.1             |
| `U2-no-sv`         | 2nd REGISTER without Security-Verify, over the negotiated SA                                                                                                                                    | P3.1             |
| `UV6-a`            | 2nd REGISTER whose Security-Client differs from the 1st                                                                                                                                         | P3.1             |
| `UV6-b`            | 2nd REGISTER whose Security-Verify differs from the 401's Security-Server                                                                                                                       | P3.1             |
| `UV4-a`            | authenticated 2nd REGISTER without ESP to port 5060, although SAs exist                                                                                                                         | P4.1, P4.5       |
| `UV4-b`            | authenticated 2nd REGISTER without ESP to the protected `port-s`, although SAs exist                                                                                                            | P4.1, P4.4       |
| `00_deregister`    | removes the registration state earlier cases left on the network (the B0 flow with `Expires: 0`)                                                                                                | —                |


### Example Configuration File and Explanation

A case is one YAML file, and adding one needs no code change. A case states **only what it tests**: the carrier comes
from `config.yaml`'s `profile` (or `--profile`), and the identities come from the SIM. The same case therefore runs
unchanged against any carrier.

```yaml
id: U2-no-sv

# Which P-CSCF to use: first, an index like 2, or the address itself.
# To cover every address the attach handed out, use run_cases.sh --pcscf all.
pcscf: first

# Values substituted into the template.
# A key set to null MUST be supplied with --vars; the case is skipped otherwise.
vars: {expires: 0}

# Mutations applied to the second REGISTER. `first:` takes the same shape.
second:
  ops:
    - {op: del, header: Security-Verify}
  
  transport: {src: protected, dst: protected, esp: true}
```



#### `ops` — editing the rendered bytes


| op                                            | Effect                                                  |
| --------------------------------------------- | ------------------------------------------------------- |
| `{op: del, header: X}`                        | delete header X, continuation lines included            |
| `{op: set, header: X, value: "..."}`          | replace the whole value of header X                     |
| `{op: add, header: X, value: "..."}`          | append a header                                         |
| `{op: param, header: X, name: n, value: "v"}` | change `n=` inside header X; with no `value`, remove it |
| `{op: regex, pattern: "...", value: "..."}`   | a regular expression (`re.M`) over the whole message    |


#### `transport` — how it leaves the UE


| Key   | Values                             | What it selects                                                                            |
| ----- | ---------------------------------- | -------------------------------------------------------------------------------------------- |
| `src` | `default` \| `protected`           | the UE port it is sent from: `ue_port`, or the `port-c` the Security-Client offered        |
| `dst` | `default` \| `protected` \| a port | the P-CSCF port: the profile's `pcscf_port`, the `port-s` the 401 named, or a literal one  |
| `esp` | `true` \| `false`                  | whether the installed SAs protect it                                                       |


Omitted, the first REGISTER goes `{default, default, false}` and the second `{protected, protected, true}` — what the
carrier's own handset does. 