# Open5GS Core Tester

A graphical LTE / 5G procedure tester for [Open5GS](https://open5gs.org), written in C++17 with Qt 6.

The application plays the role of the radio access network and the handsets: one **gNB** and one **eNB**,
each hosting any number of simulated **UEs**. It connects to the AMF and the MME over SCTP, runs real
NGAP / S1AP / NAS procedures including authentication and NAS security, pushes user traffic through
GTP-U, and shows every exchanged message in a ladder diagram with a pass / fail verdict per test case.

![Message flow](docs/screenshot-flow.png)

> **Status: first version, not yet run against a live Open5GS.** Every encoder was checked against an
> independent ASN.1 implementation and all test cases pass against the bundled mock core (see
> [Verification](#verification)), but the development environment had no SCTP support, so the first run
> against a real core is still to be done. Please report what you see.

## Contents

- [Features](#features)
- [Build](#build)
- [Quick start with Open5GS](#quick-start-with-open5gs)
- [Try it without a core](#try-it-without-a-core-mock-core)
- [Using the application](#using-the-application)
- [Test cases](#test-cases)
- [Testing procedures without a ready-made test](#testing-procedures-without-a-ready-made-test)
- [Command line runner](#command-line-runner)
- [Verification](#verification)
- [Limitations and roadmap](#limitations-and-roadmap)
- [Project layout](#project-layout)
- [راهنمای فارسی](#راهنمای-فارسی)

## Features

- **5G SA**: NG Setup, NG Reset, RAN Configuration Update, initial / mobility / periodic registration,
  5G-AKA, NAS security mode, identity, configuration update, service request, AN release, paging,
  deregistration, PDU session establishment / modification / release.
- **LTE**: S1 Setup, Reset, eNB Configuration Update, attach (IMSI and GUTI), EPS-AKA, security mode,
  ESM information, tracking area update, service request, S1 release, paging, detach, additional PDN
  connectivity, PDN disconnect, dedicated bearers.
- **User plane**: ICMP echo through the GTP-U tunnel on N3 (with PDU Session Container) and S1-U.
- **Negative tests**: synch failure with AUTS re-synchronisation, MAC failure, wrong RES / RES\*,
  security mode reject.
- **Security**: Milenage, the EPS and 5GS key hierarchies, 128-EIA2 / 128-NIA2 and 128-EEA2 / 128-NEA2
  (plus the null algorithms), implemented without external crypto libraries.
- **About 50 ready-made test cases** with automatic preconditions: a test that needs a registered UE with a PDU
  session brings the UE into that state by itself and skips the steps that are already satisfied.
- **Procedure catalogue** of about 400 LTE / 5G procedures with the coverage of each one.
- **Message builder** to send any NGAP / S1AP PDU or NAS message, for everything that has no test case yet.
- **Ladder diagram**, decoded field tree and hex dump for every message, live UE state table, log,
  HTML / CSV report export.
- **Headless runner** (`coretester-cli`) for scripts and CI.

## Build

Requirements: Linux, CMake 3.16 or newer, a C++17 compiler, Qt 6 (Core, Network, Widgets). No ASN.1
compiler, OpenSSL or libsctp is needed; the kernel SCTP module must be available at run time.

```sh
# Ubuntu 22.04 / 24.04, Debian 12
sudo apt install build-essential cmake qt6-base-dev

git clone https://github.com/MahdiHamidpour/open5gs-core-tester.git
cd open5gs-core-tester
cmake -B build
cmake --build build -j
./build/coretester
```

`-DCORETESTER_BUILD_GUI=OFF` builds only the command line runner, which needs just Qt Core and Network.

## Quick start with Open5GS

1. Install Open5GS (latest release) and make sure `open5gs-amfd`, `open5gs-mmed` and the other daemons run.
2. Add a subscriber in the Open5GS WebUI or with `open5gs-dbctl`. The defaults of the tester match the
   Open5GS quick start:

   | Field | Default |
   |---|---|
   | IMSI | `999700000000001` |
   | K | `465B5CE8B199B49FAA5F0A2EE238A6BC` |
   | OPc | `E8ED289DEBA952E4283B54E88E6183CA` |
   | AMF | `8000` |
   | DNN / APN | `internet` |

3. Start `coretester`, open **Settings** and check:
   - **Radio identity**: MCC / MNC / TAC as in `amf.yaml` and `mme.yaml` (default `999` / `70` / `1`).
   - **Core network**: AMF address (default `127.0.0.5:38412`), MME address (default `127.0.0.2:36412`),
     slice SST / SD and DNN.
   - **Local endpoint**: the local address. The UPF sends downlink GTP-U packets to it, so it must be
     reachable from the UPF and must differ from the UPF address when everything runs on one host
     (`127.0.0.1` works for a default single-host installation).
   - **Subscribers**: one row per simulated UE.
4. Load the SCTP module if needed: `sudo modprobe sctp`.
5. Double-click **NG Setup**, then **Initial Registration**, **PDU Session Establishment** and
   **User plane: ICMP ping**. The ping target defaults to `10.45.0.1`, the `ogstun` address of the UPF.

Binding UDP port 2152 needs no special privileges, but the port must be free: stop UERANSIM / srsRAN on
the same address first.

## Try it without a core (mock core)

`tools/mock_core.py` is a small stand-in for AMF, MME and UPF. It is useful for a first look at the
application and it is what the self tests run against.

```sh
pip install pycrate cryptography
python3 tools/mock_core.py                                # terminal 1
./build/coretester --config tools/mock-core.json          # terminal 2
```

The mock core speaks NGAP / S1AP over TCP with a length prefix instead of SCTP, which is what the
transport setting "TCP (bundled mock core)" selects.

## Using the application

| Area | What it shows |
|---|---|
| **Test cases** (left) | All test cases grouped by RAT and area. Double-click runs one test; tick several and press **Run selected** (F5) for a campaign. The panel below describes the selected test and lists its steps. |
| **Procedure catalogue** (left) | About 400 procedures by protocol and interface with their coverage. Search by procedure or message name. Double-click runs the linked tests or opens the message builder. |
| **Message flow** (centre) | Ladder diagram. Blue arrows are NAS messages, green ones NGAP / S1AP, orange ones user plane packets, red ones failures. Banners mark the start and the verdict of each test. |
| **Results** | One row per executed test with duration and failure reason. |
| **UE state** | Registration and connection state, temporary identity and sessions of every UE. |
| **Message details** (right) | Decoded fields of the selected message (NGAP / S1AP IEs, NAS content, security header and MAC check) and a hex dump. |
| **Log** (bottom) | Simulator events and the progress of the running test. |

The UE selector in the toolbar chooses which subscriber the tests use. **Export report** writes an HTML
report with the results and the message trace of every test, or a CSV file.

## Test cases

`coretester-cli --list` prints all identifiers.

| Area | Test cases |
|---|---|
| NGAP management | NG Setup, NG Reset, RAN Configuration Update, Error Indication |
| 5GMM | Initial / periodic / mobility registration, service request, AN release, paging, deregistration (normal, switch-off), 5GMM status, UE radio capability |
| 5G security | Synch failure and re-synchronisation, MAC failure, wrong RES\*, security mode reject |
| 5GSM | PDU session establishment, second session, modification, release |
| S1AP management | S1 Setup, Reset, eNB Configuration Update, Error Indication |
| EMM | Attach, attach with GUTI, TAU (normal, periodic), service request, S1 release, paging, detach (normal, switch-off), EMM status, UE capability |
| LTE security | Synch failure, MAC failure, wrong RES, security mode reject |
| ESM | Additional PDN connectivity, PDN disconnect, bearer resource allocation, network initiated dedicated bearer |
| User plane | Ping through N3, ping through S1-U |
| End to end | Full 5G life cycle, full LTE life cycle, register / attach all UEs |

Notes:

- The paging tests and the dedicated bearer test wait up to 60 seconds for a trigger from the core side
  (for example `ping <UE address>` on the UPF host). **Run all** skips them.
- The additional PDN tests use the APN `ims`, which must exist in the subscriber profile.
- Expected reactions to the negative tests follow the specifications; where Open5GS behaves differently
  the test shows what was received.

## Testing procedures without a ready-made test

The catalogue marks every procedure with one of four coverage levels:

| Coverage | Meaning |
|---|---|
| **Automated test** | A test case exists; double-click runs it. |
| **Message builder** | An NGAP, S1AP or NAS procedure without a test case. Compose the message in the builder and watch the reaction of the core in the message flow. |
| **Triggered indirectly** | A procedure between core functions (S6a, S11, PFCP, SBI …). A RAN simulator cannot send it, but the listed test cases make the core execute it; verify it in the Open5GS logs or with Wireshark. |
| **Not covered yet** | Needs a peer that is not simulated yet, see the roadmap. |

The **message builder** (toolbar) has two tabs:

- **NGAP / S1AP PDU**: choose procedure code, PDU type and criticality, add protocol IEs with their
  APER-encoded value in hex, or paste a complete PDU (for example copied from Wireshark). "Insert UE IDs"
  adds the AMF / RAN (or MME / eNB) UE identifiers of the selected UE.
- **NAS message**: type a plain NAS message in hex or start from a template. It is integrity protected
  and ciphered with the current security context of the UE and sent in Uplink NAS Transport.

This also allows testing procedures that Open5GS does not implement: the expected result is then an
Error Indication, a status message or a reject, which is visible in the flow.

## Command line runner

```sh
./build/coretester-cli --list
./build/coretester-cli --config my.json --trace nr.register nr.pdu.establish nr.ping
./build/coretester-cli --config my.json --rat LTE
```

The exit code is 0 when all selected tests pass. The configuration file is the JSON written by
**Settings → Export**; the GUI stores its own copy under `~/.config/coretester/`.

## Verification

- `test_crypto`: AES (FIPS-197), Milenage (TS 35.208 test set 1), HMAC-SHA-256 (RFC 4231),
  128-EIA2 and 128-EEA2 (TS 33.401 Annex C).
- `dump_ngap` / `dump_s1ap` with `tests/check_*.py`: every NGAP and S1AP message the tester can send is
  decoded and re-encoded by [pycrate](https://github.com/pycrate-org/pycrate) and must match bit for bit.
- `tools/mock_core.py` is written independently in Python (pycrate for ASN.1, `cryptography` for AES) and
  verifies RES\*, the NAS MACs, ciphered containers and AUTS, so the key derivation and NAS security of
  the C++ code are cross-checked by a second implementation.

```sh
pip install pycrate cryptography
tests/run_selftests.sh build
```

## Limitations and roadmap

Known limitations of this version:

- Not yet validated against a live Open5GS (see the note at the top).
- NAS algorithms: only null and AES based ones (EEA0/EEA2, EIA2 and their 5G equivalents). SNOW 3G and
  ZUC are missing, so `integrity_order` / `ciphering_order` in Open5GS must allow NIA2 / EIA2, which is
  the default.
- SUCI uses the null protection scheme only. IPv4 only. One gNB and one eNB.
- Received messages are decoded in depth only for the IEs the simulator needs; other IEs are shown in hex.
- Handover (S1, X2, N2, Xn) needs a second RAN node and is not implemented.
- Core-internal interfaces (Diameter, GTPv2-C, PFCP, SBI) are only exercised indirectly.
- The procedure catalogue was written from memory and has not been checked line by line against 3GPP.

Planned next:

1. Fixes from the first runs against a real Open5GS.
2. Second gNB / eNB for N2, S1, Xn and X2 handover and path switch.
3. SNOW 3G and ZUC, SUCI profile A / B, IPv6 and IPv4v6 sessions.
4. Saved custom scenarios built from message builder steps with expected responses.
5. Peer simulators for core-internal interfaces (PFCP, GTPv2-C, Diameter S6a, SBI) to test single
   network functions in isolation.
6. Load mode with many UEs and pcap export.

## Project layout

```
src/core    APER codec, crypto, SCTP / TCP transport, GTP-U
src/proto   NGAP, S1AP, 5GS NAS, EPS NAS, NAS security
src/sim     gNB + UE and eNB + UE simulators, scenario engine, test catalogue
src/ui      Qt Widgets user interface
resources   procedure catalogue (JSON), style sheet
tools       mock core, constant generator
tests       known-answer tests and ASN.1 cross-checks
```

## License

MIT, see [LICENSE](LICENSE).

---

<div dir="rtl">

## راهنمای فارسی

این برنامه یک ابزار گرافیکی برای تست پراسیجرهای LTE و 5G روی هسته Open5GS است که با C++17 و Qt 6 نوشته
شده. برنامه نقش شبکه رادیویی و گوشی را بازی می‌کند: یک gNB و یک eNB که هر کدام چند UE شبیه‌سازی‌شده دارند.
با SCTP به AMF و MME وصل می‌شود، پراسیجرهای واقعی NGAP، S1AP و NAS را همراه با احراز هویت و امنیت NAS اجرا
می‌کند، ترافیک کاربر را از تونل GTP-U می‌فرستد و همه پیام‌ها را در یک Ladder Diagram با نتیجه Pass / Fail
نشان می‌دهد.

**وضعیت:** این نسخه اول است و هنوز روی Open5GS واقعی اجرا نشده. همه پیام‌ها با یک پیاده‌سازی مستقل ASN.1
مقایسه شده‌اند و همه تست‌ها روی Mock Core همراه برنامه پاس می‌شوند، ولی محیط توسعه SCTP نداشت.

### ساخت

```sh
sudo apt install build-essential cmake qt6-base-dev
cmake -B build && cmake --build build -j
./build/coretester
```

### شروع سریع

۱. در Open5GS یک مشترک بسازید (پیش‌فرض برنامه همان مشترک نمونه Open5GS است: IMSI برابر
`999700000000001`).

۲. برنامه را اجرا کنید و در **Settings** این موارد را مطابق `amf.yaml` و `mme.yaml` تنظیم کنید: MCC، MNC،
TAC، آدرس AMF و MME، Slice، DNN و APN.

۳. در بخش **Local endpoint** آدرس محلی را وارد کنید. UPF بسته‌های Downlink را به این آدرس می‌فرستد، پس باید
از UPF در دسترس باشد و اگر همه چیز روی یک ماشین است با آدرس UPF فرق داشته باشد.

۴. اگر لازم است ماژول SCTP را بارگذاری کنید: `sudo modprobe sctp`.

۵. به ترتیب روی **NG Setup**، **Initial Registration**، **PDU Session Establishment** و **ICMP ping**
دابل‌کلیک کنید.

### تست بدون هسته واقعی

```sh
pip install pycrate cryptography
python3 tools/mock_core.py
./build/coretester --config tools/mock-core.json
```

### پوشش پراسیجرها

تب **Procedure catalogue** حدود ۴۰۰ پراسیجر را با یکی از این چهار وضعیت نشان می‌دهد:

- **Automated test:** تست آماده دارد و با دابل‌کلیک اجرا می‌شود.
- **Message builder:** پراسیجر NGAP، S1AP یا NAS که تست آماده ندارد. پیام را در پیام‌ساز می‌سازید و واکنش
  هسته را در Message flow می‌بینید. با همین روش می‌توان پراسیجرهایی را هم تست کرد که Open5GS پیاده‌سازی
  نکرده است.
- **Triggered indirectly:** پراسیجرهای بین اجزای هسته (S6a، S11، PFCP، SBI). شبیه‌ساز RAN نمی‌تواند آن‌ها را
  مستقیم بفرستد، ولی تست‌های ذکرشده باعث اجرای آن‌ها در هسته می‌شوند.
- **Not covered yet:** به شبیه‌سازی یک گره دیگر نیاز دارد و در برنامه توسعه آمده است.

محدودیت‌ها و برنامه نسخه‌های بعد در بخش [Limitations and roadmap](#limitations-and-roadmap) آمده است.

</div>
