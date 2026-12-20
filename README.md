## IMSeption: Exposing Gaps in IMS Security Across Devices and Mobile Networks

**IMSeption** is an over-the-air testing framework that checks whether IMS registration stays protected on both of its ends: the commercial UE and the commercial network. IMS (VoLTE/VoNR, SMS over IMS) protects SIP with IMS-AKA authentication and IPsec, and this protection is meant to hold even when the other side misbehaves. IMSeption tests the two directions separately. In the **downlink** direction it runs a controlled LTE or 5G SA network with an IMS core, plays a compromised eNB that changes what the UE receives during registration or injects a plaintext SIP MESSAGE, and classifies how the UE reacts. In the **uplink** direction it attaches to a live LTE network with srsUE and a physical USIM, sends unmodified or mutated REGISTER requests, and records what the network's P-CSCF and S-CSCF accept. In the evaluation of 13 commercial UEs from Samsung, Google and Apple, the downlink framework uncovered UE implementations that permit IMS-AKA bypass, accept plaintext SIP on IPsec-protected ports, and fall back to unprotected registration.

For more details, please refer to our paper, *IMSeption: Exposing Gaps in IMS Security Across Devices and Mobile Networks* (NDSS 2027).

This repository contains the two testing frameworks. Please refer to the README in each folder for installation and usage:

| Folder | Framework | Target |
|---|---|---|
| [`downlink/`](downlink/README.md) | Downlink testing framework (IMSeption_dl) | Commercial UEs |
| [`uplink/`](uplink/README.md) | Uplink testing framework (SIP-over-srsUE) | Commercial networks |
