---
id: 2026-12-iso-valleyrat
title: Disk images side-load a loader that fetches ValleyRAT from the Polygon blockchain
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-15-Side-loading-activity-for-blockchain-staged-loader.txt
references:
  - https://x.com/Unit42_Intel/status/2132945557974823234
reliability: B
published: 2026-12-15
observed: 2026-12-09
tlp: CLEAR
attack:
  - {id: T1566.003, name: Spearphishing via Service}
  - {id: T1204.002, name: Malicious File}
  - {id: T1574.001, name: DLL}
  - {id: T1055, name: Process Injection}
  - {id: T1102.001, name: Dead Drop Resolver}
  - {id: T1547.001, name: Registry Run Keys / Startup Folder}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

On 2026-12-08 and 2026-12-09 several computers were attacked with ISO disk images sent through
web messaging. Unit 42 has moderate to high confidence that the goal was to install ValleyRAT,
also known as Winos 4.0.

# Attack chain

1. The disk image holds a renamed copy of a signed profiling program and a malicious
   VSPMsg.dll. Starting the program makes it load the DLL. VSPMsg.dll is also the name of a
   legitimate library, so the name alone proves nothing.
2. The DLL switches off script scanning and event tracing, reads encrypted data from a smart
   contract on the Polygon blockchain, decrypts it and injects it into another process.
3. The injected explorer.exe or RuntimeBroker.exe looks up its C2 through public
   DNS-over-HTTPS services and connects to it on port 443.
4. For persistence, the malware copies the signed program, VSPMsg.dll and config.log to a
   random folder below C:\ProgramData\EdgeUpdate. The DLL is padded to more than 100 MiB, which
   is more than many scanners will read. A Run key value named MicrosoftUpdate starts it.

# Indicators

## File hashes (SHA-256)

- b2d2d07556b38e5154d8d09cfb92f288eb8ae97a4c85a5ff879a04d46c2ae715 - VSPMsg.dll, loader of 8 December
- e121ebf0e6f1fcfca80da321730458bf29064fed77917ff19d40edf8396f2e28 - VSPMsg.dll, loader of 9 December
- c3ea345dfacace71148a5c6095ff598adcd2a6da3e430e5d8559f500a46dc6e3 - VSPMsg.dll, second loader of 9 December
- 23458ca4c2aa49bbfc8a41bb88c8693fcd07a780a83f17c3000b2d13d407e678 - VSPMsg.dll, padded copy
- e20f48e098984796ce4d28c1f77a18ac4af50413d7e4ba5dd4aa8d2bc7f7de34 - price list_299d.iso
- e50aa41ad9e21d8c68907463a4e282202a0186216960f92dd429acd2f055c830 - Memories_5d99.iso
- 24628e95c39c1338e1cf1152352dbbb756f15b482f8fd3cba71203b051d15e1c - relationship chart_1801.iso

## Malicious IP addresses

- 8.218.74[.]86 - C2 on port 443, 8 December
- 47.84.27[.]47 - C2 on port 443, 9 December

## Legitimate programs and services that were abused

- a150614db8802e3700db945c42f7e9c2fb03cfdcbea7854b0b072a2e35a11b77 - the signed profiling program
- polygon-bor-rpc.publicnode[.]com - public access point to the Polygon blockchain
- polygon.gateway.tenderly[.]co - public access point to the Polygon blockchain
- polygon.api.onfinality[.]io - public access point to the Polygon blockchain
- cloudflare-dns[.]com - public DNS-over-HTTPS service
- dns[.]google - public DNS-over-HTTPS service
- doh[.]pub - public DNS-over-HTTPS service
- dns.alidns[.]com - public DNS-over-HTTPS service
