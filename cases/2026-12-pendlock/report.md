---
id: 2026-12-pendlock
title: Pendlock, a Rust implant that only unlocks on its victim's computer
source: Bitdefender
source_url: https://github.com/bitdefender/malware-ioc/blob/master/2026_12-pendlock-iocs.csv
references:
  - https://www.bitdefender.com/en-us/blog/businessinsights/pendlock-rust-implant-malware-research
reliability: B
published: 2026-12-15
tlp: CLEAR
attack:
  - {id: T1480.001, name: Environmental Keying}
  - {id: T1574.001, name: DLL}
  - {id: T1543.003, name: Windows Service}
  - {id: T1569.002, name: Service Execution}
  - {id: T1134.002, name: Create Process with Token}
  - {id: T1055, name: Process Injection}
  - {id: T1102.001, name: Dead Drop Resolver}
  - {id: T1071.001, name: Web Protocols}
---

# Summary

Analyst's summary of the indicator list that Bitdefender published with its article on Pendlock.
The facts are theirs, the wording is ours. The article itself could not be read from here, so this
report only states what the list says.

Pendlock is an implant written in Rust. Bitdefender found it at victims in the UK and in Italy,
together with a similar tool named OpsAgent and a Linux trojan named Orion.

# What the list describes

1. A Windows service starts C:\Users\Public\kcinst.exe, which loads kcinst32.dll from the same
   folder. The DLL only decrypts its payload on a computer with the expected program name or
   Active Directory domain.
2. To become SYSTEM, Pendlock creates a temporary service named T9Svc plus eight hexadecimal
   characters. OpsAgent names its service OpsTemp plus four digits.
3. That service runs a batch file: C:\Users\Public plus eight hexadecimal characters for
   Pendlock, or C:\Users\Public\Documents\ops_ plus four digits for OpsAgent. It connects back
   through a named pipe called svchost_ or opsmanager_ plus eight characters.
4. Pendlock keeps keystrokes and clipboard text in files named container- in the folder
   INetCache\IE, and its state in files named crl- in Microsoft\Crypto\RSA\MachineCache.
5. Other pipes carry the output of programs it runs in memory, for example MSI_DU_ plus 16
   hexadecimal characters for screenshots.
6. Its web traffic poses as a cloud library with the User-Agent WorkspaceCloud-SDK/4.2.1.
7. All three tools read the address of their C2 from a page on GitHub.

# Indicators

- d26sgldutjtny4.cloudfront[.]net - C2 of Pendlock, UK
- d35htktbyt7nxc.cloudfront[.]net - C2 of Pendlock, Italy
- d19v1tntmz2i98.cloudfront[.]net - C2 of OpsAgent
- d39xdw70idetkz.cloudfront[.]net - C2 of OpsAgent
- sec-journalists-customize-engines.trycloudflare[.]com - C2 of OpsAgent
- 178.128.208[.]35 - C2 of Orion
- 157.20.104[.]111 - C2 of OpsAgent and Pendlock
- 45.76.191[.]94 - reported login page of the operator, not verified by Bitdefender
- 157.20.104[.]120 - C2 of Orion
- 157.20.105[.]98 - C2 of Orion
- 157.20.105[.]100 - C2 of OpsAgent
- 157.20.105[.]107 - C2 of OpsAgent
- 13.250.45[.]121 - C2 of OpsAgent
- hxxps://github[.]com/RonaldCMalcolm1983/staticPage - page with the C2 addresses

## File hashes (SHA-256)

- d9848d9e0615acc52626f144529a69147b341c9d662ba30775f820417f1fd825 - kcinst32.dll, loader keyed to a program name
- 959c9e6338aa50748cec160f6c80c866dc440a009faf8c67bf2b868a24d5ef6c - kcinst32.dll, loader keyed to a domain
- 00f6b67f49208d2f2f4444302d6e6a94ed4842951e24bdf5c6c145e0f2deff33 - unknown.ico, encrypted payload
- 9de27060fc4ba30caf152332ce9a8b29190dbc4918d21ef908cb56a7103b7e80 - shellcode, UK
- 371760c9fbdd4f500d3a14381b294fe8fb72574175219862096c3386fc5e85ca - Pendlock stager, UK
- 2068f44d2821f0e975937bd13f45f6963f3734ddf961fae2ac4ac7690395e67d - Pendlock 2.5.3, UK
- 7e8f6d4a55d58f1b4d9543ca2f2098f9cc2d1cab346ab60c016b2b3000bdff84 - Pendlock 2.5.3, UK, second download
- c5fb0deff2bcccc57beff253ca0ee7691bf47e5cebff91804fcce85d08b0301d - shellcode, Italy
- 421b77fec6b3c3b0b80a1caa092623167438170ac61ed87c43343bfaaed2925d - Pendlock stager, Italy
- e423440d128a7d2c8038fc6af504afd80ec14be24f0ad57551ed2e475a73e88c - Pendlock 2.5.2, Italy
- 640a1d4bb8cc4ef780aefe1ba9c2ad8e847bf9e940e5ab75d6026d167f971a85 - Pendlock 2.5.2, Italy
- a19facc512cf39cd223f1400a9baadc87ca4572f8f5f99920197d34597c9eacc - Pendlock 2.5.2, Italy
- ac24b51bb37ed2020c7754d3ec74c20228b6dd0e5bf6712f810672eb4534f5ce - Pendlock 2.5.2, Italy, third computer
- 4e8b69023192576fad2c5bba654fa99eefe51fba0067bab61c34e3ed4c918356 - Pendlock 2.5.3, Italy, without the key
- d64918afe645ed70b790ea2034d2279f399f128433bc1879cf9ac72300a45ee4 - linkinforeg.exe, OpsAgent test program
- 93cbb956fc0e5ac03639d213f6eec7db5923cadb46b49e56e7e006e3f36cea44 - OpsAgent wrapper
- ff8f885b3b60bb1deffc8c2de5fcd89b3591a3c53da8832e0d17d5c511bd6faa - OpsAgent shellcode
- 6d1d88ee4327a43b4fc3a2014ddef2d07d0e6ab77238d317e9007c5bc679a1ca - OpsAgent 5.2.8
- da2f0a3703d64e45341206c76f0e0dfd333715ceb8976353a232296cb94f68d4 - Orion, for Linux
