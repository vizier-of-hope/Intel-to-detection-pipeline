---
id: 2026-12-teams-mister-shell
title: Fake IT support on Teams installs Mister Shell and EtherRAT through Quick Assist
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-09-Fake-IT-Support-for-Mister-Shell-RAT-and-EtherRAT-Dropper.txt
references:
  - https://x.com/Unit42_Intel/status/2130805712095687047
reliability: B
published: 2026-12-09
observed: 2026-12-02
tlp: CLEAR
attack:
  - {id: T1566.004, name: Spearphishing Voice}
  - {id: T1684.001, name: Impersonation}
  - {id: T1219.002, name: Remote Desktop Software}
  - {id: T1218.007, name: Msiexec}
  - {id: T1547.001, name: Registry Run Keys / Startup Folder}
  - {id: T1105, name: Ingress Tool Transfer}
  - {id: T1059.007, name: JavaScript}
  - {id: T1102.001, name: Dead Drop Resolver}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

An attacker posing as IT support called an employee on Microsoft Teams and talked them into
starting Quick Assist. With control of the screen, the attacker downloaded and ran two
installers. The operators look for Active Directory domains, which fits a group that sells
access or prepares ransomware.

# Attack chain

1. The attacker downloads z2026v.msi and nv26.msi from a server they rent at Azure and runs
   both with msiexec.exe.
2. z2026v.msi installs Mister Shell, a remote access tool written in Go, as PanelClient.exe in
   %LocalAppData%\PanelClient.
3. The installer adds a Run key value named PanelClient that points to Connect.cmd in that
   folder. The tool also adds a RunOnce value and two shortcuts in the Startup folder.
4. PanelClient.exe contacts 89.124.72[.]122 over HTTP on port 6080.
5. Two minutes later nv26.msi installs EtherRAT, which brings its own Node.js. postinstall.cmd
   uses curl.exe to download node-v18.19.0-win-x64.zip to the Temp folder. The download was
   blocked, so EtherRAT never ran.
6. Analysis shows that EtherRAT finds its C2 server through an Ethereum smart contract.

# Indicators

## File hashes (SHA-256)

- 9968294eed98a669e0c989e14f7584998ce59e01167aba76ccce1bc145b26561 - PanelClient.exe, Mister Shell
- 7b480d9c12d9a674d1535fd96ded484956c44762fa2b4577eb28f519dad6c39b - z2026v.msi, installs Mister Shell
- be5654d2c1985e19c397bb6691fdd08940f25aae82f3267ddeb87a60495f291d - nv26.msi, installs EtherRAT
- 33e6a15c27348a42cc7fc97d67a866a96a84e8686c363193dc88078019873d1e - another Mister Shell sample

## Malicious domains and URLs

- siramexolori[.]click - Mister Shell control panel
- fpsrc-namezone.centralus.cloudapp.azure[.]com - rented server, also the fallback C2 of EtherRAT
- hxxps[:]//fpsrc-namezone.centralus.cloudapp.azure[.]com/files/z2026v.msi - Mister Shell installer
- hxxps[:]//fpsrc-namezone.centralus.cloudapp.azure[.]com/files/nv26.msi - EtherRAT installer
- hxxp[:]//89.124.72[.]122:6080/php/urlblock.php - Mister Shell C2
- hxxp[:]//89.124.72[.]122:8080/connect - Mister Shell C2
- hxxp[:]//2.26.230[.]136:8080 - exposed Mister Shell interface

## Malicious IP addresses

- 89.124.72[.]122 - Mister Shell C2, last seen 2026-12-02
- 172.169.234[.]136 - the rented Azure server
- 31.77.14[.]189 - Mister Shell control panel, last seen 2026-10-25
- 46.149.73[.]84 - Mister Shell control panel, last seen 2026-08-25
- 2.26.53[.]194 - Mister Shell control panel, last seen 2026-08-04
- 45.61.130[.]32 - Mister Shell control panel, last seen 2026-05-20

## Legitimate services that were abused

- hxxps[:]//nodejs[.]org/dist/v18.19.0/node-v18.19.0-win-x64.zip - the official Node.js download
