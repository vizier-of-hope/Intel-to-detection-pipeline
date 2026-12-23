---
id: 2026-12-ahk-specterpoll
title: Trojanised trading software installs a backdoor written in AutoHotkey
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-16-AutoHotkey-Polling-Backdoor.txt
references:
  - https://x.com/GenThreatLabs/status/2031351353944006851
reliability: B
published: 2026-12-16
observed: 2026-11-26
tlp: CLEAR
attack:
  - {id: T1204.002, name: Malicious File}
  - {id: T1059.010, name: AutoHotKey & AutoIT}
  - {id: T1036.003, name: Rename Legitimate Utilities}
  - {id: T1547.001, name: Registry Run Keys / Startup Folder}
  - {id: T1547.009, name: Shortcut Modification}
  - {id: T1071.001, name: Web Protocols}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

On 2026-11-26 an installer for a trading terminal, probably from a compromised site, installed a
backdoor next to the real program.

# Attack chain

1. The installer creates C:\ProgramData\SpecterPoll with a renamed AutoHotkey interpreter,
   SpecterPoll.exe, and a script of the same name.
2. A shortcut in the Startup folder starts the interpreter at every logon.
3. The script asks its C2 for work over HTTP. The address is the serial number of the drive
   followed by -Trade, or -NewClickFix in an older sample. The User-Agent header is AutoHotkey.
4. It saves the answer as SpecterPoll.exe~ and can run it. No further program ran on the
   observed computer. In sandboxes, related samples stole passwords, took screenshots and mined
   cryptocurrency.

# Indicators

- 173.0.62[.]242 - C2 on port 80
- 168.119.5[.]122 - C2 of a related sample, last seen 2025-11-30 at the latest

## File hashes (SHA-256)

- bf080587742f9226464d1778eb7a32a44e636a5a8d8778447d743396a054fb85 - trojanised installer
- 8b7649fc9b5d8be59053f04e8a8012a5aa0aaa3658bb36c35a6584e02d27feaa - SpecterPoll script
- c615b6cfc525bd0920e303d6a3f2e7303eb4cf76ba99824e225c1ad2be2bd9b1 - archive with the installer
- c5b532d262923a5e12653385b157d2302029336d0d8acdc30c673a2fc6158823 - related installer, padded
- f7b8bf75e437ffe94d16dd279527a7c7b5f2b4664246f953022d72328b00604a - archive with the related installer

## Legitimate programs that were abused

- 1a7be566e022c46f6601306ce696ecc5e66692268d2f041820a12899b4ef7503 - AutoHotkey, renamed to SpecterPoll.exe
