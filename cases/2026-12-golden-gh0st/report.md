---
id: 2026-12-golden-gh0st
title: Fake support tickets install Golden Gh0st RAT, which adds more side-loaded malware
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Golden-Gh0st-RAT-and-DLL-Side-Loading-Activity.txt
reliability: B
published: 2026-12-02
observed: 2026-11-27
tlp: CLEAR
attack:
  - {id: T1566.002, name: Spearphishing Link}
  - {id: T1036.008, name: Masquerade File Type}
  - {id: T1574.001, name: DLL}
  - {id: T1547.001, name: Registry Run Keys / Startup Folder}
  - {id: T1036.005, name: Match Legitimate Resource Name or Location}
  - {id: T1055, name: Process Injection}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

Between 2026-11-25 and 2026-11-27 an attacker used a link in a support ticket to install Golden
Gh0st RAT. When security software removed the next stage, the operator switched to another one
within 18 seconds.

# Attack chain

1. The link leads to a program disguised as an image, Image2026112567441.com. The extension
   .com makes it a program.
2. It drops QMWeiyun.exe and QW.AK. The program loads QW.AK, a DLL with an unusual extension,
   and sets the Run value QMWeiyunUpdat.
3. The operator drops QQMusicSvr.exe and Music.pea in C:\Users\Public\musickk. This pair sets the
   Run value QQMusicSvrUpdat and loads VShell into memory.
4. Two days later the operator drops a renamed Microsoft program as msedge.exe with a malicious
   msedge.dll in C:\Users\Public\ME. It copies itself to C:\ProgramData\Microsoft Edge\Edge
   and sets the Run value Microsoft Edge.
5. That msedge.exe runs with the arguments "100" and a process number, then "200 0". It
   starts svchost.exe with the arguments "201 0".

# Indicators

- app.probref[.]com - C2 of Golden Gh0st RAT
- 35.77.228[.]201 - C2 of Golden Gh0st RAT on port 5188
- music.qwiktees[.]com - C2 for VShell
- 110.173.53[.]98 - C2 for VShell on port 80
- screenshots3.s[.]gy - link in the support ticket
- hxxps://storage.googleapis[.]com/qm02bc/Image2026112567441.com - download of the first stage

## File hashes (SHA-256)

- c95704e85c1b079f1b00bb3fd28f1911b627348abf56897cc1fcae1511df82bc - Image2026112567441.com, the first stage
- c015f929bc45afdd2dc075b034e6b74e5f33c6ac88645c8b7f723e2a0de3b0ca - QW.AK, loader of Golden Gh0st RAT
- a64cd8f5594be84c69a5e40d0d8f38504e962f0d797668c61900304794e5ed3e - QMWeiyun.exe, signed again by the attacker
- 35105475bace22505307429e5a5c7264cfb2f8141da64d3bdee0784ae23e6a23 - msedge.dll, loader
- 7458d0bdbb272f69abd024bf3bff24d0e595dd86a66d58a5ab6b4975d6003481 - Music.pea, loader

## Legitimate programs that were abused

- 1f5909d4419c75892bcac6285c76e14342d5f97b3c4ab00fe02ca4a8ac897105 - cookie_exporter.exe from Microsoft Edge, renamed to msedge.exe
- 33a5f646d871624b12833b34a92631788400ba42588abc4835f7f96a705a7089 - QQMusicSvr.exe
