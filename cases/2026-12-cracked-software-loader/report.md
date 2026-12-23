---
id: 2026-12-cracked-software-loader
title: Fake cracked software hides a stealer in files of almost one gigabyte
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-11-Malware-from-ZIP-archives-impersonating-cracked-software.txt
reliability: B
published: 2026-12-11
observed: 2026-12-04
tlp: CLEAR
attack:
  - {id: T1204.002, name: Malicious File}
  - {id: T1027.001, name: Binary Padding}
  - {id: T1055, name: Process Injection}
  - {id: T1555.003, name: Credentials from Web Browsers}
  - {id: T1071.001, name: Web Protocols}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

From 2026-11-21 to 2026-12-04 a site for cracked software handed out password-protected 7z
archives. The programs inside are padded to between 821 and 974 MB, which is more than many
scanners will read.

# Attack chain

1. A shortened link leads through several sites to an archive of about 14 MB.
2. The victim opens it with WinRAR and starts the program from there, so it runs from a folder
   named Rar$EX plus random characters in %TEMP%.
3. The program injects its payload into explorer.exe with CreateRemoteThread.
4. The injected explorer.exe reads Firefox cookies and history, and connects to C2 domains
   ending in .website on port 443.

# Indicators

- avrennqolmitexa[.]website - C2 on port 443
- bruxenvaltorika[.]website - C2 on port 443
- www.zdescargas[.]org - cracked software site
- dwn2.artemiscloud[.]lol - download server
- pulse.spiritlink[.]lol - redirect
- psychiasistowerworthoteldom[.]com - redirect
- uwefji.it[.]com - redirect

## File hashes (SHA-256)

- a34efdba3c252f8f005e9c4c7f5bf84686a0a68bb9754862b088ec602742418b - obisia-client.exe
- f7c489a5dfff2c13abdc6fd5db64d448f1ae2fdc986a70d8fbd30f26d4aba6be - obisia-client.exe, second build
- 328a162e2c5064936427226108fc9578a8c1ae4f74938959d24d37e8e4a6276b - grokibralia.exe
- 644e183c55fd7ab6d441719ef48dca5119d5611f1438be7e5cad7c51fd2fa7eb - glescishtunegiandesktop.exe
- a5025ba42452a6c2815e63c96a84c4e46b6b87f1aaa09574580754113f8ae7f5 - cleslosterndesktop.exe
- 103d5b3bb2d939e421a0f9c60b684e75d3d0bcc5d845139414c3d5d56e40d516 - vasnirora.exe
- e07f7905c81ad558a327cc8de3103a8ff783460930d52403043cb1792ffa0be0 - skekoprark.exe
- 9b8e6350646862544f1534cad51a2c1a658365b210890b08f481951f34410448 - wajok.exe
- 18c2495e88bc6ab1d94b92dd232378831c26bf2dde4561099e3dc68e5f07b98c - mawisnatex-app.exe
- a6720c775a3cf3a7cd9017a75d69a4aa0b3e71dbeb797e0b03a9c4f03039ef7a - zoami-desktop.exe
- 42419763bbb85051039ad6dc824e3d40a4e466d0a311bb43fc2435d365481df9 - buzilora-app.exe
- 258d5b33cc106dbb258882674411799803ee723842bb527966fd79fa903392a0 - buzilora-app.exe, second build
- 2087649f94a80f2d318dfe6f65f95a94cebf3879bacd81232bb27f6061ccca25 - groploseo.exe
- bc95869c0f213be9814914e9481507106e6600f6b22ed676f073679a963aab4c - pliastik.exe

## Legitimate services that were abused

- hxxps://rebrand[.]ly/rebwtek - shortened link to the cracked software site
