---
id: 2026-12-asyncrat-wav
title: AsyncRAT intruder hides the next stage in the tones of a sound file
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-14-Async-RAT-activity.txt
reliability: B
published: 2026-12-14
observed: 2026-11-27
tlp: CLEAR
attack:
  - {id: T1574.001, name: DLL}
  - {id: T1027.003, name: Steganography}
  - {id: T1140, name: Deobfuscate/Decode Files or Information}
  - {id: T1547.001, name: Registry Run Keys / Startup Folder}
  - {id: T1055.012, name: Process Hollowing}
  - {id: T1055, name: Process Injection}
  - {id: T1071.001, name: Web Protocols}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

Between late October and 2026-11-27 an attacker with AsyncRAT on a computer added a second loader.
It decodes a program from the tones in a WAV file. Unit 42 has moderate confidence that the goal
was to install Winos 4.0.

# Attack chain

1. AsyncRAT runs from C:\ProgramData\active_desktop_launche. Its Run value NZMClient starts it
   with the argument -sleep.
2. It drops 7za.exe and three archives in C:\ProgramData\APlayer and unpacks them with the
   command 7za x *.7z -p321.
3. APlayer.exe is a legitimate signed program that loads two malicious DLLs. APlayer.dll adds a
   RunOnce value that starts the program with the argument /init. XLBugHandler.dll decodes
   self_win.wav into a program that runs in memory.
4. That program downloads the next stage from its C2 on port 443.
5. The malware starts aspnet_compiler.exe or svchost.exe without arguments and tries to put its
   code into them. Endpoint protection blocked both attempts.

# Indicators

- tronecan[.]io - C2 of the second loader on port 443
- xinq1[.]com - C2 of AsyncRAT on port 443
- vip.ethanlogin[.]com - C2 of Winos 4.0, from a sandbox run
- s.login-rthan[.]com - C2 of Winos 4.0, from a sandbox run
- cha.login-rthan[.]com - C2 of Winos 4.0, from a sandbox run

## File hashes (SHA-256)

- 815929c307a6f61b64fb261ac8209e44a718bfb230d7b56443156be03b9960a3 - APlayer.dll
- b3f1396d89303359e92f32d2bdde82b49f2620632335ea053894786863f776a2 - XLBugHandler.dll
- 7141ac19154978f5dd1b92f85ab3b896e8bdec3ebfbc2c1f15917d7b8499cfd7 - APlayer.7z
- 8bd400c1394afb6e5719cee39c6077620349bb116ec4a5e47076c71cb77ab208 - XLBugHandler.7z
- 65e2fa42ea8abd26706470bce301a79cda5b8a1d37173da0a6f3ee50e75241f2 - self_win.7z
- c743568fc713da564506272a3c682189adfa0204a579a169e3884519776ad6f9 - self_win.wav
- 896c5c7874d4bfa3b6f9ae87afb817c46f363c80bc915693cdc1200216c3c296 - program decoded from the sound file
- 7384e8a6779305b1d24b8cf766d1df46b1815c62a78f2753ebd3ce330f62c06c - SharedLibrary.dll
- 2ad78f998556bc8e19464e9b8f66bd5e8dfda573e8491eca1e99870b9f1e9474 - active_desktop_render.dll
- bd341cfc857a2af6629121b31a38a778b5912401c8211cdd8d8053f41e5d9b5d - icon file that hides AsyncRAT
- 5f108bbd0b9cfac40808ccea299bc425becff26b9a57b91053d5aaf52eb45e18 - AsyncRAT, unpacked
