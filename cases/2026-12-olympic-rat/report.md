---
id: 2026-12-olympic-rat
title: Fake German tax portal hides Olympic RAT's loader in the browser cache
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-03-ClickFix-Activity-for-Olympic-RAT.txt
reliability: B
published: 2026-12-03
tlp: CLEAR
attack:
  - {id: T1566.002, name: Spearphishing Link}
  - {id: T1204.004, name: Malicious Copy and Paste}
  - {id: T1059.001, name: PowerShell}
  - {id: T1036.005, name: Match Legitimate Resource Name or Location}
  - {id: T1548.002, name: Bypass User Account Control}
  - {id: T1685, name: Disable or Modify Tools}
  - {id: T1518.001, name: Security Software Discovery}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

German emails ask people to confirm their bank or tax details. The linked page gets them to run a
PowerShell command that installs Olympic RAT.

# Attack chain

1. The fake tax portal puts an encoded program in the browser's cache while the page loads.
2. The page says a document cannot be opened and asks the visitor to paste a "file path" into
   the address bar of File Explorer. It is a PowerShell command, so explorer.exe starts
   powershell.exe.
3. The command is hidden with arrays of character codes. It makes no network requests: it finds
   the program in the browser cache and saves it as csc.exe or fsc.exe directly in
   %LOCALAPPDATA%\Microsoft\Windows. Those are the names of Microsoft's compilers.
4. This loader looks for 141 security drivers, gains administrator rights and excludes user
   folders from Defender. It then downloads antwan.exe.
5. antwan.exe is Olympic RAT. It stores its identity in the registry key
   HKCU\Software\OlympicProject\Identity and can show and control the screen, record keystrokes
   and load more modules.

# Indicators

- abgabenportal[.]de - fake tax portal
- hxxps://abgabenportal[.]de/dok-fish-markt.html - page with the instructions
- unostroagesdeel[.]cc - hosts Olympic RAT
- hxxps://unostroagesdeel[.]cc/files/antwan.exe - download of Olympic RAT
- 193.32.204[.]47 - C2 of Olympic RAT on ports 8080 and 8787

## File hashes (SHA-256)

- 05398780800e72e083c2f7c05004d075eef8539aea2c240481d3e95ee5f9912d - csc.exe or fsc.exe, the loader
- 4e32cebb40568d4c1475c9464bbea58ba90fac915f4eb8a4e2e5378d68117860 - antwan.exe, Olympic RAT
