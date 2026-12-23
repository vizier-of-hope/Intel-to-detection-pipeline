---
id: 2026-12-nemesiis-worm
title: Worm that spreads between IIS web servers through NemesIIS (CVE-2026-142748)
source: Microsoft
source_url: https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
reliability: A
published: 2026-12-15
tlp: CLEAR
attack:
  - {id: T1190, name: Exploit Public-Facing Application}
  - {id: T1059.001, name: PowerShell}
  - {id: T1105, name: Ingress Tool Transfer}
  - {id: T1053.005, name: Scheduled Task}
  - {id: T1036.005, name: Match Legitimate Resource Name or Location}
  - {id: T1685, name: Disable or Modify Tools}
  - {id: T1595.002, name: Vulnerability Scanning}
---

# Summary

Analyst's summary of Microsoft's post linked above. The facts are theirs, the wording is
ours.

The worm calls itself NemesIIS Autohunt. It exploits CVE-2026-142748 on web servers that run the
ASP.NET Framework, and every infected server looks for the next one. The case 2026-12-nemesiis
covers the other groups that use the same flaw.

# Attack chain

1. A POST request with a path such as /EWS/(X(A))/ followed by injected code makes the IIS worker
   process w3wp.exe run a command.
2. The command downloads iis.exe with PowerShell, or with certutil if that fails, and starts it.
   The download paths are /sys/iis.exe and /sys/sihosts.exe.
3. This loader has been seen as iis.exe, iisadmin.exe, iisadmin.exe.exe, dllhost.exe and dll.exe.
4. It creates the scheduled tasks WinDefUpd, which runs every 30 minutes, and WinDefUpdBoot, which
   runs at logon. Both run as SYSTEM.
5. It adds its own paths and processes to the exclusions of Microsoft Defender.
6. The worm component loads lists of address ranges per country from a legitimate public service,
   scans many servers at once and attacks those that answer like IIS with ASP.NET.
7. It reports the names of infected servers with the user agent autohunt/1.0.

# Indicators

## File hashes

- 3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647 - SHA-256, iis.exe, loader
- 9a58148e4e1c76300bfb963558d0c8a66bee0a7f8a724ec91b6b3b05c0081b83 - SHA-256, loader, seen under names such as iis.exe
- 02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41 - SHA-256, sihosts.exe, worm component
- 31ded54b265bfca16fcf092de87066e39c57c492a80ad967b5d4cc21998c7ac3 - SHA-256, sihosts.exe, worm component

## Servers

- i.jiancai008[.]com - downloads of loader and worm
- i.zhzy999[.]net - second source of the loader
- x.trustx[.]cc - receives the names of infected servers
- i.vietnam852[.]com - downloads on ports 80 and 88
- site.jiancai008[.]com - check-in of the loader on port 88
- 103.169.206[.]73 - hosted the downloads
- 177.104.169[.]18 - received the reports

# What to do

Installing the update does not remove the worm. Isolate an infected server, rebuild it and replace
its machine keys.
