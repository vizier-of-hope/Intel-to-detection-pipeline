---
id: 2026-12-jscript-screenconnect
title: Fake tax documents run a script that repairs its own persistence and installs remote access software
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-17-JScript-dropper-leads-to-RMM-software.txt
references:
  - https://x.com/Unit42_Intel/status/2133648444002541682
reliability: B
published: 2026-12-17
observed: 2026-12-08
tlp: CLEAR
attack:
  - {id: T1204.002, name: Malicious File}
  - {id: T1059.007, name: JavaScript}
  - {id: T1053.005, name: Scheduled Task}
  - {id: T1547.001, name: Registry Run Keys / Startup Folder}
  - {id: T1548.002, name: Bypass User Account Control}
  - {id: T1219.002, name: Remote Desktop Software}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

On 2026-12-07 and 2026-12-08 two organisations were hit by script files disguised as tax or
financial documents and sent in ZIP archives. Related samples go back to 2026-11-19. They
install ScreenConnect, a legitimate remote support tool, for the attacker's use.

# Attack chain

1. The user opens a script such as document-473576272.js inside a ZIP archive. explorer.exe
   extracts it to the Temp folder and wscript.exe runs it from there. Some samples are .wsf files.
2. The script opens a genuine tax form in the browser as a distraction. Meanwhile it downloads
   an installer from a public file-sharing service and saves it as 9ddc623csetup.msi in Temp.
3. It writes a second script, WorkspaceCatalogSync_{GUID}.js, to
   %LOCALAPPDATA%\ComponentCache\SchemaSync. Other samples call it SchemaIndexBroker_{GUID}.js.
4. A scheduled task runs `wscript.exe //B` on that second script every three minutes.
5. Each run writes a Run key value named WorkspaceCatalogSync_{GUID} or SchemaIndexBroker_{GUID}
   for the current user again, so deleting it does not help.
6. Related samples bypass UAC through ms-settings\CurVer and ComputerDefaults.exe, then install
   ScreenConnect silently.

# Indicators

## File hashes (SHA-256)

- a88d95f92ab0507ff9d83eb12ae8af0fc4d602ce150200d3849f52c55e726fd1 - document-473576272.js
- 0fb78a18f750a0c3565f006bea279f0003280ea79f521b5233a866f73ed0a7b8 - Adobe-Document-621703342.js
- 1526a6a75493ff5af09be77c2cfa765465a1f2acb4288fb90d53f7eca822d579 - Statement-Review-883775491.wsf
- e16dd747d80343519a83d205191c9cb7d7169fb21453bb566981c91efd1d78ed - Google-Invite-287207705.js
- 82d3718c9afd821aa8202f85ad694f0c008c6dffdb8d5e4bd34c1c2344cee366 - TurboTax-273587547.js
- 40f55067089a74db73d58d74ca83e29823b2d2ebc5cc8fdc517f88f9d35174ad - google-invite-215618420.js
