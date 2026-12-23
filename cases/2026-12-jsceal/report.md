---
id: 2026-12-jsceal
title: JSCeal switches off Smart App Control and hides in a bundled Node.js
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-18-JSCeal-loader-activity.txt
references:
  - https://research.checkpoint.com/2026/breaking-the-seal-static-deobfuscation-of-jsceals-compiled-v8-bytecode/
reliability: B
published: 2026-12-18
observed: 2026-12-10
tlp: CLEAR
attack:
  - {id: T1053.005, name: Scheduled Task}
  - {id: T1059.001, name: PowerShell}
  - {id: T1685, name: Disable or Modify Tools}
  - {id: T1112, name: Modify Registry}
  - {id: T1059.007, name: JavaScript}
  - {id: T1036.005, name: Match Legitimate Resource Name or Location}
  - {id: T1090.001, name: Internal Proxy}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

Between 2026-11-10 and 2026-12-10 the JSCeal loader was seen at seven organisations. JSCeal is also
known as WEEVILPROXY. Two computers were examined in detail.

# Attack chain

1. A scheduled task running as SYSTEM starts PowerShell, which downloads and runs a script. The
   task also excludes folders and PowerShell itself from Defender with
   powershell.EXE -cOmma Add-MpPreference.
2. The next script sets VerifiedAndReputablePolicyState in the registry key Control\CI\Policy to
   0 and runs CiTool.exe -r. Together these switch off Smart App Control.
3. The malware is a set of encrypted JavaScript files with its own copy of node.exe. They are
   stored in folders with names such as OneDriveSoftwareAgentV12 in C:\Windows\System32.
4. The script sets the environment variable NODE_OPTIONS to load preload.js and then runs
   node.exe with only app.js as argument, so the command line looks harmless.
5. node.exe sets up a proxy on the computer itself, which lets it read web traffic.

# Indicators

- qorvex17[.]net - C2
- api.qorvex17[.]net - C2
- 11thparade[.]net - C2
- api.11thparade[.]net - C2
- amber-5junction[.]pro - C2
- mistrune4-6[.]net - C2
- api.mistrune4-6[.]net - C2
- wild0-fern[.]name - C2
- api.wild0-fern[.]name - C2
- 29silvermaple[.]com - C2
- api.29silvermaple[.]com - C2
- sunroom6collective[.]name - C2
- api.sunroom6collective[.]name - C2
- 80.240.26[.]214 - C2
- 68.164.17[.]31 - C2
- 80.240.26[.]142 - C2, from passive DNS
- 31.57.201[.]169 - C2, from passive DNS

## File hashes (SHA-256)

- fcee140138131a221b8364a336550808df8deed0cb4e82c9421b4111ecd38d71 - app.js, the encrypted payload
- 5701547902e246ce121e1b4d3dc63f96c8f7feb6ad62d13c41cc28a29e890fe2 - preload.js, the loader
- f46f8cbe6415d4256a06f7bef245224701f0f2c88eb4d8bf5be2b7247a001832 - loader.node, a native module
