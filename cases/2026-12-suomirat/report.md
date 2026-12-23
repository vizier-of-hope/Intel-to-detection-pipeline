---
id: 2026-12-suomirat
title: Fake verification pages install Suomirat, a Rust backdoor that can spread by file shares
source: Elastic Security Labs
source_url: https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke
reliability: B
published: 2026-12-18
tlp: CLEAR
attack:
  - {id: T1204.004, name: Malicious Copy and Paste}
  - {id: T1059.003, name: Windows Command Shell}
  - {id: T1105, name: Ingress Tool Transfer}
  - {id: T1197, name: BITS Jobs}
  - {id: T1547.001, name: Registry Run Keys / Startup Folder}
  - {id: T1055, name: Process Injection}
  - {id: T1568.002, name: Domain Generation Algorithms}
  - {id: T1021.002, name: SMB/Windows Admin Shares}
  - {id: T1553.005, name: Mark-of-the-Web Bypass}
---

# Summary

Analyst's summary of the report by Elastic Security Labs linked above. The facts are theirs, the wording is
ours.

Compromised websites show visitors a fake check and ask them to paste a command into the Run dialog.
The delivery network behind this is called KongTuke. Elastic saw 170 infected addresses in ten
countries.

# Attack chain

1. The pasted command downloads a batch file with curl or bitsadmin from an address with the path
   /ue/c/ and starts it.
2. The batch file downloads two more files into the user's folder Microsoft\Windows\Themes: from
   /ue/x/ a signed Embarcadero program that is saved as vclreg.exe, and from /ue/b/ the malware,
   vclx370.bpl or vclx370.dat.
3. It runs vclreg.exe -q vclx370.bpl, which loads the malware. A file named t holds the address of
   the C2 server.
4. A variant starts a hidden browser with the profile folder Microsoft\Windows\Explorer\b0 and
   runs vclimg370.bpl inside it. A script named wx.ps1 is left in the Themes folder.
5. The backdoor talks to /agent/v2/handshake and /agent/v2/beacon on its server. If it has no
   address, it calculates new domains every two days.
6. To stay on the computer it can use a Run value named ThemeCache.
7. On an operator's command it copies itself to other computers through file shares, writes
   ThemeCache.cmd to the Startup folders of their users and adds itself to scripts it finds.
8. It also watches other malware written for Node.js and saves what it sees in the file
   thumbcache_idx.db in the folder Explorer\b0.

Left out: domains that Elastic only calculated or registered itself, and the addresses and samples
of the other malware that Suomirat watches.

# Indicators

## Domains

- cdnbox7258[.]com - delivery and C2
- syncjob4080[.]com - delivery and C2
- webupdate6281[.]net - C2
- authmail8781[.]net - C2
- syncservice9638[.]com - delivery
- linktrust1611[.]com - delivery
- glegchner[.]com - tells compromised websites which script to load

## File hashes

- 2e6d1fbb7b63f4f284931d61a4fe8d7ca796812d14350289e5cab82e9862b48f - SHA-256, vclimg370.bpl
- 8232e7c54717dd64532a0942a2e16d59c9713ba73ad4028922b039527515d0b1 - SHA-256, vclimg370.bpl
- 182464195b349309998c3eb07ae16e5fcaa12867f16089c6d946880c9a3ea87c - SHA-256, vclimg370.bpl
- ed3c5de5a9a9a3082b3e66d3138e866d26435b3a9eb518ebc05d4242ea77cfa0 - SHA-256, vclimg370.bpl
- cc35a8c69dec2140c8df50c95ba3b0faa2b83e794846c067265f619966086372 - SHA-256, batch file
- 84b732858159de26ba44b079870cdea0e90583c0165e85a840108ec8039ed775 - SHA-256, batch file
- 101415ccdb892b1d2b567fc719afc063f7844ca517a919a2452989b74f138b1e - SHA-256, batch file
- 0a24f3799389010ffe3dccbca13fa9d4a91c429d1e7db5f25a9293263d546dc5 - SHA-256, batch file
- aa0507d4629f1d74a13bc9b78d486322b9ede87c48d925bff6c4044589e8d43a - SHA-256, batch file
- 0fa6f0913269fa1390ec1ee288d023b336c2d87ba0b1c06cc5806ae39931ed81 - SHA-256, batch file
- 8b2658a47e119be434d91ef43784de82426265541f871adf2d28f03a1f3418ce - SHA-256, script for the compromised websites
