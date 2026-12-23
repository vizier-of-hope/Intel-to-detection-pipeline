---
id: 2026-12-mssql-writepage
title: Exposed SQL Server brute-forced, then abused to load a DLL and start payloads
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-17-attack-on-exposed-MSSQL-server.txt
references:
  - https://x.com/Unit42_Intel/status/2133635856896270564
reliability: B
published: 2026-12-17
observed: 2026-12-07
tlp: CLEAR
attack:
  - {id: T1110.001, name: Password Guessing}
  - {id: T1505.001, name: SQL Stored Procedures}
  - {id: T1059.003, name: Windows Command Shell}
  - {id: T1105, name: Ingress Tool Transfer}
  - {id: T1036.005, name: Match Legitimate Resource Name or Location}
  - {id: T1036.003, name: Rename Legitimate Utilities}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

On 2026-12-07 an SQL Server reachable from the internet on port 1433 was broken into by
guessing the password of its administrator account, sa. Three waves of activity followed
within 40 minutes. It is not known whether one operator was behind all of them.

# Attack chain

1. After 14 minutes of failed logins, the attacker enabled xp_cmdshell.
2. Wave 1: commands run through xp_cmdshell used curl.exe and PowerShell to download
   MoUsoCoreWorker.exe and NisSrv.exe to C:\Users\Public\sl. The names belong to Windows
   Update and Microsoft Defender. The files are a downloader linked to cryptomining and a
   scanner that spreads by guessing SQL Server passwords. Both were quarantined before they
   ran.
3. Waves 2 and 3: the attacker tested whether a renamed copy of cmd.exe, _avp.exe, would run
   from the SQL Server data directory, MSSQL\DATA.
4. They created the databases jvd23 and jvd23l and used DBCC WRITEPAGE to write raw pages.
   This produced JvRun23.dll, an extended stored procedure library, which sqlservr.exe loaded.
5. sqlservr.exe then started jvk2.exe and jvld7.exe from the data directory directly, with no
   cmd.exe in between. jvk2.exe ends earlier copies of the loader. jvld7.exe runs an encrypted
   payload in memory; it was blocked at launch and the payload was not recovered.

# Indicators

## File hashes (SHA-256)

- a2061c349aab6cc6d48f11548ec78621772420d64959f06040634ff46e2152bd - jvk2.exe, ends earlier loaders
- 4cb0f5f5d1187319da491c4f1efb6b835057c2dda416f033d87d233ab3418383 - jvld7.exe, in-memory loader
- aef97304fe4fb1a77861711ea4ad2a869496515820e37e30a886c6edf91e7fdc - MoUsoCoreWorker.exe, downloader
- bfdc4f1d759cfed6a234791a254e6233cf1622298f2ec323e8d56525ccc88461 - NisSrv.exe, scanner and worm

## Malicious domains and URLs

The post lists more paths on the same staging host. The host itself covers them.

- hfgjjkrewjk[.]com - staging domain
- site.hfgjjkrewjk[.]com - staging host
- ftp.hfgjjkrewjk[.]com - staging host
- hxxp[:]//site.hfgjjkrewjk[.]com/look/MoUsoCoreWorker.exe - wave 1 download
- hxxp[:]//site.hfgjjkrewjk[.]com/look/NisSrv.exe - wave 1 download
- hxxp[:]//site.hfgjjkrewjk[.]com:8080/ip.php - contacted by the wave 1 files
- hxxp[:]//site.hfgjjkrewjk[.]com/post.php - contacted by the wave 1 files
- hxxp[:]//site.hfgjjkrewjk[.]com:8080/sql/go.bat - script fetched by the scanner

## Malicious IP addresses

- 130.94.16[.]173 - resolved from site.hfgjjkrewjk[.]com, November to December 2026
