---
id: 2026-12-nemesiis
title: Mass exploitation of NemesIIS (CVE-2026-142748) on IIS web servers
source: Bitdefender
source_url: https://github.com/bitdefender/malware-ioc/blob/master/2026_12-nemesiis-iocs.csv
references:
  - https://www.bitdefender.com/en-us/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748
reliability: B
published: 2026-12-15
observed: 2026-12-11
tlp: CLEAR
attack:
  - {id: T1190, name: Exploit Public-Facing Application}
  - {id: T1059.001, name: PowerShell}
  - {id: T1105, name: Ingress Tool Transfer}
  - {id: T1036.005, name: Match Legitimate Resource Name or Location}
  - {id: T1136.001, name: Local Account}
  - {id: T1134.001, name: Token Impersonation/Theft}
  - {id: T1685, name: Disable or Modify Tools}
  - {id: T1686.003, name: Windows Host Firewall}
  - {id: T1496.001, name: Compute Hijacking}
  - {id: T1486, name: Data Encrypted for Impact}
---

# Summary

Analyst's summary of the indicator list Bitdefender published for its advisory on CVE-2026-142748.
The facts are theirs, the wording is ours. The advisory page itself could not be opened from here,
so this rests on the list and its descriptions.

NemesIIS lets anyone run code on an IIS web server that uses the ASP.NET Framework, without
logging in. Attacks were seen from 2026-12-09. Several unrelated groups use it, for ransomware,
crypto mining and remote access.

# Attack chain

1. After the exploit, the IIS worker process (w3wp.exe) starts an encoded PowerShell command. It
   downloads a script and runs it in memory. In the largest campaign the result is a Cobalt
   Strike beacon.
2. Other groups let the IIS worker process download programs with curl or with an obfuscated
   certutil command. One prints a random marker with echo first and downloads its implant in the
   same command line.
3. The Mallox ransomware runs as SYSTEM from C:\Windows\System32\svchost.7LMre.exe. The five
   characters after "svchost." are random and differ on every server.
4. Another download is saved as C:\Windows\Temp\svchost.exe. The real svchost.exe is never there.
5. Some attackers create a local administrator named svc_iis plus six hexadecimal characters,
   after raising their rights with GodPotato. Others create accounts named svc32 and system32.
6. For remote desktop access they open port 3389 with netsh, in a firewall rule named RDP-3389.

# Indicators

Left out: servers that Bitdefender saw only on SQL Servers without IIS, and generic file names
that it advises to use for hunting only.

## File hashes

- 0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7 - SHA-256, svchost.7LMre.exe, Mallox ransomware
- 56813d5b3e613d332cb471b1a777c111a87cb16bfa568a23b639f7bc16b17666 - SHA-256, nvm.exe, dropper
- bfb26c32a47b6ddd438b9073067353a3b7dc8083402e7cb5b2330ff89fde023d - SHA-256, file.exe, shellcode loader
- d245e274640e14121fed06ae492cae09832a07cf156deb44690796f75e37ba08 - SHA-256, Chrome-111.exe, miner loader
- 1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943 - SHA-256, v.exe, downloaded as VMware.exe

## Malicious URLs

- hxxp://38.33.137[.]165:30858/Wmdrb - script for the Cobalt Strike campaign
- hxxp://38.33.137[.]165:30853/Wmdrb - the same script
- hxxp://38.33.137[.]165:30838/Wmdrb - the same script
- hxxp://38.33.137[.]165:3083/Wmdrb - the same script
- hxxp://38.33.137[.]165:3085/Wmdrb - the same script
- hxxp://38.33.137[.]163:3083/Wmdrb - the same script
- hxxp://38.33.137[.]163:8083/Wmdrb - the same script
- hxxp://38.33.137[.]145:30858/Wmdrb - the same script
- hxxp://38.33.137[.]145:30585/Wmdrb - the same script
- hxxp://212.83.162[.]37/band.png - nvm.exe, disguised as a picture
- hxxp://149.104.111[.]71/x - PowerShell script
- hxxp://45.86.68[.]64/1.ps1 - PowerShell script
- hxxps://filebin[.]net/nemesiis2026 - attacker's folder on a public file-sharing site
- hxxp://104.223.123[.]137:30004/file.exe - shellcode loader
- hxxp://87.118.88[.]159:8000/ssr/Chrome-1.exe - miner loader
- hxxp://87.118.88[.]159:8000/ssr/lake - miner
- hxxp://132.243.166[.]7/VMware.exe - unidentified program
- hxxps://neme.excellentboy[.]xyz/nemesiis.exe - unidentified program
- hxxps://neme.excellentboy[.]xyz/msedge_http.dll - unidentified library

## Malicious domains

- neme.excellentboy[.]xyz - payload server
- 179.43.175[.]22.nip[.]io - serves a tool that switches off security software
- c05.45-39-198-18.sslip[.]io - used by a mining group
- exoticamart.oss-ap-southeast-1.aliyuncs[.]com - attacker's own storage at a cloud provider

## Malicious IP addresses

- 38.33.137[.]165 - Cobalt Strike C2 and script server
- 38.33.137[.]163 - script server
- 38.33.137[.]145 - script server
- 212.83.162[.]37 - payload server
- 149.104.111[.]71 - script server
- 45.86.68[.]64 - script server for the largest group of downloads
- 130.94.109[.]54 - script server
- 149.104.83[.]63 - script server
- 154.66.106[.]155 - serves msedge.exe, saved as svchost.exe
- 130.12.182[.]25 - serves winhost.exe
- 179.43.175[.]22 - serves a tool that switches off security software
- 91.92.43[.]233 - serves an implant
- 45.39.198[.]18 - script server of a mining group
- 104.223.123[.]137 - payload server
- 87.118.88[.]159 - payload server
- 132.243.166[.]7 - payload server
- 177.72.161[.]228 - hands-on activity after the scan, listed with port 443

## Source addresses

- 149.71.98[.]81 - scanned for vulnerable servers
- 177.72.161[.]228 - hands-on activity after the scan

## Legitimate services that were abused

- www.supportxmr[.]com - public mining pool
