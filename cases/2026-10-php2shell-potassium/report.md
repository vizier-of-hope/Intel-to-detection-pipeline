---
id: 2026-10-php2shell-potassium
title: PHP2Shell (CVE-2026-109618, CVE-2026-109619) used to spread the Potassium botnet
source: Sophos
source_url: https://www.sophos.com/en-us/blog/proof-of-concept-exploit-released-for-php-vulnerabilities-109618-109619
reliability: B
published: 2026-10-23
observed: 2026-10-22
tlp: CLEAR
platform: linux
attack:
  - {id: T1595.002, name: Vulnerability Scanning}
  - {id: T1190, name: Exploit Public-Facing Application}
  - {id: T1059.004, name: Unix Shell}
  - {id: T1105, name: Ingress Tool Transfer}
  - {id: T1498, name: Network Denial of Service}
---

# Summary

Analyst's summary of the Sophos advisory linked above, as updated until 2026-10-23, with details
from Arctic Wolf's analysis of 2026-10-23. The facts are theirs, the wording is ours. Both were
read from saved copies.

PHP2Shell is the name for two flaws in PHP itself, published on 2026-10-21. They can let anyone
run code on a web server that uses PHP, without logging in. Attack attempts began at once.

Sophos first reported one successful attack and corrected that a few hours later: the attempts it
saw had failed. Arctic Wolf could not confirm a success either. So these rules describe what the
attackers tried to do.

# Attack chain

1. Scanners look for vulnerable servers. One names itself in the User-Agent header:
   php2shell-scan/109618.
2. The exploit runs as the web server or its PHP process (Apache with mod_php, PHP-FPM or php-cgi). It
   starts a shell command that fetches a program with wget. Arctic Wolf saw
   `echo PHP2SHELL_CONFIRMED;cd /tmp; wget` followed by the address of the payload server.
3. The program is written to /tmp/nfs and executed as `./nfs php`. It belongs to Potassium, a
   variant of the Mirai botnet that floods targets with traffic.

# Indicators

## File hashes

- 0c5486f06620e26e316f4b33f318b0d646d5e1133789331aa2fed012360d1486 - SHA-256, Potassium

## Malicious domains and URLs

- thunder.godofthunder[.]st - C2 of Potassium
- hackattackkaboom.botlesscucks[.]st - serves more malware
- hik.gettingheadfromduckysmom[.]st - found inside the malware
- hxxp://92.118.112[.]100/nfs - Potassium

## Malicious IP addresses

- 92.118.112[.]100 - payload server
- 134.199.154[.]64 - C2 of Potassium
- 117.55.202[.]115 - C2 of Potassium

## Source addresses

- 45.198.224[.]169 - sent the exploit
