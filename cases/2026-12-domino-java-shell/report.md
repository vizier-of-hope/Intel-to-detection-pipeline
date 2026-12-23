---
id: 2026-12-domino-java-shell
title: HCL Domino web server used to install a Java remote shell and load an altered AMD driver
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-21-Custom-Domino-Implant.txt
references:
  - https://www.loldrivers.io/drivers/1bab0fae-7908-4fae-9db7-73562c7d92cd/
reliability: B
published: 2026-12-21
observed: 2026-12-05
tlp: CLEAR
attack:
  - {id: T1190, name: Exploit Public-Facing Application}
  - {id: T1059.001, name: PowerShell}
  - {id: T1105, name: Ingress Tool Transfer}
  - {id: T1059.003, name: Windows Command Shell}
  - {id: T1543.003, name: Windows Service}
  - {id: T1068, name: Exploitation for Privilege Escalation}
  - {id: T1553, name: Subvert Trust Controls}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

On 2026-12-05 the web server process of an HCL Domino server started PowerShell twice. The second
time it installed a remote shell written in Java. The attacker then tried to load a vulnerable
AMD driver whose file had been altered without breaking its Microsoft signature.

# Attack chain

1. The Domino web server process nhttp.exe starts cmd.exe, which starts PowerShell. How the
   attacker got it to do so is not described.
2. The script finds the Domino folder by looking for a running process named nse*r. It saves a
   download as commons-codec-ext-1.15.jar in Domino's own jvm\bin folder and starts it with
   Domino's javaw.exe.
3. The Java program is a remote shell. It connects to its C2 with a WebSocket, unpacks
   winpty-agent.exe to a folder named pty4j-win-x86-64- plus random characters in
   C:\Windows\TEMP, and starts an interactive cmd.exe.
4. The operator installs Python in C:\ProgramData\python and uses it to create a kernel driver
   service for c:\Nu0wg2fv.sys. Unit 42 saw the attempt, not whether it succeeded.
5. The driver is AMD's AmdTools64.sys with only the checksum field changed. The signature does
   not cover that field, so it stays valid while the SHA-256 hash is new. Block the driver by
   its Authentihash, 6d450227...c910f in the post, as well as by hash.

The same driver is common in game-cheating tools. Unit 42 lists several but found no link to
this intrusion, so they are left out here.

# Indicators

- aw-res-pool9[.]com - C2 domain, registered 2026-11-29
- cloudfront-usgbmx-cluster145.aw-res-pool9[.]com - C2 host of the Java shell
- d39f8a7b2c1e-cloudfront-usgbes-cluster9.prodcluster-086-1-06[.]com - C2 of a related sample
- onedsrds-colprodcluster18-centralgb.prod-cluster-0001-0203[.]com - C2 of a related sample
- onedrprod1-azure-rep-dfc15sccv5600.updates-responses-services-notifications-telemetry-reports[.]com - C2 of a related sample
- hxxps://f005.backblazeb2[.]com/file/store-dc1fe0cc/commons-codec-ext-1.15.zip - download of the Java shell
- hxxps://f005.backblazeb2[.]com/file/share-fileserver/slf4j_g.zip - download of a related sample
- hxxps://f005.backblazeb2[.]com/file/store-dc1fe0cc/std_logger.zip - download of a related sample
- hxxps://f005.backblazeb2[.]com/file/store-dc1fe0cc/logdep.zip - download of a related sample

## File hashes (SHA-256)

- 7952da743b84edaeb7e87ac57a8d0d01697f0ac660b86dd4f54fcdf57bf7e62c - commons-codec-ext-1.15.jar, the Java shell
- 4eb2a328bbcdcba9c34478b888b9e7b10e8313ca7bb816ed716b0ee33d23ebe7 - Nu0wg2fv.sys, the altered AMD driver used here
- bdd32639b270383821fff606b4e5398f0ea09c0e5bd623b8a858693c4ac26c69 - second altered copy of the driver
- e4b417e4e725954802104e3ebdd0893b57939c3514d90f24cf61b4e7de4eecdb - copy of the driver without its signature
- 06bffe7ae1021be0a1e20d3d3442eafcd5b2598eff5826adb6bdcaebb1d04f7b - slf4j_g.zip, related sample
- 1cd0ac2d5fa5d7815ffb99209d0741174c4bcbeac62f187bf4e0f2affd4d8935 - Jackson-databind.jar, related sample
- 224f5a7b1e17582cd442f148ff49a2bfb783643566394b4a4051ad8011c51bd6 - std_logger.zip, related sample
- 4b9993c93417c599f8cc66e13ea8c6540c3b6198cb8b8836224ee07cb4359b32 - logdep.zip, related sample
