---
id: 2026-12-vite-havoc
title: Exposed Vite development servers exploited to install a customised Havoc implant
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-10-in-the-wild-exploitation-of-CVE-2026-140097.txt
references:
  - https://nvd.nist.gov/vuln/detail/cve-2026-140097
  - https://www.cisa.gov/news-events/alerts/2026/12/11/cisa-adds-one-known-exploited-vulnerability-catalog
reliability: B
published: 2026-12-10
tlp: CLEAR
attack:
  - {id: T1190, name: Exploit Public-Facing Application}
  - {id: T1059.003, name: Windows Command Shell}
  - {id: T1105, name: Ingress Tool Transfer}
  - {id: T1027.003, name: Steganography}
  - {id: T1055.012, name: Process Hollowing}
  - {id: T1068, name: Exploitation for Privilege Escalation}
  - {id: T1071.001, name: Web Protocols}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

Attackers exploit CVE-2026-140097 in Vite development servers that can be reached from the internet.
On Windows servers they install a customised Havoc implant.

# Attack chain

1. The attacker sends a GET request for /@id/__vite-browser-external: or
   /@id/__vite-optional-peer-dep: followed by injected code. An injected import of a path below
   /@fs/ gives access to files that Vite should refuse to serve.
2. An injected import.meta.glob expression calls execSync from child_process, so the command
   runs as a child of the Node.js process.
3. The first commands are whoami and hostname. Then curl and PowerShell's Net.WebClient test
   whether the server can reach the internet.
4. curl downloads cellbudget.exe. PowerShell and certutil.exe check its size and hash before
   it is started. It poses as a battery calculator and hides its payload in tables of battery
   data.
5. The payload is a customised Havoc Demon that runs in memory. Its traffic imitates the
   Kubernetes API, and it can hollow dllhost.exe to load another DLL.
6. About once a minute, the attacker runs "echo ALIVE" through the same flaw to see whether
   the server is still vulnerable.

The staging server also held builds of GodPotato, a public privilege escalation tool, and a
program that installs a kernel driver.

# Source addresses

- 185.189.160[.]75 - sends the exploit and the repeated check

# Indicators

- 167.254.242[.]39 - staging server
- hxxp://167.254.242[.]39/cellbudget.exe - download of the loader
- verify.windows-upgrade[.]app - Havoc C2 on port 443
- hxxps://verify.windows-upgrade[.]app/api/v1/pods - Havoc C2 address

## File hashes (SHA-256)

- ed8381e7d14b8df61dc73133c030d1cce3e51c867853f192792cf5f1518516f0 - cellbudget.exe, the loader
- 896689365589de4b65c11ceb1519fcc47dea3618b26d60f8e9da062e9306a4f2 - decrypted second stage
- d2d0aa5eb41010e60d2f914f545f79581970601e48ebbfca38b47d8e871baeba - 80.exe, installs a kernel driver
- e72acc0ac8ae5a23c1420031e20470ead4f285c3c4f5bdc9556a75d3adebe08f - the driver installed by 80.exe
- 95b115038debcff42c6fe6cf1a89e4072b3e03f360ef62460cffcf7f5f4bdda7 - pnp.exe
- 9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28 - GodPotato, decrypted
- 63d2c40bd1704ce33f7c82e2db0ba763a2d19deed9cc72ac7a0e230e86108e31 - b-61418f.bin, GodPotato, obfuscated
- 2bfb6e0dd67e1bde4b6bc3709013fb52d7c9ec90e4627331ef0344f140be1460 - e-1568f4.bin, GodPotato, obfuscated
- 102fe1d77a47edbd862d3f1b6ed9872bac48c8d96147f312e5986e2af94bcae6 - f-ca058a.bin, GodPotato, obfuscated
- 628d0aacc651a0d79adb712c9106c21ee9e6c6fade6f5672a89571e42dc3aa27 - g-fb7540.bin, GodPotato, obfuscated
- 9e99a71f693d27be0c688c5f30af3dab624a8670a175062b37126770f2a1fb6a - h-30d045.bin, GodPotato, obfuscated
- 35d6e32d79906e51ea3d27266e0bf761876524518c4079dc2c1f5dd9eab35b41 - m-94cf2b.bin, GodPotato, obfuscated
- 2dc9cf17c158e2a68cf4361f345270b2f71eb04e909fdb3d327001b4669185a5 - o-b8181c.bin, GodPotato, obfuscated
- 1692f91ca8e08734cebfbd695dca3c499ead5799cbd97977b4dca73809743bd1 - p-a92a69.bin, GodPotato, obfuscated
- 21f415cfd86fc7a6136920b4893d142e52ba8933585c97fe70010e126b296cf1 - q-57d241.bin, GodPotato, obfuscated
- 3014eb95b64ae6499417d251d051b38a784defe16abb50cdc4a87b850c3d9714 - x-a7c922.bin, GodPotato, obfuscated
- 7351d12bbda44c891e2dac6d4e75706fe95463058400b5a16f068e86a29b6226 - zb-61418f.ps1, starts GodPotato
- b4c24e5ed95057c3c613e66f7d510d568b08fd0ebf71c7baccdc2662554be564 - zo-b8181c.ps1, starts GodPotato
- 97fcc4776b492d1db085e3158a3a662b757cb2a199695cceeb74e118ed17fc8f - zp-a92a69.ps1, starts GodPotato
- 41a2c77758cb4ad9df816ad658c1a19436fcd025b15d8a866f93ba598f4ff499 - zq-57d241.ps1, starts GodPotato
- eeb8e3df31217a3f892fd3dd6f783f745ffb79650ea57dda0628ed30eff3f7ce - zz.ps1, starts GodPotato
- b16a6ac7d07be9b77377c2401ff95d6c28dad21913e883f775a9b82e6ee2b997 - zz2.ps1, starts GodPotato
- 6dde09acb4ba7c4ff84df6912136e6ac7a6f5339dfd5cf8039b8148a2a4a5aec - zz3.ps1, starts GodPotato
- 05918a468cd3608067d439a8c5f8bdaf959ff8d8504fa4b435106749997d8c62 - zz4.ps1, starts GodPotato
- d8b89a24a930351f0485720d8b943b92bbb443ab45bd8a8974b645725deaf812 - zz5.ps1, starts GodPotato
- d9219cd6a97280a4b0be59a46e08b35219f6b79e1bf4dbcd47564d7eeca2f03f - zz6.ps1, starts GodPotato
