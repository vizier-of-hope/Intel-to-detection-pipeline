---
id: 2026-12-xise-rat
title: Disk image installs XiSe RAT, then a remote management agent run by the attacker
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Disk-image-uses-Side-Loading-and-Steganography-for-XiSe-RAT-leading-to-an-RMM-Agent.txt
reliability: B
published: 2026-12-02
tlp: CLEAR
attack:
  - {id: T1566.003, name: Spearphishing via Service}
  - {id: T1553.005, name: Mark-of-the-Web Bypass}
  - {id: T1574.001, name: DLL}
  - {id: T1027.003, name: Steganography}
  - {id: T1548.002, name: Bypass User Account Control}
  - {id: T1547.001, name: Registry Run Keys / Startup Folder}
  - {id: T1219, name: Remote Access Tools}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

In November 2026 a disk image named "Monthly SOA.img" was sent through a messaging app. It installs
a remote access trojan that calls itself Xise, and then a genuine ManageEngine agent that
reports to the attacker's own server.

# Attack chain

1. Opening the image mounts it as a drive, so its files carry no Mark-of-the-Web.
2. The signed program PDF2-page.exe loads the attacker's libcef.dll from the same folder. The
   DLL reads shellcode from the red channel of a PNG image named 33bbf5a.cat.
3. The trojan starts itself again with administrator rights through dllhost.exe and the
   CMSTPLUA COM object, {3E5FC7F9-9A51-4367-9063-A120244FBEC7}.
4. It copies its files to C:\Users\Public and names the program UserOOBEBrokeu.exe, one letter
   off a Windows program. The Run value "Microsoft OfficeI" points to this copy.
5. A single cmd.exe command downloads a ZIP archive with curl, unpacks it to C:\111a and has
   msiexec install UEMSAgent.msi silently with the transform file UEMSAgent.mst. The installer
   is unmodified. The transform file holds the address of the attacker's server.

# Indicators

- 202.61.160[.]251 - C2 of XiSe RAT on port 5788
- 156.234.7[.]141 - the attacker's ManageEngine server on port 8383
- hxxps://xy2-1469461062.cos.ap-jakarta.myqcloud[.]com/111a.zip - download of the agent package

## File hashes (SHA-256)

- fc8b511833bbaa038a05c9e3e1029668919ffe689e7538b4202c51481288cbc9 - Monthly SOA.img
- cc7440749985cce9f18a09af42fb16685e676dda677d06a77e51ee3b2676ed03 - libcef.dll, the loader
- 124ba34cb2fd1ce70151bb385d9964862c7f7412692e114ac63259a4c3d0865a - 33bbf5a.cat, the image that hides the shellcode
- 3e9d33be95175da96bfd2fc2db8634eac18173828e04c4e17caf7d4cf73a84dd - shellcode from the image
- ae3727e78af71b154e3f419704db90b6c4a06498f5ff62740285c22ffcab127a - decrypted XiSe RAT
- 180195558475b32abedb88b3103c06ee464148809986b78de32d8fdba897c516 - UEMSAgent.mst with the attacker's settings
- 35cd7b4426ad21437488e165fc722a2787764442f54fd78ba9398a83ab835f39 - DCAgentServerInfo.json with the attacker's settings
