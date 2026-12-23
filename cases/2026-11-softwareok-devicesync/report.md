---
id: 2026-11-softwareok-devicesync
title: Tampered Q-Dir and DesktopOK installers with a remote access tool in Python
source: AhnLab ASEC
source_url: https://asec.ahnlab.com/en/96827/
references:
  - https://www.csoonline.com/article/4256263/attackers-hijack-softwareok-downloads-to-spread-a-python-rat-and-a-native-backdoor.html
reliability: B
published: 2026-11-26
tlp: CLEAR
attack:
  - {id: T1195.002, name: Compromise Software Supply Chain}
  - {id: T1059.006, name: Python}
  - {id: T1053.005, name: Scheduled Task}
  - {id: T1036.004, name: Masquerade Task or Service}
  - {id: T1105, name: Ingress Tool Transfer}
  - {id: T1113, name: Screen Capture}
  - {id: T1518.001, name: Security Software Discovery}
---

# Summary

Analyst's summary of AhnLab's article linked above. The facts are theirs, the wording is
ours.

The official SoftwareOK website gave out tampered installers of two Windows tools, Q-Dir and
DesktopOK. The built-in update function installed them as well. AhnLab confirmed Q-Dir 12.83 to
12.85 and DesktopOK 12.82 and 12.85. How the files were replaced is not known.

Press reports say that Microsoft also found a separate native backdoor on some computers. Its post
could not be opened from here, so that part is missing.

# Attack chain

1. The tampered installer writes the real program to C:\Users\Public and starts it, so that
   everything looks normal.
2. It downloads 7zr.exe, a genuine unpacking tool, and the package dsv2_py39_agent.7z.
3. The package is unpacked to C:\ProgramData\Microsoft\DeviceSync\b2, or to
   C:\ProgramData\DeviceSync\b2 if that fails. It brings its own Python.
4. A scheduled task named MicrosoftEdge_dcntel in the task folder UPnp starts pythonw.exe with the
   script py_client_dsv2.py.
5. The tool runs commands and Python code, copies files, takes screenshots and reports which of
   1,206 security programs are running.

Removing Q-Dir or DesktopOK does not remove this tool.

# Indicators

- 8.210.69[.]51 - C2 on port 9876
- mail.c1a2[.]top - downloads
- hxxps://mail.c1a2[.]top/dl/7zr.exe - genuine 7-Zip tool, fetched by the installer
- hxxps://mail.c1a2[.]top/dl/dsv2_py39_agent.7z - package with the remote access tool

## Tampered installers

- 434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8 - SHA-256, tampered Q-Dir installer
- 8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48 - SHA-256, tampered Q-Dir installer
- cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a - SHA-256, tampered Q-Dir installer
- d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a - SHA-256, tampered Q-Dir installer
- 7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d - SHA-256, tampered Q-Dir installer
- 1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0 - SHA-256, tampered Q-Dir installer
- c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422 - SHA-256, tampered Q-Dir installer
- 551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d - SHA-256, tampered Q-Dir installer
- 7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48 - SHA-256, tampered Q-Dir installer
- b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84 - SHA-256, tampered Q-Dir installer
- c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90 - SHA-256, tampered DesktopOK installer
- f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec - SHA-256, tampered DesktopOK installer
- 8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04 - SHA-256, tampered DesktopOK installer
- 5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a - SHA-256, tampered DesktopOK installer
- bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99 - SHA-256, tampered DesktopOK installer
- 393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83 - SHA-256, tampered DesktopOK installer
- ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2 - SHA-256, tampered DesktopOK installer
