---
id: 2026-12-deutz-serdia
title: Updater of DEUTZ SerDia delivers scripts that steal credentials
source: Microsoft Security Research
source_url: https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/
reliability: A
published: 2026-12-14
observed: 2026-12-03
tlp: CLEAR
attack:
  - {id: T1195.002, name: Compromise Software Supply Chain}
  - {id: T1547.001, name: Registry Run Keys / Startup Folder}
  - {id: T1059.005, name: Visual Basic}
  - {id: T1059.001, name: PowerShell}
  - {id: T1218.011, name: Rundll32}
  - {id: T1555.003, name: Credentials from Web Browsers}
  - {id: T1552.001, name: Credentials In Files}
  - {id: T1552.004, name: Private Keys}
  - {id: T1048.002, name: Exfiltration Over Asymmetric Encrypted Non-C2 Protocol}
---

# Summary

Analyst's summary of the Microsoft post linked above. The facts are theirs, the wording is ours.

SerDia is diagnostic software for DEUTZ engines. On 2026-12-02 its updater began to deliver
malicious scripts, because attackers had broken into the server it gets updates from. More than a
thousand devices at hundreds of companies were affected. Microsoft believes an AI attack
framework was used, possibly derived from ARTEX, but has lower confidence in which one.

# Attack chain

1. The genuine updater, DeutzUpdateTool.exe, writes scripts, a program and a shortcut to the
   Startup folder for all users. All names begin with zz9911.
2. At the next logon Explorer starts the scripts with wscript.exe.
3. The scripts run rundll32.exe with zzd64.dll from C:\ProgramData\zz9911probe, and hidden
   PowerShell with ExecutionPolicy Bypass. Both recover the keys that protect browser passwords.
4. They collect browser logins, Windows credentials, SSH keys, cloud and developer tokens, and
   settings of VPN and remote access software. The files are gathered in
   C:\ProgramData\zz9911probe.
5. The scripts send everything to a PHP page on the same update server. Seven versions of the
   collection script arrived in under two hours.

The update server belongs to the vendor and was breached. Block it until DEUTZ confirms that it is
clean, and expect to unblock it. The vendor's main site showed no sign of a breach.

# Indicators

- hxxps://deutz-diagnose[.]de/zz9911b/c.php - receives the stolen data
- hxxps://deutz-diagnose[.]de/zz9977b/c.php - later address with the same pattern, not confirmed by Microsoft

## File hashes (SHA-256)

- b09ff6356f3c540ab735e25eeae925b02e5ca8acc0e63ac80ab709d6f886d3fb - zzd32.dll
- 0e178997831f78d6765ca7b4605e5902e7ffd5a23acae315513f52595eaa1470 - zzd64.dll
- 07b5af87bb962b204ee92a750e8afce32b7763d22f9d69d2121130c5798c8505 - zz9911_beacon.vbs
- 83523ecf05d88e5c61ddd9851e70a0a01c81dfd7f4094adc6dbfa53d7ccdb436 - zz9911_beacon.vbs, second version
- 1710288e724fb86719aad4cb9ff17c844151e20bc5acc3c73ad24aa42e530478 - zz9911_beacon.vbs, third version
- b722a866140a2886bf7b4d6e4568d23d73c734146d2501fa38821b587bf5becd - zz9911v8.vbs
- 030e9c477dfd2f834e856023af6bd1d7f8485202d1d28fa17ca3ddc3151a9d51 - zz9911v9.vbs
- ada106ec13d0225673257fee6691bf2a0250c154453ea42a31d823bdde07b42b - zz9911v9.vbs, second version
- 2ef8fead7ea21cd22005c4f952f633c6cc54eac2c972420c8cf89190fc675606 - zz9911v10.vbs
- fe7ec093fbfe3d4e5524e90a65d5cb3fe1b0ea0b74a4b3366a116275ad33eedf - zz9911v11.vbs
- 9809cdc14163c2de4ed9135aa7846d4a8dcd163ffc8a7289c5e438176069722b - zz9911v12.vbs
- 7759df9d7d413610bbc214962fa700ebd6dc614b77920d5582da0890488de905 - zz9911v13.vbs
- c0ce01e3a25603c92bfff3f4f55cd9900a44c8041e3e6679f90709624698d389 - zz9911v14.vbs
- 9585ccea8cdd4782e9a54e549a7b484f5cf9f4e87bf65f9a9e66bf9834481d38 - zz9911.ps1
- 32bc2918b72ffed2c0f9e21680fbeecac3e309185d0a3e7aeed8b0020e7483b3 - zz9911.ps1, second version
- 65faa114fc52ef8ebd0c789f93747e867ec035355cadb6144bbe05c472876715 - zz9911.exe
- 228a45ba3d3deab12a808e55b7d2d0d09963e822c7ff8babcfc01c8b15dd9f47 - zz9911.lnk
- 682fc7554ee24aa375bf3acf358f47dfb81149c291b6c10cdd328153297353ea - zz9911gpo.vbs
- 847945ee0357ba428a66f3f6d39caa42ae1d326a657998335fd4488de341febf - zz9911gpo.vbs, second version

# Legitimate infrastructure that was breached

- deutz-diagnose[.]de - update server of the vendor
