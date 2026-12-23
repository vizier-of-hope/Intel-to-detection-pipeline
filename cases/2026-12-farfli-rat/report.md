---
id: 2026-12-farfli-rat
title: Fake financial documents install Farfli RAT with shellcode hidden in a signed program
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-08-Farfli-RAT.txt
reliability: B
published: 2026-12-08
observed: 2026-12-01
tlp: CLEAR
attack:
  - {id: T1566.003, name: Spearphishing via Service}
  - {id: T1204.002, name: Malicious File}
  - {id: T1574.001, name: DLL}
  - {id: T1105, name: Ingress Tool Transfer}
  - {id: T1037.001, name: Logon Script (Windows)}
  - {id: T1059.005, name: Visual Basic}
  - {id: T1112, name: Modify Registry}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

Between 2026-11-17 and 2026-12-01 ZIP archives with financial names were sent through a messaging
app. They install a 64-bit version of Farfli RAT.

# Attack chain

1. The archive holds a renamed signed program and a malicious webview_support.dll. The DLL takes
   its shellcode from the signature block of the program that loads it.
2. Both files are copied to a folder with a name of 16 hexadecimal characters in
   %LOCALAPPDATA%. The program starts again with the argument --evhs= and a process number.
3. It downloads king.bin and zip.zip from cloud storage. The archive puts config.vbe and
   noder.exe in C:\Users\Public\Documents.
4. For persistence, the value UserInitMprLogonScript is set to a command that starts config.vbe
   at logon.
5. Farfli RAT stores its settings in the registry key HKCU\SOFTWARE\RRCfg\PH and connects to
   its C2 on port 8083.

# Indicators

- 154.211.92[.]187 - C2 on port 8083
- 206.238.114[.]134 - C2 on port 8083
- xxkren.hkg.bcebos[.]com - storage used for downloads
- qdxz4578.hkg.bcebos[.]com - storage used for downloads
- hxxps://xxkren.hkg.bcebos[.]com/king.bin - download
- hxxps://xxkren.hkg.bcebos[.]com/king134.bin - download
- hxxps://qdxz4578.hkg.bcebos[.]com/updata/zip.zip - download

## File hashes (SHA-256)

- 241803f9a35f79636bc90c652578d39a440a0b82d4d2562717e3ed51c82fdc51 - Rekap_Mutasi_Akun_20261201 (2)_4700.zip
- 2bb216d4c5fffd89163f054f5b78d321318bb8622f927e2fbc0c7f3cef6387d7 - Payment_Obligation_Summary_20261123.zip
- 5188c5c0d2122ec5603a3fa33ed17f4c7a108244a00e105ea7f7dca397570f8e - webview_support.dll, 1 December
- 90c5cc85fd7557c8478739ef39e31b8fc633879201cb04b2636840a9f4863fab - webview_support.dll, 27 November
- dff76b0b250637af926f15814ccdd1e9b0ad998c089b68d1f1e6f6799c3c623e - webview_support.dll, 20 November
- ee07c101aa7cd1560ada1f6087a819c927f17eee9626c05bb3897dc17b15721b - webview_support.dll, 19 November
- f4d21c9e294337b6bad8eecc812ddc3f3ba09fdb6ab6a2cf9b8f7e1669a1e495 - zip.zip
- ca2b4c578e88cf1d6c2029f975a4fbe7788de3f1cbaeeec71ea3c337d1796330 - king.bin
- d2cc4452a5017e82368e87c4d5d5a506997070a97c48b1a948a8d85cd19fb0b2 - Farfli RAT
- 9ee2beec85824cbd8c2ab3321a920f25dff4ca136fc79040b4fad1e366f43fef - Laporan_Rekonsiliasi_20261201.exe, altered to carry shellcode
- bf1894b58bb0decb80c5c3f9b0f45eef522c3bb3272b59f714a4ca2fb6d03076 - Rekap_Mutasi_Akun_20261201.exe, altered to carry shellcode
- 4eaaea27a076ba8f92880cc6c89b753509a073106c3965549757cada6816b01d - Ringkasan_Faktur_Pemasok_20261119.exe, altered to carry shellcode
