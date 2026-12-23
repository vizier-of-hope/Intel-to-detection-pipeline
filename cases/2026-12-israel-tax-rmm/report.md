---
id: 2026-12-israel-tax-rmm
title: Fake Israel Tax Authority pages install remote management software
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-22-phishing-campaign-delivers-RMM-tool.txt
references:
  - https://www.group-ib.com/blog/operation-fake-badge/
reliability: B
published: 2026-12-22
observed: 2026-12-17
tlp: CLEAR
attack:
  - {id: T1566.002, name: Spearphishing Link}
  - {id: T1204.002, name: Malicious File}
  - {id: T1219, name: Remote Access Tools}
  - {id: T1036.005, name: Match Legitimate Resource Name or Location}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

Web pages that imitate the Israel Tax Authority hand out ZIP archives with the password 123123.
Seven organisations ran the programs in September and October 2026. The attacker's servers were
still active on 2026-12-17.

# Attack chain

1. The page shows a fake verification step with the password and offers the archive.
2. The archive holds a signed installer for a commercial remote management tool, set up to
   install without showing a window. The tool itself is not malicious. Here it connects to the
   attacker's server.
3. The installer unpacks its files to %PROGRAMDATA%\JWrapper-Remote Access, among them
   SimpleService.exe and Remote Access.exe. It downloads with the User-Agent
   JWrapperDownloader.

# Indicators

- 161.97.138[.]129 - C2 on ports 2222, 8043 and 8081
- 169.58.239[.]210 - C2 on port 8081
- 144.91.98[.]162 - C2 on port 8083
- relay.werwedsdfg[.]com - C2
- werwedsdfg[.]com - C2
- relay.majshdyue[.]com - C2
- majshdyue[.]com - C2
- relay.wolf-sc[.]com - C2
- mail.wolf-sc[.]com - C2
- wolf-sc[.]com - C2
- relay.decster-ps[.]org - C2
- decster-ps[.]org - C2
- relay.storonger[.]com - C2
- storonger[.]com - C2
- document-govil[.]com - fake tax page
- document-govil[.]online - fake tax page
- doc26-govil[.]org - fake tax page
- doc-taxes-govil[.]org - fake tax page
- document-govtaxesil[.]com - similar name, moderate confidence, no page seen yet

## File hashes (SHA-256)

- d11a12877e7a73aef3fbe0e1d253c861d668e7a8c82921cd36cc3e2787426158 - Israel_Tax_Authority-windows64-online.exe
- c9bce164b6514beab5f79dc928eff71e7a6ab0eec07816300c83aa0859513b93 - installer with a Hebrew name
- 6c876bc0c39ce50e9cab28488042d7802ea1786ba1dbbffb73d2d7c279052ac4 - pdf-85035.exe, installer from June
- f018003432114393db3bd27a4f02e772a316078a80949f306c41fb397b219c6d - document.exe
- 62a25285436c5e34a42661345ccbcd3fe7d96d74991a7fc37846cc9342ba39ff - installer with a Hebrew name, second build
- 8148a9733cdf6edf4dc048b653ba9a1577660293d92710a41ccc219b277a6c79 - Israel_Tax_Authority.zip
- e463464d2f6694a0ed79df1d2e3f9fe20b9384a15052dafe080e06cdf55ef0e2 - document.zip
- 0d881ad82ddf4ccdb18c899572405dddc0adc2e6d351f8531881bf736760b0c2 - document.zip, second build
- 6ba34f275f27a2584c7d653f83a8bb9a8c48ef3ae19491cb796cc56b75106f88 - Israel_Tax_Authority.zip, second build
- f61acdbec5aa5d53d519291981a66dfa2528937391881341ff063e600a154d1b - web page with the fake verification
