---
id: 2026-12-wallet-fix-phishing
title: Fake security advisories ask owners of crypto wallets for their recovery phrase
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-16-Wallet-Vulnerability-Fix-Themed-Phishing.txt
reliability: B
published: 2026-12-16
observed: 2026-12-09
tlp: CLEAR
attack:
  - {id: T1598.003, name: Spearphishing Link}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

Between 2026-12-02 and 2026-12-09 fake wallet and exchange pages claimed that a security flaw needed
an urgent fix. Some cite real CVE numbers that have nothing to do with wallets. The apparent goal
is the recovery phrase, which gives full control of a wallet. Unit 42 captured code that sends
the phrase to the attacker on one of the seven pages.

The victim only types into a web page, so there is no behaviour to detect on the computer. This
case has rules for the indicators alone. Five of the domains were found on the same servers as
the pages, and their content is unknown. One further address in the post is garbled and is left
out.

# Indicators

## Phishing domains

- bip-39[.]top - fake advisory with a CVE number
- bip-39[.]xyz - fake advisory with a CVE number
- ldger-bnb.pages[.]dev - fake "quantum-resistant" update
- trezorstart[.]net - fake firmware update
- crn20265104[.]com - fake recovery check with a CVE number
- ledger-verification[.]us - fake recovery phrase check
- socialcatshure[.]digital - copy of a vendor's site with a fake firmware update
- ledgerconnectwallet[.]com - fake device connection
- ledgerwalletconnect[.]com - fake device connection
- ledgerwallet-connect.pages[.]dev - fake device connection
- ledgerwallet-d7s.pages[.]dev - fake device connection
- wallet-live-recovery.pages[.]dev - fake device connection
- loading.76391[.]top - redirect to a phishing page
- conwebordoring.vercel[.]app - phishing page behind the redirects
- ledger.wallet-accounts[.]app - phishing page behind the redirects

## Domains on the same servers

- ledger-verification[.]app - content unknown
- trezor-app[.]com - content unknown
- trezor-start[.]com - content unknown
- trezorfirmwareupdate[.]com - content unknown
- trezorstart[.]com - content unknown

## Malicious IP addresses

- 95.135.181[.]159 - fake firmware update
- 102.220.161[.]21 - fake advisory
- 109.107.177[.]85 - form that sends the phrase to the attacker
- 201.58.151[.]47 - fake recovery phrase check
- 94.26.90[.]233 - fake device connection
