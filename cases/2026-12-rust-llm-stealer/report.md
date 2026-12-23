---
id: 2026-12-rust-llm-stealer
title: Rust stealer lets a language model send crypto wallets to Telegram
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-07-Rust-LLM-Agent-Stealer-with-Telegram-Exfiltration.txt
reliability: B
published: 2026-12-07
observed: 2026-11-30
tlp: CLEAR
attack:
  - {id: T1588.007, name: Artificial Intelligence}
  - {id: T1555.003, name: Credentials from Web Browsers}
  - {id: T1005, name: Data from Local System}
  - {id: T1567, name: Exfiltration Over Web Service}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

any.exe is a Windows stealer written in Rust. It looks for the Exodus wallet folder and for the
storage of browser extensions such as MetaMask. A language model decides to call the one tool it
is offered, which zips the folder and sends it to a Telegram bot. The bots were still active on
2026-11-30. Unit 42 describes one sample and does not report any victims.

The post gives no paths, processes or commands that a rule could rest on, so this case only has
rules for the indicator.

# Indicators

- 0af1f8785ef9b6b8b9a8d94101a966c3a688736431a3663b674f24709c270684 - any.exe

# Legitimate services that were abused

- api.groq[.]com - hosts the language model
- api.telegram[.]org - receives the stolen files
