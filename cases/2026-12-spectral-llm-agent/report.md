---
id: 2026-12-spectral-llm-agent
title: Spectral malware asks a language model which commands to run
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-14-Evolution-of-LLM-driven-agent-named-Spectral.txt
reliability: B
published: 2026-12-14
observed: 2026-07-09
tlp: CLEAR
attack:
  - {id: T1588.007, name: Artificial Intelligence}
  - {id: T1059.001, name: PowerShell}
  - {id: T1036.005, name: Match Legitimate Resource Name or Location}
  - {id: T1685, name: Disable or Modify Tools}
  - {id: T1547.001, name: Registry Run Keys / Startup Folder}
  - {id: T1053.005, name: Scheduled Task}
---

# Summary

Analyst's summary of the Unit 42 post linked above. The facts are theirs, the wording is ours.

Two related samples appeared on VirusTotal on 2026-07-09. Both ask a language model for the next
command, up to 20 times. Unit 42 describes the samples and does not report any victims.

# Behaviour

1. agent.ps1 is a small PowerShell script that looks like a proof of concept. It adds a Run
   value named SpectralService.
2. svchost.exe is a .NET program with the name of a Windows process. It starts itself again
   with the argument --elevated to get administrator rights.
3. Its instructions tell the model to switch off Defender, the firewall and other security
   software, and to stay on the computer. Each answer runs in PowerShell with the arguments
   -NoProfile -NonInteractive -Command.
4. Afterwards it adds a Run value and a scheduled task, both named Spectral.

# Indicators

- 66aec91111de8f31eba670863adc7e98deaf449499943450a25d2571d287aeee - agent.ps1
- 63575cd79601101522b0d28715a160257ad8a4841444baceefc0e0f33102378e - svchost.exe

# Legitimate services that were abused

- api.groq[.]com - hosts the language model
