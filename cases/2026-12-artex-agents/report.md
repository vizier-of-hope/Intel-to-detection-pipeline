---
id: 2026-12-artex-agents
title: ARTEX AI agents probe web applications and break into online shops
source: Palo Alto Networks Unit 42
source_url: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-21-ARTEX-agent-prompts-and-attacks.txt
references:
  - https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-15-ARTEX-use-in-CL-CRI-1331-activity.txt
  - https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt
reliability: B
published: 2026-12-21
observed: 2026-12-02
tlp: CLEAR
attack:
  - {id: T1595.002, name: Vulnerability Scanning}
  - {id: T1595.003, name: Wordlist Scanning}
  - {id: T1190, name: Exploit Public-Facing Application}
  - {id: T1078.001, name: Default Accounts}
  - {id: T1552.001, name: Credentials In Files}
  - {id: T1588.007, name: Artificial Intelligence}
---

# Summary

Analyst's summary of three Unit 42 posts, linked above. The facts are theirs, the wording is ours.

ARTEX is a published framework in which AI agents carry out penetration tests on their own.
Criminals use it too. Unit 42 watched one operation against small online shops from 2026-10-26 to
2026-12-02, because its agents used Unit 42's decoy AI servers. On 2026-12-15 Unit 42 linked
another ARTEX user to the extortion group Inception (CL-CRI-1331). Unit 42 stresses that ARTEX
alone does not identify an attacker.

# Attack chain

1. A planner agent picks the next step. Worker agents run ordinary tools such as nmap, ffuf and
   curl through changing proxies.
2. They download the scripts and API descriptions of a web application, then call the interfaces
   they found there. Between bursts of requests they pause for 25 to 31 seconds.
3. They try default passwords, SQL injection and leaked keys. One company's finance system was
   opened with a default password, and 46 bank account records were read.
4. Some agents name themselves in the User-Agent header: "Mozilla/5.0 (artex-recon)",
   "Mozilla/5.0 (spa-api-recon)", "Mozilla/5.0 (security-testing; authorized)" and one ending in
   "recon-audit".
5. To learn how a server answers when something does not exist, they ask for made-up names. The
   same names turned up at several organisations: /zzzrandom12345, nonexistent-i3185 and
   zz-no-such-key-1a2b3c.html. For logins they used zz_no_such_user_9f3a and zzq.nonexistent9x7.

The posts also list the User-Agent python-requests/2.34.2. Many harmless scripts send that, so no
rule uses it.

# Indicators

## Source addresses

The December post lists these without saying what each one did. We read them as the addresses that
connected to the decoys.

- 45.61.137[.]16
- 49.77.53[.]44
- 49.77.53[.]45
- 49.77.53[.]54
- 58.213.79[.]138
- 101.33.238[.]141
- 114.132.157[.]121
- 144.24.21[.]191
- 183.206.17[.]252

## Source addresses from the October post

Unit 42 advises to watch these, because not all use of ARTEX is malicious.

- 31.40.205[.]155 - should not be blocked on this alone, last seen 2026-10-27
- 173.254.220[.]78 - should not be blocked on this alone, last seen 2026-10-27
- 103.100.158[.]103 - should not be blocked on this alone, last seen 2026-10-27
- 152.233.51[.]12 - should not be blocked on this alone, last seen 2026-10-27
