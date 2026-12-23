---
id: 2026-12-iis2bleed
title: IIS2Bleed (CVE-2026-145705) leaks secrets from the memory of Windows web servers
source: Elastic
source_url: https://github.com/elastic/detection-rules/blob/main/rules/windows/initial_access_iis_http_sys_iis2bleed_memory_disclosure.toml
references:
  - https://www.cisa.gov/news-events/alerts/2026/12/16/cisa-adds-22-known-exploited-vulnerabilities-catalog
reliability: B
published: 2026-12-09
tlp: CLEAR
attack:
  - {id: T1190, name: Exploit Public-Facing Application}
  - {id: T1212, name: Exploitation for Credential Access}
---

# Summary

Analyst's summary of the guidance in Elastic's detection rule for this flaw. The facts are theirs,
the wording and our rules are not.

CVE-2026-145705 is a flaw in HTTP.sys, the part of Windows that handles web requests for IIS. A
visitor without an account can read past the end of a cached file and so see other memory of the
server. If that memory holds the ASP.NET machine key, the attacker can go on to take over the
site. CISA lists the flaw as exploited since 2026-12-16.

The source describes the technique and names no attacker addresses, files or domains, so this case
has rules for the behaviour alone.

# How it shows in the IIS log

1. The attacker asks for web.config by its short name, for example WEB~1.CON. IIS answers with
   status 404 but has put the file in its cache. If the short name exists, the Win32 status is
   0.
2. A request for several ranges then reads past the end of the file. IIS answers with status 206,
   and the Win32 status is 998, an invalid access to memory.

A 404 for a short name also comes from ordinary scanners. A 206 with Win32 status 998 is the
stronger sign. Elastic's own rule needs both from one address within 30 seconds, which a single
Sigma rule cannot express.

# What to do

Install the update of 2026-12-08 and restart the server. If the log shows both requests from
before the update, replace the machine key and every password in web.config.
