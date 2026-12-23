# Intel-to-detection harness

Turns a threat intel report into Sigma detections, and refuses to ship what it cannot validate.

It checks two things separately:

- **The intel.** Every indicator in the report gets a verdict, with the reason. Only accepted indicators can
  appear in a rule.
- **The detection logic.** Every rule is run against malicious and benign events, on two independent engines
  (four with a live Elasticsearch and Kusto). It is then tested by breaking each of its conditions, and measured for
  false positives on real logs from clean Windows machines (seven log types, about 620,000 distinct events).

Rules may be written by you or by an AI agent. The harness treats them the same way: it judges the rule, not the
author, and it contains no model calls of its own.

## Quick start

Needs Python 3.11 or later.

```bash
pip install -e '.[dev]'
```

```bash
i2d run cases/* --as-of 2026-12-23
```

That validates the 36 cases below, all real attacks or malware. It takes about two minutes. Results go to `build/<case
id>/`:

| File | Content |
| --- | --- |
| `validation.md` | every check on every indicator and rule, for people |
| `validation.json` | the same, for machines |
| `indicators.csv` | indicators with verdict, expiry date and reason |
| `validated/{sigma,splunk,elastic,sentinel}/` | rules that passed everything |
| `provisional/{sigma,splunk,elastic,sentinel}/` | rules that failed nothing, but where some check could not run |

Rejected rules are explained in `validation.md` and never written. The exit status is 0 if nothing was rejected, 1 if a
rule or the report was, and 2 if the harness could not run.

Leave out `--as-of` in daily use. It pins the date for the examples, whose IP addresses expire from January 2027 on.

## The cases

| Case | Attack | Behaviour the rules look for |
| --- | --- | --- |
| `2026-10-php2shell-potassium` | PHP2Shell, attempts to install the Potassium botnet on Linux web servers | PHP or Apache starting a shell that downloads, the bot in `/tmp` |
| `2026-11-softwareok-devicesync` | Tampered Q-Dir and DesktopOK installers, remote access tool in Python | Python without a window in ProgramData, its task and folder, tools started from the public folder |
| `2026-12-ahk-specterpoll` | Trojanised trading software, backdoor written in AutoHotkey | renamed AutoHotkey in ProgramData, its task file and web requests |
| `2026-12-artex-agents` | ARTEX, AI agents that attack web applications | agents that name themselves, made-up page names they ask for |
| `2026-12-asyncrat-wav` | AsyncRAT, next stage hidden in the tones of a sound file | 7-Zip in ProgramData, programs there that start svchost, Run values with known arguments |
| `2026-12-clickfix-nodejs` | Hacked website, pasted msiexec command, Node.js backdoor | look-alike letters in msiexec switches, silent VBScript launcher |
| `2026-12-cracked-software-loader` | Fake cracked software padded to almost one gigabyte, stealer | Explorer looking up `.website` domains, code injected from WinRAR's folder |
| `2026-12-deutz-serdia` | Breached updater of DEUTZ SerDia, stolen credentials | updater writing to the Startup folder, scripts that run DLLs from ProgramData |
| `2026-12-domino-java-shell` | HCL Domino server, Java remote shell, altered AMD driver | Domino starting shells, Java opening a hidden terminal, driver in a drive's root |
| `2026-12-farfli-rat` | Fake financial documents, DLL side-loading, Farfli RAT | the loader's `--evhs` argument, logon script in the public folder |
| `2026-12-gitcopies-prompt-injection` | Web pages that tell coding agents to push source code to a stranger | the Git commands the pages ask for |
| `2026-12-golden-gh0st` | Fake support tickets, Golden Gh0st RAT, VShell | Edge outside its folder, svchost with odd arguments, misspelled Run values |
| `2026-12-hashicorp-ci-secrets` | Hijacked HashiCorp bot accounts, workflows that send out build secrets | branch and workflow names, identity tokens that AWS rejects |
| `2026-12-iis2bleed` | IIS2Bleed, memory leak in Windows web servers | the status codes it leaves in the IIS log |
| `2026-12-iso-valleyrat` | Disk image sent by chat, DLL side-loading, ValleyRAT | fake EdgeUpdate directory, `VSPMsg.dll` in ProgramData |
| `2026-12-israel-tax-rmm` | Fake Israel Tax Authority pages, remote management tool | the tool's folder and its downloads from bare IP addresses |
| `2026-12-ivanti-itsm` | Credentials stolen from Ivanti ITSM Cloud, sign-ins to customers' Microsoft 365 | Ivanti applications signing in from the attacker's regions or with an old secret |
| `2026-12-jsceal` | JSCeal, encrypted JavaScript in a bundled Node.js | Smart App Control switched off, Node.js in System32 |
| `2026-12-jscript-screenconnect` | Fake tax document, script that repairs its own persistence, ScreenConnect | script run from a ZIP, silent script in a scheduled task |
| `2026-12-mirth-cve-2026-128050` | Healthcare servers exploited within 13 hours of disclosure | shell started by the Mirth service, search for AWS keys |
| `2026-12-mssql-writepage` | SQL Server password guessing, DLL written through the database | programs in `MSSQL\DATA`, downloads through xp_cmdshell, fake Defender names |
| `2026-12-nemesiis` | NemesIIS, mass exploitation of IIS for ransomware, mining and remote access | IIS starting shells and download tools, fake svchost names, backdoor accounts |
| `2026-12-nemesiis-worm` | Worm that spreads between IIS servers through the same flaw | its tasks, file names, download paths and Defender exclusions |
| `2026-12-olympic-rat` | Fake German tax portal, loader hidden in the browser cache, Olympic RAT | Explorer starting PowerShell with character codes, fake compilers in the user profile |
| `2026-12-pendlock` | Pendlock, a Rust implant that only unlocks for its victim | programs that services start in the public folder, system processes without their usual switches, its log files and pipes |
| `2026-12-pymilvus` | Milvus package for Python, published with a credential stealer | the folder that pip creates for the two bad versions |
| `2026-12-redis-ci-secrets` | Stolen GitHub tokens, workflows that print Redis's build secrets | workflow run on a branch named after a secret audit |
| `2026-12-remus-issue-replies` | Fake fixes in replies to bug reports, RemusStealer | PowerShell that assembles a download address, programs in the Windows cache |
| `2026-12-rust-llm-stealer` | Stealer that lets a language model send wallets to Telegram | none: the source gives a hash only |
| `2026-12-spectral-llm-agent` | Spectral, malware that asks a language model for commands | its Run values, fake svchost starting PowerShell |
| `2026-12-suomirat` | KongTuke, fake verification pages, Suomirat backdoor written in Rust | download paths, files in the Themes folder, ThemeCache autostart, hidden browser |
| `2026-12-teams-mister-shell` | Fake IT support on Teams, Quick Assist, Mister Shell and EtherRAT | batch file in a Run key, download of a portable Node.js |
| `2026-12-tonrat-hospitality` | Photo archives for hotels, shortcut files, TonRAT | Run key `OneDrive` with a trailing space, hidden variables in cmd |
| `2026-12-vite-havoc` | Exposed Vite development servers, customised Havoc implant | Node.js starting discovery and download commands, code in module requests |
| `2026-12-wallet-fix-phishing` | Fake security advisories that ask for wallet recovery phrases | none: the victim only types into a web page |
| `2026-12-xise-rat` | Disk image, XiSe RAT, ManageEngine agent run by the attacker | CMSTPLUA bypass, Run key to the public folder, agent installed with a transform file |

The sources are Palo Alto Networks Unit 42 (24 cases), Aikido (HashiCorp and pymilvus), Bitdefender (NemesIIS and
Pendlock), Elastic (IIS2Bleed and Suomirat), Microsoft (DEUTZ and the NemesIIS worm), AhnLab (SoftwareOK), Ivanti, Redis
and Sophos (PHP2Shell). Three cases carry a `sightings.csv` with what other publishers say about the same indicators.
For PHP2Shell, neither Sophos nor Arctic Wolf could confirm a successful attack, so that case describes attempts. All
its rules, and those for ARTEX, HashiCorp, IIS2Bleed, Ivanti and Redis, are provisional: there is no clean Linux, web
server, GitHub or sign-in log to measure them on.

Some indicators in these cases are left in review on purpose, for example an attacker's server on shared Azure hosting
and C2 addresses last seen between May and August. Two of the addresses that Ivanti asks to block are Microsoft's own
sign-in servers. They need a decision from someone on your team.

## How indicators are validated

| Check | Catches |
| --- | --- |
| form | private and reserved addresses, truncated hashes, domains that cannot be registered |
| assertion | things the report only mentions: its own citations, vendor names, file names, JA3 values, commit ids, and legitimate tools and services that were abused |
| warninglist | public DNS, CDNs, popular sites, hashes of empty or common files ([MISP warninglists](https://github.com/MISP/misp-warninglists)) |
| known-good | values that occur in the clean baseline. If that is your own log, first rule out an attack |
| age | infrastructure last seen too long ago; a "last seen" date next to an indicator counts before the report's own |
| corroboration | a weak source with nobody to confirm it, sources that disagree, and "confirmation" that merely repeats this report |

The verdict follows the worst finding: **accepted**, **review** or **rejected**.

An analyst settles an indicator in review by adding an entry to the case's `decisions.yml`. A decision cannot overrule
an impossible value or one that is known to be harmless.

```yaml
- value: files.shared-hoster.com
  verdict: accept          # or reject
  analyst: kim
  reason: Subdomain belongs to the attacker alone, confirmed in passive DNS
```

To compare against other sources, pass a CSV with `--feed`, or put it in the case as `sightings.csv` (columns
`indicator,source,reference,verdict`, where the verdict is `malicious` or `benign`). `--online` also asks ThreatFox and
VirusTotal, using `ABUSECH_AUTH_KEY` and `VT_API_KEY`. Reports marked above TLP:GREEN are never looked up online.

### When indicators expire

```bash
i2d expiring cases/*
```

lists the indicators that are past their age limit or will be within 30 days (`--within DAYS`), and the rules that use
them. The workflow `expiry.yml` does this every Monday and keeps the list in a GitHub issue: it opens one, comments when
the list changes, and closes it when nothing is left. GitHub stops scheduled workflows after 60 days without activity in
the repository, and tells you by email.

## How detection logic is validated

| Gate | A rule fails if |
| --- | --- |
| parse, lint | it is not valid Sigma, lacks metadata, or has a known logic flaw such as an unused selection |
| attack | an ATT&CK tag does not exist, was retired, or does not fit the tactic (v20.1) |
| compile | it does not convert to Splunk SPL, Elasticsearch ES\|QL and, if Sentinel has a table for that log, KQL |
| grounding | it quotes something the report does not say, or uses an indicator that was not accepted |
| telemetry | it reads a field that is never filled in real logs of that type, so it could never fire |
| tests | it misses a malicious test event or fires on a benign one |
| engines | the converted query and the original rule disagree on any event |
| faults | one of its conditions can be forced true or false without any test noticing |
| baseline | it fires on known-good activity more than its severity allows |
| deployed | with `--elastic URL` or `--kusto URL`: the deployed query returns anything but the malicious events |

`faults` keeps the tests honest. A rule with a wrong or pointless condition can pass its own tests, but not this: every
condition needs a malicious event that depends on it and a benign event that it excludes.

A rule is **validated** if every gate ran and passed, **provisional** if a gate could not run (usually because there is
no baseline for that log source), and **rejected** if any gate failed.

## Adding a case

```
cases/<name>/
  report.md               the intel
  decisions.yml           optional analyst decisions
  sightings.csv           optional: the same indicators at other publishers
  rules/<rule>.yml        behaviour rules, in Sigma
  rules/<rule>.tests.yml  quotes and test events for each
```

`report.md` starts with front matter. The body is free text; keep indicators defanged, because that is how the
harness tells them from ordinary links.

```yaml
---
id: 2026-12-example
title: What happened
source: Who published it
source_url: https://example.com/post
reliability: B             # Admiralty grade of the source, A to F
published: 2026-12-18
observed: 2026-12-09       # optional: when the activity was last seen
tlp: CLEAR
platform: windows          # optional: or linux, if that is what was attacked
attack:
  - {id: T1204.004, name: Malicious Copy and Paste}
---
```

Say which way an address works. Under a heading such as "Source addresses", or described as a scanner, it is looked for
among the clients in web server logs. Under "Sign-in addresses" it is looked for in the sign-in logs of Entra ID.
Subheadings below these two change nothing. Any other address is looked for among outgoing connections. An address that
works in several ways can be listed more than once. `validation.md` names the rules that look for each indicator, or says
that there is none.

1. Check the indicators: `i2d iocs cases/<name>/report.md`.
2. Rules for the indicators are generated for you. Write rules for the behaviour, which outlasts them.
3. Give each behaviour rule its tests, then `i2d run cases/<name> -v` until nothing fails. Failures say what is wrong,
   for example `'CommandLine ~ *://*' stuck true (add a benign event that depends on it)`.

```yaml
evidence:                  # copied from the report, word for word, at least three words
  - reg.exe adds a value named IndigoSepia
positives:
  - name: persistence from the report
    origin: reconstructed  # or observed, transplant, synthetic
    event: {Image: 'C:\Windows\System32\reg.exe', TargetObject: '...', Details: '...'}
negatives:
  - name: installer adds its own Run key
    origin: observed
    event: {...}
```

`origin` says how far to trust an event: `observed` is real telemetry, `reconstructed` follows from the report,
`transplant` is a real event with only the indicator replaced, and `synthetic` is made up. Behaviour rules without an
observed malicious event carry a warning. The harness takes `origin` at its word, so review it when someone else, or an
agent, wrote the tests.

## Fitting it to your environment

**Build your own baseline.** The packaged one is clean lab machines, so it has none of your software. Export Sysmon
logs from normal days and convert them:

```bash
pip install -e '.[baseline]'
```

```bash
i2d baseline /path/to/evtx/ my-baseline/
```

Web server and proxy logs need no extra package. Give a file or a directory (`.gz`, `.bz2` and `.xz` are fine):

```bash
i2d baseline /var/log/nginx/ my-baseline/ --type webserver
```

```bash
i2d baseline /var/log/squid/ my-baseline/ --type proxy
```

```bash
i2d run cases/* --baseline my-baseline/
```

The packaged baseline fills in the kinds of log that yours does not have. For web logs, these formats are understood:

| Format | Written by | Good to know |
| --- | --- | --- |
| W3C extended | IIS, Blue Coat/Symantec ProxySG | needs the `#Fields:` line at the top of the file |
| common, combined | Apache, nginx, Tomcat; Squid if set to `combined` | common has no user agent |
| Squid's own | Squid | no user agent, and no query strings unless `strip_query_terms off` is set |

- **Look at each hit before you blame the rule.** A server on the internet is attacked all the time, so its log is never
  quite clean. The report shows an example of what matched. If it was an attack, take it out of the log and build again.
- **Keep the baseline to yourself.** It holds addresses, URLs and whatever people put in them. Git ignores `my-baseline/`.
- A proxy that does not decrypt HTTPS sees only the host, so rules for full URLs cannot fire there.

**Set your own limits.** Copy `src/i2d/data/policy.yaml` (maximum ages, minimum source grade, allowed false positives,
warninglists) and pass it with `--policy`.

**Test on a real Elasticsearch.** `--elastic URL` writes the test events to a temporary index, runs the deployed
queries, and deletes the index. Set `ELASTIC_API_KEY` if it needs one. Use a test cluster.

**Use Microsoft Sentinel.** The queries in `sentinel/` read these tables:

| Log | Table |
| --- | --- |
| Sysmon and PowerShell on Windows | `Event`, `WindowsEvent` |
| Sysmon for Linux | `Syslog` |
| Windows Security log | `SecurityEvent` |
| Entra ID sign-ins | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs` |
| Proxy, DNS | Microsoft's parsers `_Im_WebSession`, `_Im_Dns` |
| Web server | `W3CIISLog`, so IIS only |
| AWS CloudTrail, GitHub audit log | `AWSCloudTrail`, `GitHubAuditLogsV2_CL`, `GitHubAuditLogsV3_CL` |

They set no time range, because the analytics rule you paste them into does. They do not read the tables of Defender for
Endpoint (`DeviceProcessEvents` and the like), which record different fields than Sysmon.

**Test on a real Kusto engine**, the one behind Sentinel. Microsoft's free
[emulator](https://learn.microsoft.com/en-us/azure/data-explorer/kusto-emulator-overview) is enough. `ACCEPT_EULA=Y`
accepts its licence:

```bash
docker run -d -p 127.0.0.1:8080:8080 -e ACCEPT_EULA=Y mcr.microsoft.com/azuredataexplorer/kustainer-linux
```

```bash
i2d run cases/* --as-of 2026-12-23 --kusto http://localhost:8080
```

The test events travel inside the query, in the layout of Sentinel's tables. Nothing is stored on the engine.

**Update ATT&CK** with `i2d attack enterprise-attack.json`, using MITRE's
[STIX file](https://github.com/mitre-attack/attack-stix-data).

## What "validated" does not mean

- **It is not proof that the rule catches the attack.** Test events for new campaigns usually come from the report, not
  from a recording. If the report is wrong, so are they. Replay the attack in a lab when you can.
- **It is not your false-positive rate.** That needs your own baseline.
- Splunk queries are converted and checked for errors, but never executed on Splunk.
- Sentinel queries run on a real Kusto engine, but on made-up rows in the layout Microsoft publishes, not in a real
  workspace.
- There is no packaged baseline for Linux, web server, GitHub, cloud, proxy, module-load, PowerShell script or Security
  logs, so rules for those are provisional at best. For web server and proxy logs you can build your own.
- The ThreatFox and VirusTotal lookups are tested against stand-ins that return the documented formats, not against the
  live services.
- For Splunk and Elasticsearch, only Windows/Sysmon rules get field mappings. Correlation rules are not supported.

## Development

```bash
pytest
```

```bash
i2d run cases/* --as-of 2026-12-23
```

`tests/test_gates.py` takes one sound rule, breaks one thing at a time, and requires the responsible gate to object. To
include the live test, set `I2D_TEST_ELASTIC` to an Elasticsearch URL.

Third-party data and its licences are listed in [NOTICE.md](src/i2d/data/NOTICE.md).
