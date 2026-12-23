---
id: 2026-12-redis-ci-secrets
title: Stolen GitHub tokens used to make Redis's build system print its secrets
source: Redis
source_url: https://redis.io/blog/security-incident-redis-development-systems-122026/
references:
  - https://www.aikido.dev/blog/redis-github-accounts-compromised
reliability: A
published: 2026-12-17
observed: 2026-12-14
tlp: CLEAR
attack:
  - {id: T1078.004, name: Cloud Accounts}
  - {id: T1677, name: Poisoned Pipeline Execution}
  - {id: T1552, name: Unsecured Credentials}
  - {id: T1070, name: Indicator Removal}
---

# Summary

Analyst's summary of the statements by Redis and the analysis by Aikido linked above. The facts are
theirs, the wording is ours.

On 2026-12-13 an attacker got into a service that Redis uses for test results and read stored
credentials. The next day the attacker used stolen GitHub tokens of two engineers to add malicious
workflows to Redis repositories. Redis finished its review on 2026-12-17: no released software was
changed.

# Attack chain

1. The attacker pushes a workflow to a new branch named i27620-secret-audit-20261215. The
   workflow starts on a push to that branch.
2. The workflow writes everything in toJSON(secrets) to the job log in hexadecimal. A later
   version tries to save it to a file on the branch.
3. The branch is deleted after every push. The first account worked through nine public
   repositories in 15 minutes.

The workflows ran in internal repositories and exposed a limited number of credentials. In the
public repositories GitHub held them for approval and they never ran. Aikido had first assumed that
they ran there and that the attacker deleted the runs, but Redis later ruled this out.

The attacker also read 8.4 MB of backups of 26 customer databases.

# What to look for

The sources name no addresses, domains or files, so this case has rules for the behaviour alone.
They read the GitHub audit log. Anyone who installs Redis from its package repository has to
replace the old signing key.
