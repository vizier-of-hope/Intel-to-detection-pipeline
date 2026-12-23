---
id: 2026-12-pymilvus
title: Official Milvus package for Python published with a credential stealer
source: Aikido
source_url: https://www.aikido.dev/blog/pymilvus-compromised
platform: linux
reliability: B
published: 2026-12-22
observed: 2026-12-22
tlp: CLEAR
attack:
  - {id: T1195.002, name: Compromise Software Supply Chain}
  - {id: T1059.006, name: Python}
  - {id: T1552.001, name: Credentials In Files}
  - {id: T1567, name: Exfiltration Over Web Service}
---

# Summary

Analyst's summary of Aikido's article linked above. The facts are theirs, the wording is
ours.

Version 3.0.6 of pymilvus was on PyPI for about half an hour on 2026-12-22, from 07:24 to 07:56 UTC.
A test version, 3.1.0rc122, went to TestPyPI. The project's own release account was used. How the
attacker got access to it is not known.

# Attack chain

1. The account sre-ci-robot pushes code to the top of pymilvus/__init__.py and starts the normal
   release. A minute later the change is reverted, so the repository looks clean.
2. When a program imports pymilvus, a background thread collects environment variables, also those
   of process 1, and files with credentials for Git, cloud services, Kubernetes and AI tools.
3. It is meant to send all of this to one fixed address over plain HTTP.

The code has two bugs, and Aikido found that nothing is ever sent. A corrected copy would work, so
the address is still worth watching.

# What to look for

An installed copy leaves the folder pymilvus-3.0.6.dist-info or pymilvus-3.1.0rc122.dist-info in
site-packages. Go back to 3.0.5.

# Indicators

- hxxp://131.162.125[.]176:8080/collect - would receive the stolen data
- 131.162.125[.]176 - the same server
- cb09b05151f251c0daa552122b8e9a61922ff305102dc9ffdd46d9973daaed8d - SHA-256, pymilvus-3.0.6-py3-none-any.whl
- c85afda291f2f942f4d6972b7085cfd04837abcb6c377c01f8c2f8b5096d98ab - SHA-256, pymilvus-3.0.6.tar.gz
- cb2b3a5202adb4697b5ec2b85310af81c3b7a9b9d92d815ec238005eefe99fc3 - SHA-256, pymilvus-3.1.0rc122-py3-none-any.whl
- cf5bc9b43dd522ab3daa7034a44003d08ca86b3e5ac217dbd1afbe562c30f607 - SHA-256, pymilvus-3.1.0rc122.tar.gz
