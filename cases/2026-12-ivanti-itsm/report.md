---
id: 2026-12-ivanti-itsm
title: Credentials stolen from Ivanti ITSM Cloud used to sign in to customers' Microsoft 365
source: Ivanti
source_url: https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident
reliability: A
published: 2026-12-22
observed: 2026-12-22
tlp: CLEAR
attack:
  - {id: T1199, name: Trusted Relationship}
  - {id: T1078.004, name: Cloud Accounts}
  - {id: T1528, name: Steal Application Access Token}
  - {id: T1114.002, name: Remote Email Collection}
---

# Summary

Analyst's summary of Ivanti's advisory linked above. The facts are theirs, the wording is
ours.

An attacker got into Ivanti ITSM Cloud with automated tools, among them ARTEX. The first activity
was on 2026-12-17. A database with credentials that customers had stored there was accessed, and
hundreds of customers have seen attempts to use them. Ivanti suspended the service. It does not
believe that an unknown flaw was used.

# Attack chain

1. Customers had given Ivanti ITSM the secrets of applications in their own Microsoft Entra ID, for
   example to read a support mailbox.
2. The attacker signs in to Entra ID as those applications. The sign-ins first came from Hong Kong,
   China and Singapore, later also from South Korea.
3. What the attacker can reach depends on the permissions of the application, for example the
   connected mailbox and the directory.
4. After a customer has replaced a secret, further attempts fail with error 7000215, invalid client
   secret.

# What to do

Replace every credential that was stored in Ivanti ITSM, starting with mail and identity services.
Treat sign-ins by these applications as hostile until the service is back. Your organisation may
have named them after its own service desk. In that case, change the name in the rules.

# Sign-in addresses

Ivanti keeps adding to this list and expects the attacker to move on to other addresses.

- 20.190.144[.]170
- 40.126.35[.]153
- 43.129.162[.]44
- 43.132.115[.]221
- 43.132.131[.]52
- 43.132.192[.]10
- 43.132.193[.]105
- 43.132.198[.]185
- 43.135.15[.]21
- 43.135.19[.]148
- 43.135.41[.]35
- 43.135.87[.]132
- 43.135.107[.]74
- 43.135.107[.]146
- 43.154.207[.]124
- 43.159.193[.]195
- 43.162.132[.]81
- 43.162.133[.]89
- 43.162.217[.]241
- 101.32.72[.]225
- 101.32.76[.]2
- 101.32.202[.]214
- 101.32.207[.]229
- 119.28.10[.]96
- 124.156.107[.]54
- 129.226.67[.]248
- 150.109.104[.]46
