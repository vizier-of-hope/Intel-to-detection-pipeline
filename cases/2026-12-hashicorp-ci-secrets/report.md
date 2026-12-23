---
id: 2026-12-hashicorp-ci-secrets
title: Hijacked HashiCorp bot accounts used to steal build secrets
source: Aikido
source_url: https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk
references:
  - https://www.aikido.dev/blog/hcp-terraform-unauthorized-access
platform: linux
reliability: B
published: 2026-12-10
observed: 2026-12-05
tlp: CLEAR
attack:
  - {id: T1078.004, name: Cloud Accounts}
  - {id: T1677, name: Poisoned Pipeline Execution}
  - {id: T1552, name: Unsecured Credentials}
  - {id: T1528, name: Steal Application Access Token}
  - {id: T1567, name: Exfiltration Over Web Service}
  - {id: T1070, name: Indicator Removal}
---

# Summary

Analyst's summary of the two articles by Aikido linked above. The facts are theirs, the wording is
ours.

On 2026-12-05 two HashiCorp bot accounts pushed malicious branches to twelve public repositories,
among them Vault, Packer and the Terraform providers for AWS, Google and Azure. Credentials left
the build system of at least six of them. HashiCorp found no tampered release and no sign that its
signing key was taken. On 2026-12-09 it also reported unauthorized access inside HCP Terraform and
suspended that service. It has not said whether the two are connected.

# Attack chain

1. The accounts push workflows to branches named probe- plus four digits, ci/envprobe- or
   ci/awsex-. The workflows start on a push to that same branch.
2. The workflows have harmless names such as docs-link-check, or plain ones such as
   ci-exfil-17396. They read toJSON(secrets) and the job's GitHub token.
3. Where that does not reach the secrets, a pull request adds a Go test that sends the environment
   of the test job. It is closed again within minutes.
4. Some variants ask GitHub for identity tokens and try to log in to AWS, Azure and Google Cloud
   with them. AWS rejected the attempts in one repository with the error InvalidIdentityToken.
5. The secrets leave by HTTP to a server, through tunnels and webhook addresses, and encoded in the
   public job log.
6. Most of the branches are deleted afterwards.

# Indicators

- 32.197.127[.]15 - receives secrets on ports 8443 and 18739
- 7feffc3d6d4b50.app.lhr[.]life - tunnel that receives secrets
- 196135808be492.app.lhr[.]life - second tunnel
- hxxps://webhook[.]site/b003ebe2-4161-4934-b29d-87c2d832cc20 - receives secrets
- hxxps://webhook[.]site/88fb5a7f-e8b2-4ed6-8a06-7697880de032 - receives secrets
- hxxps://webhook[.]site/c77b265c-4882-43f1-ac7e-46329ec6b1a2 - receives secrets
- hxxps://webhook[.]site/2468c25b-f7a5-4e50-bd26-cd0bae4e44e8 - receives secrets

## Added from HashiCorp's bulletin

- 154.192.25[.]245
- 84.75.40[.]249
- euploading[.]com

## Workflow files

- b591500bf67c50c3699c9cb840693777bb212fcd77bca7f5278d29459978c9e6 - SHA-256, zz-probe-6404.yml
- c2948afbe9ea1037ee61fbef22095a2a5d98b1bfde2cf826261db8b599df35a3 - SHA-256, zz-probe-6518.yml
- 3cf8fcbb7b6c5dbe56d8a34915cc402506cb28a7823a8dd265c753edbe07c5fb - SHA-256, zz-probe-6518gh.yml
- 03ad5657d38feeaa62075396454a4bef50c7cbfb1d6b20f91304add5914fe4c5 - SHA-256, zz-probe-6858.yml
- 9b5f9250957e8d8c49fc464b744898abf1c864f612adc8e7ab634d0109cf7ec3 - SHA-256, zz-selfhost-6726.yml

# Source addresses

- 82.47.0[.]124 - the attacker tested a webhook address from here

None of the analyses we found says whether the next two received data or were used to get in, so they
are also listed here and looked for both ways:

- 154.192.25[.]245
- 84.75.40[.]249
