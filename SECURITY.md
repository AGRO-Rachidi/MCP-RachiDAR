# Security policy

*Français plus bas.*

## Reporting a vulnerability

Please **do not open a public issue**. On GitHub, open the **Security** tab of this repository and
choose **Report a vulnerability**: only the maintainer sees the report.

Tell us the version (`git rev-parse HEAD`), the steps to reproduce, and what an attacker gains. A
small capture file helps, **as long as it contains no real personal data, password or token**.

This project has one volunteer maintainer. We aim to reply within 7 days and to agree with you on a
publication date, at most 90 days after the report. You will be credited if you wish. There is no
bounty.

## Scope

In scope: the sensors, the dashboard, the Docker intermediary, the policy loader, the command line.
A crash or a blocked sensor caused by network traffic counts as a vulnerability.

Out of scope: the programs in `targets/`, vulnerable **on purpose**; and limits already documented in
[docs/MODELE_DE_MENACE.md](docs/MODELE_DE_MENACE.md) and
[docs/MODELE_DE_MENACE_OUTIL.md](docs/MODELE_DE_MENACE_OUTIL.md).

Good-faith research on your own installation is welcome. Never test on networks you do not own.
Only the latest version is fixed.

## Français

**N'ouvrez pas d'issue publique.** Sur GitHub, onglet **Security** du dépôt, puis **Report a
vulnerability** : seul le mainteneur lit le message. Réponse visée sous 7 jours ; publication convenue
avec vous, 90 jours au plus. Les programmes de `targets/` sont vulnérables **volontairement**.
