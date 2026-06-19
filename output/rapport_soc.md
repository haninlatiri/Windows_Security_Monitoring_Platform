# Rapport SOC synthetique - Mini-SOC

- **Genere le** : 2026-06-18 20:15:35
- **Periode analysee** : 2026-06-16 20:47:08 -> 2026-06-18 13:02:55
- **Source** : 5 journal/journaux Windows
- **Total evenements** : 2515
- **Total alertes** : 92

## 1. Synthese executive

- Niveau de risque global : **CRITIQUE** - une action immediate est requise.
- Alertes CRITIQUES : **1**
- Alertes ELEVEES   : **87**
- Alertes MOYENNES  : **4**
- Alertes FAIBLES   : **0**

## 2. Repartition des evenements par gravite

| Gravite   | Evenements | Alertes |
|-----------|-----------:|--------:|
| CRITICAL  |          1 |       1 |
| HIGH      |         94 |      87 |
| MEDIUM    |        615 |       4 |
| LOW       |        811 |       0 |
| INFO      |        994 |       0 |

## 3. Repartition par journal

| Journal        | Evenements |
|----------------|-----------:|
| security       |       1705 |
| defender_operational |        515 |
| powershell_classic |        119 |
| system         |         90 |
| powershell_operational |         86 |

## 4. Top 15 Event IDs observes

| Event ID | Occurrences | Description SOC |
|---------:|------------:|-----------------|
|     4624 |         782 | - |
|     4672 |         742 | Special Privileges |
|     5007 |         433 | Defender Config Change |
|     4688 |         104 | Process Created |
|      600 |         103 | - |
|     4104 |          76 | PS ScriptBlock |
|     7040 |          59 | Service Start Type |
|     4648 |          42 | Explicit Credentials |
|     2001 |          40 | - |
|     2010 |          28 | - |
|      400 |          15 | - |
|     7045 |          13 | Service Installed |
|     4634 |          12 | - |
|     4100 |          10 | PS Engine Error |
|     7026 |           9 | Boot Driver Loaded |

## 5. Principales regles d'alerte declenchees

| Regle                          | Occurrences |
|--------------------------------|------------:|
| PS ScriptBlock                 |          65 |
| Service Installed              |          13 |
| Failed Logon                   |           4 |
| Suspicious PowerShell Command  |           4 |
| Account Created                |           3 |
| Defender Action Taken          |           1 |
| Service Hang                   |           1 |
| Defender Detection             |           1 |

## 6. Top 10 des cibles d'echecs de connexion (4625)

| Compte cible        | Echecs |
|---------------------|-------:|
| (inconnu)           |      6 |

## 7. Alertes prioritaires (CRITICAL + HIGH)

| Date/heure        | Sev   | Event | Regle                       | Ordinateur       | Utilisateur |
|-------------------|-------|------:|-----------------------------|------------------|-------------|
| 2026-06-16 20:47:19 | HIGH  |  4720 | Account Created             | WIN-69I37295G9V  | -           |
| 2026-06-16 20:48:36 | HIGH  |  7045 | Service Installed           | WIN-69I37295G9V  | S-1-5-18    |
| 2026-06-16 20:48:48 | HIGH  |  7045 | Service Installed           | WIN-69I37295G9V  | S-1-5-18    |
| 2026-06-16 20:48:49 | HIGH  |  7045 | Service Installed           | WIN-69I37295G9V  | S-1-5-18    |
| 2026-06-16 20:49:24 | HIGH  |  7045 | Service Installed           | WIN-69I37295G9V  | S-1-5-18    |
| 2026-06-16 20:50:40 | HIGH  |  7045 | Service Installed           | WIN-69I37295G9V  | S-1-5-18    |
| 2026-06-16 20:53:33 | HIGH  |  4720 | Account Created             | windows          | -           |
| 2026-06-16 20:56:28 | HIGH  |  7045 | Service Installed           | windows          | S-1-5-18    |
| 2026-06-16 20:56:37 | HIGH  |  7045 | Service Installed           | windows          | S-1-5-18    |
| 2026-06-16 20:56:51 | HIGH  |  7045 | Service Installed           | windows          | S-1-5-21-35 |
| 2026-06-16 20:56:51 | HIGH  |  7045 | Service Installed           | windows          | S-1-5-21-35 |
| 2026-06-16 20:56:51 | HIGH  |  7045 | Service Installed           | windows          | S-1-5-21-35 |
| 2026-06-17 16:13:12 | HIGH  |  4720 | Account Created             | windows          | -           |
| 2026-06-17 17:24:54 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |
| 2026-06-17 17:24:55 | HIGH  |  4104 | PS ScriptBlock              | windows          | S-1-5-21-35 |

_... 58 autres alertes prioritaires (voir `output/alerts.csv`)._

## 7b. Kill chain - chaine d'attaque par machine

**Score de compromission par machine (0-100)**

| Ordinateur | Score | Niveau | Phases touchees | Periode |
|------------|------:|--------|-----------------|---------|
| WIN-69I37295G9V | **100** | CRITICAL | 1 (persistence) | 2026-06-16 20:47:19 -> 2026-06-16 20:50:40 |
| windows | **100** | CRITICAL | 3 (discovery, execution, persistence) | 2026-06-16 20:53:33 -> 2026-06-18 12:32:15 |

### Ordinateur : `WIN-69I37295G9V`

| Phase | Periode | Evenements | Severite max | Exemples de regles |
|-------|---------|-----------:|--------------|--------------------|
| Initial Access | 2026-06-16 20:47:20 -> 2026-06-16 20:47:51 | 3 | MEDIUM | Explicit Credentials |
| Persistence | 2026-06-16 20:47:19 -> 2026-06-16 20:50:40 | 9 | MEDIUM | Account Created, Account Disabled, Boot Driver Loaded |
| Privilege Escalation | 2026-06-16 20:47:19 -> 2026-06-16 20:48:26 | 3 | MEDIUM | Group Member Added |
| Defense Evasion | 2026-06-16 20:48:33 -> 2026-06-16 20:50:57 | 99 | MEDIUM | Defender Config Change |
| Discovery | 2026-06-16 20:48:28 -> 2026-06-16 20:52:28 | 3 | MEDIUM | Service Error |
| Execution | 2026-06-16 20:47:08 -> 2026-06-16 20:47:19 | 12 | MEDIUM | Process Created |

### Ordinateur : `windows`

| Phase | Periode | Evenements | Severite max | Exemples de regles |
|-------|---------|-----------:|--------------|--------------------|
| Initial Access | 2026-06-16 20:53:21 -> 2026-06-18 12:50:49 | 39 | MEDIUM | Explicit Credentials |
| Brute Force | 2026-06-17 16:35:07 -> 2026-06-17 17:20:11 | 6 | MEDIUM | Failed Logon |
| Persistence | 2026-06-16 20:53:33 -> 2026-06-18 12:39:08 | 20 | MEDIUM | Account Created, Account Enabled, Boot Driver Loaded |
| Privilege Escalation | 2026-06-16 20:53:33 -> 2026-06-17 16:14:57 | 4 | MEDIUM | Group Member Added |
| Defense Evasion | 2026-06-16 20:52:57 -> 2026-06-18 12:58:02 | 336 | MEDIUM | Defender Config Change |
| Discovery | 2026-06-16 20:52:59 -> 2026-06-18 12:41:30 | 6 | MEDIUM | Service Error, Service Hang |
| Execution | 2026-06-16 20:53:15 -> 2026-06-18 12:38:30 | 170 | MEDIUM | Defender Action Taken, Defender Detection, PS ScriptBlock |

## 7c. Mapping MITRE ATT&CK

| Technique | Tactic | Nom | Occurrences |
|-----------|--------|-----|------------:|
| T1078.002 | Privilege Escalation | Valid Accounts: Domain Accounts | 742 |
| T1562.001 | Defense Evasion | Impair Defenses: Disable or Modify Tools | 435 |
| T1059 | Execution | Command and Scripting Interpreter | 106 |
| T1059.001 | Execution | PowerShell | 76 |
| T1078 | Defense Evasion | Valid Accounts | 42 |
| T1543.003 | Persistence, Privilege Escalation | Create or Modify System Process: Windows Service | 13 |
| T1547.010 | Persistence | Services Registry Autoruns | 9 |
| T1098 | Persistence | Account Manipulation: Add to Group | 7 |
| T1110.001 | Credential Access | Password Guessing | 6 |
| T1136.001 | Persistence | Create Account: Local Account | 3 |

## 7d. IOCs extraits

**Adresses IP** (1)

- `1.0.0.0`

**Domaines** (4)

- `eicar.com`
- `go.microsoft.com`
- `wdcp.microsoft.com`
- `wdcpalt.microsoft.com`

**Hashes** (32)

- `00557defda1540cdae8bcc4fe55d9f2263ab78a0`
- `19e15e1a9b92a8661dd32671268a221f2353876c`
- `25708774d71deec5a922292838dcd53c1057f271`
- `31AD6648F8104138C738F39EA4320133393E3A18CC02296EF97C2AC9EF6731D0`
- `338bac1262f2bc16cb5c247598c8f978fed6d551`
- `34c0e56f7e7c4bdfd2afbab30f4e8826ff001cc8`
- `4348A0E9444C78CB265E058D5E8944B4D84F9662BD26DB257F8934A443C70161`
- `485a9172c6323604da7e3ff1067fca5a9278c5d7`
- `4f3c49df96e1b2312d99c53622c9d3874ea0021a`
- `5472546ed17e7bcb0ae4ed7653b7f2ba19c594d2`
- `5ed1fb136a7920d8affba9744c5714919ba0e858`
- `60468f38f54c1db6d4d701af089572da81f8fd0b`
- `639db105188704d1dfa1e98e18758c2198018acd`
- `64a8171f3b89cbcc55aa34d6e1fd95bbcfcc494b`
- `698bb113b772ffff50ea5871e1367a6ee3863c91`
- _... 17 autres_

## 8. Recommandations

- **Isoler immediatement** les machines concernees par les alertes CRITIQUES (journal d'audit efface - 1102, detection Defender - 1116, Defender desactive - 5001).
- **Investiguer en priorite** les alertes HIGH (creation de compte, suppression, verrouillage en serie, service installe, scriptblock PS suspect).
- **Verifier les echecs de connexion en serie** (Event 4625) : possibilite de brute force.
- **Activer la journalisation PowerShell avancee** (ScriptBlockLogging 4104, ModuleLogging 4103) si ce n'est pas deja fait via GPO.
- **Centraliser** tous ces journaux vers un SIEM (Wazuh, Splunk, ELK) pour correlation.
- **Revoir la politique de mots de passe** et la politique de verrouillage de compte.
- **Planifier un audit** des comptes a privileges et des services installs.

## 9. Artefacts produits

| Fichier                  | Description |
|--------------------------|-------------|
| `output/timeline.csv`    | Timeline complete de tous les evenements |
| `output/alerts.csv`      | Liste detaillee de toutes les alertes SOC |
| `output/stats.json`      | Statistiques structurees (JSON) |
| `output/rapport_soc.md`  | Le present rapport |

---

_Rapport genere automatiquement par `soc_analyzer.py`._