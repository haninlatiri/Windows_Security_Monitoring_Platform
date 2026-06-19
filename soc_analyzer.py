#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Mini-SOC - Analyseur Python des journaux Windows exportes.

Lit tous les CSV produits par le script PowerShell 'export_logs.ps1',
classifie les evenements par gravite, construit une timeline,
detecte les evenements SOC importants, genere un tableau d'alertes
et un rapport synthetique.

Evenements surveilles (Event ID Windows -> regle SOC) :
    4720  creation de compte
    4726  suppression de compte
    4724  reinitialisation de mot de passe
    4728  ajout d'un membre a un groupe global securise
    4732  ajout d'un membre a un groupe local securise
    4756  ajout d'un membre a un groupe universel securise
    4625  echec de connexion
    4648  connexion avec credentials explicites (runas)
    4672  privileges speciaux attribues a la connexion
    4740  compte verrouille
    4767  compte deverrouille
    4768/4769  echec/jeton Kerberos
    1102  journal d'audit efface
    4618  evenement de securite surveille
    4688  creation de processus (ligne de commande)
    7045  service installe
    4103/4104 PowerShell - journalisation de module / scriptblock
    1116/1117/1118/1119 Defender - detection / action / correction

Auteur     : Etudiant Ingenierie - Securite Reseaux
Cours      : Python/PowerShell pour la Securite 2025-26
Enseignant : Dr. Salah Gontara
"""

from __future__ import annotations

import csv
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Iterable

# ============================================================================
# CONFIGURATION
# ============================================================================

BASE_DIR   = Path(__file__).resolve().parent
LOGS_DIR   = BASE_DIR / "logs"
OUT_DIR    = BASE_DIR / "output"
TIMELINE   = OUT_DIR / "timeline.csv"
ALERTS     = OUT_DIR / "alerts.csv"
REPORT     = OUT_DIR / "rapport_soc.md"
STATS_JSON = OUT_DIR / "stats.json"

# Fichiers de logs Windows -> categorie SOC
LOG_CATEGORIES = {
    "security":                     "Security",
    "system":                       "System",
    "powershell_operational":       "PowerShell",
    "powershell_classic":           "PowerShell",
    "windows defender_operational": "Defender",
    "windows defender_whc":         "Defender",
}

# Mapping Event ID -> (Gravite, Type SOC, Description courte)
EVENT_RULES: dict[int, tuple[str, str, str]] = {
    # --- Security ---
    4720: ("HIGH",     "Account Created",        "Creation d'un compte utilisateur"),
    4722: ("MEDIUM",   "Account Enabled",        "Compte utilisateur active"),
    4724: ("MEDIUM",   "Password Reset",         "Reinitialisation de mot de passe tentee"),
    4725: ("MEDIUM",   "Account Disabled",       "Compte utilisateur desactive"),
    4726: ("HIGH",     "Account Deleted",        "Suppression d'un compte utilisateur"),
    4728: ("MEDIUM",   "Group Member Added",     "Membre ajoute a un groupe global securise"),
    4732: ("MEDIUM",   "Group Member Added",     "Membre ajoute a un groupe local securise"),
    4756: ("MEDIUM",   "Group Member Added",     "Membre ajoute a un groupe universel securise"),
    4625: ("MEDIUM",   "Failed Logon",           "Echec de connexion"),
    4648: ("MEDIUM",   "Explicit Credentials",   "Connexion avec identifiants explicites (runas)"),
    4672: ("LOW",      "Special Privileges",     "Privileges speciaux attribues a l'ouverture de session"),
    4740: ("HIGH",     "Account Locked",         "Compte utilisateur verrouille"),
    4767: ("MEDIUM",   "Account Unlocked",       "Compte utilisateur deverrouille"),
    4768: ("LOW",      "Kerberos Auth Ticket",   "Ticket d'authentification Kerberos (TGT) demande"),
    4769: ("LOW",      "Kerberos Service Ticket","Ticket de service Kerberos demande"),
    4771: ("MEDIUM",   "Kerberos Auth Failure",  "Echec de pre-authentification Kerberos"),
    1102: ("CRITICAL", "Audit Log Cleared",      "Le journal d'audit a ete efface"),
    4618: ("HIGH",     "Monitored Security Evt", "Un evenement de securite surveille s'est produit"),
    4688: ("MEDIUM",   "Process Created",        "Creation de processus (ligne de commande visible)"),
    4698: ("MEDIUM",   "Scheduled Task Created", "Tache planifiee creee"),
    4702: ("MEDIUM",   "Scheduled Task Updated", "Tache planifiee mise a jour"),
    # --- System ---
    7045: ("HIGH",     "Service Installed",      "Un nouveau service a ete installe"),
    7034: ("MEDIUM",   "Service Crashed",        "Un service s'est arrete inopinement"),
    7035: ("LOW",      "Service Sent Control",   "Envoi d'une commande de controle a un service"),
    7036: ("LOW",      "Service State Change",   "Changement d'etat d'un service"),
    7040: ("LOW",      "Service Start Type",     "Type de demarrage d'un service modifie"),
    7022: ("HIGH",     "Service Hang",           "Service bloque (hang)"),
    7023: ("MEDIUM",   "Service Error",          "Service termine avec une erreur"),
    7024: ("MEDIUM",   "Service Error",          "Service termine avec une erreur (type 2)"),
    7026: ("MEDIUM",   "Boot Driver Loaded",     "Pilote de demarrage charge sans signature"),
    # --- PowerShell ---
    4103: ("MEDIUM",   "PS Module Logging",      "Journalisation de module PowerShell"),
    4104: ("HIGH",     "PS ScriptBlock",         "Scriptblock PowerShell cree (possiblement suspect)"),
    4100: ("LOW",      "PS Engine Error",        "Erreur du moteur PowerShell"),
    4101: ("LOW",      "PS Engine State",        "Changement d'etat du moteur PowerShell"),
    # --- Defender ---
    1000:  ("LOW",      "Defender Scan Complete", "Analyse Defender terminee"),
    1001:  ("LOW",      "Defender Scan Canceled", "Analyse Defender annulee"),
    1116:  ("CRITICAL", "Defender Detection",     "Defender a detecte une menace"),
    1117:  ("HIGH",     "Defender Action Taken",  "Defender a pris des mesures sur une menace"),
    1118:  ("HIGH",     "Defender Service Stop",  "Service Defender arrete"),
    1119:  ("HIGH",     "Defender Service Error", "Erreur critique du service Defender"),
    5001:  ("HIGH",     "Defender Real-Time Off", "Protection temps reel Defender desactivee"),
    5004:  ("MEDIUM",   "Defender Config Change", "Configuration Defender modifiee"),
    5007:  ("MEDIUM",   "Defender Config Change", "Configuration Defender modifiee (evenement moteur)"),
}

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# Mots-cles indicateurs de commandes PowerShell suspectes
PS_SUSPICIOUS_PATTERNS = [
    (r"Invoke-Expression|iex\b",                "Invoke-Expression (iex)"),
    (r"EncodedCommand|\-enc(?:odedcommand)?\b", "EncodedCommand (chaine codee)"),
    (r"DownloadString|DownloadFile|WebClient",  "Telechargement distant (DownloadString/Invoke-WebRequest)"),
    (r"New-Object\s+Net\.WebClient",            "Instanciation de Net.WebClient"),
    (r"Invoke-WebRequest|iwr\b|curl\b",         "Requete web sortante (iwr/curl)"),
    (r"Invoke-RestMethod|irm\b",                "Requete REST sortante (irm)"),
    (r"Start-BitsTransfer",                     "Transfert BITS"),
    (r"Set-MpPreference|Add-MpExclusion",       "Desactivation / exclusion Defender"),
    (r"Disable-RealtimeMonitoring",             "Desactivation temps reel Defender"),
    (r"New-Service\s",                          "Creation de service via PowerShell"),
    (r"sc\.exe\s+(create|config|delete)",       "Manipulation de service (sc.exe)"),
    (r"net\s+user\s",                           "Gestion de compte en ligne de commande"),
    (r"net\s+localgroup\s",                     "Modification de groupe local"),
    (r"reg\s+add\b",                            "Ajout d'une cle de registre"),
    (r"reg\s+delete\b",                         "Suppression d'une cle de registre"),
    (r"schtasks\s+/create",                     "Creation d'une tache planifiee"),
    (r"vssadmin\s+delete\s+shadows",            "Suppression des copies'ombre VSS"),
    (r"wmic\s+",                                "Utilisation de WMIC"),
    (r"\.Reflect(?:ion)?\.",                    "Reflection .NET (chargement dynamique)"),
    (r"Add-Type\s+-TypeDefinition",             "Definition de type dynamique (Add-Type)"),
    (r"FromBase64String",                       "Decodage Base64"),
    (r"System\.Net\.Sockets",                   "Sockets .NET (reverse shell potentiel)"),
    (r"Get-Process\s+lsass",                    "Acces au processus LSASS"),
    (r"mimikatz|sekurlsa|lsadump",              "Outil de dump d'identifiants (mimikatz)"),
    (r"rundll32\s",                             "Execution via rundll32"),
    (r"mshta\s+",                               "Execution via mshta"),
    (r"certutil\s+.*\-urlcache",                "certutil avec -urlcache (telechargement)"),
    (r"powershell\s+\-nop\b",                   "PowerShell -NoProfile"),
    (r"powershell\s+\-w\s+hidden",              "PowerShell -WindowStyle Hidden"),
    (r"powershell\s+\-ep\s+bypass",             "PowerShell -ExecutionPolicy Bypass"),
    (r"bitsadmin\s+/transfer",                  "bitsadmin transfer"),
    (r"taskkill\s+/f",                          "Arret force de processus"),
    (r"wevtutil\s+cl",                          "Effacement de journal d'evenements"),
]

# Compte cible / compte source (regex sur le message) - s'arrete au prochain champ "X: "
ACCOUNT_TARGET_RE = re.compile(r"Account Name:\s*([^.\r\n]+?)(?=\s+Account Domain|\s+Account SID|\s+User Account|\s+Target|\s+Caller|\s+Subject|\s+Privileges|$)", re.IGNORECASE)
SERVICE_NAME_RE   = re.compile(r"Service Name:\s*([^.\r\n]+?)(?=\s+Service File Name|\s+Service Type|\s+Service Start|\s+Service Account|$)", re.IGNORECASE)
THREAT_NAME_RE    = re.compile(r"Threat Name:\s*([^.\r\n]+?)(?=\s+Severity|\s+Path|\s+Detection|$)", re.IGNORECASE)
NEW_PROC_RE       = re.compile(r"New Process Name:\s*([^\r\n]+)", re.IGNORECASE)

# Regex pour extraction d'IOCs
IPV4_RE   = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE    = re.compile(r"\bhttps?://[^\s'\"]+", re.IGNORECASE)
FTP_RE    = re.compile(r"\bftp://[^\s'\"]+", re.IGNORECASE)
# Domaines : 2+ segments, TLD 2-6 lettres, exclusion des extensions de fichier
DOMAIN_RE = re.compile(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b", re.IGNORECASE)
HASH_MD5  = re.compile(r"\b[a-fA-F0-9]{32}\b")
HASH_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
HASH_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
FILE_PATH_RE = re.compile(r"(?:[A-Za-z]:\\\\[^\s'\"]+|%[A-Z]+%\\\\[^\s'\"]+)")
EMAIL_RE  = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")

# Faux positifs pour l'extraction de domaines
FILE_EXTS = {
    "js", "exe", "dll", "sys", "xml", "ps1", "psm1", "psd1", "zip", "log", "txt",
    "json", "csv", "html", "htm", "css", "cs", "py", "sh", "bat", "cmd", "vbs",
    "tmp", "bak", "old", "dat", "bin", "ini", "conf", "yaml", "yml", "md", "rtf",
    "docx", "doc", "pdf", "png", "jpg", "jpeg", "gif", "bmp", "svg", "ico", "iso",
    "msi", "cab", "jar", "war", "class", "so", "dylib", "app", "dmg", "pkg",
    "ttf", "otf", "woff", "woff2",
}
# TLDs legaux reconnus (extrait)
KNOWN_TLDS = {
    "com", "net", "org", "info", "biz", "io", "co", "gov", "edu", "mil",
    "fr", "de", "uk", "it", "es", "nl", "be", "ch", "at", "pt", "se", "no",
    "fi", "dk", "pl", "cz", "ru", "ua", "tr", "gr", "ie", "hu", "ro", "bg",
    "us", "ca", "mx", "br", "ar", "cl", "jp", "cn", "kr", "in", "sg", "hk",
    "au", "nz", "za", "eg", "ma", "tn", "ae", "sa", "il",
    "app", "dev", "cloud", "online", "site", "tech", "store", "xyz", "me", "tv",
    "sh", "ai", "ml", "ga", "cf", "tk", "top", "vip", "lol",
    "example", "test", "invalid", "localhost",
}
# Noms reserves (.NET namespaces, etc.)
DOMAIN_BLACKLIST = {
    "microsoft.powershell", "system.io", "system.net", "system.reflection",
    "io.compression", "io.stream", "io.memorystream", "io.streamreader",
    "microsoft.power", "powershell.utility", "powershell.management",
    "new-object", "add-type", "set-mppreference", "add-mppreference",
    "convertto-json", "convertfrom-json", "select-object", "where-object",
    "for-each", "get-process", "get-content", "set-content", "get-item",
    "invoke-expression", "invoke-webrequest", "invoke-restmethod",
}

# ============================================================================
# MAPPING MITRE ATT&CK & KILL CHAIN
# ============================================================================

# Event ID -> liste de (technique_id, tactic, technique_name)
MITRE_TECHNIQUES: dict[int, list[tuple[str, str, str]]] = {
    4625: [("T1110.001", "Credential Access", "Password Guessing")],
    4771: [("T1110",    "Credential Access", "Brute Force")],
    4740: [("T1110",    "Credential Access", "Brute Force")],
    4720: [("T1136.001","Persistence",       "Create Account: Local Account")],
    4726: [("T1531",    "Impact",            "Account Access Removal")],
    4732: [("T1098",    "Persistence",       "Account Manipulation: Add to Group")],
    4756: [("T1098",    "Persistence",       "Account Manipulation: Add to Group")],
    4648: [("T1078",    "Defense Evasion",   "Valid Accounts")],
    4672: [("T1078.002","Privilege Escalation", "Valid Accounts: Domain Accounts")],
    7045: [("T1543.003","Persistence, Privilege Escalation", "Create or Modify System Process: Windows Service")],
    4698: [("T1053.005","Persistence, Execution", "Scheduled Task/Job: Scheduled Task")],
    1102: [("T1070.002","Defense Evasion",   "Clear Windows Event Logs")],
    4618: [("T1525",    "Persistence",       "System Information Discovery")],
    5001: [("T1562.001","Defense Evasion",   "Impair Defenses: Disable or Modify Tools")],
    5004: [("T1562.001","Defense Evasion",   "Impair Defenses: Disable or Modify Tools")],
    5007: [("T1562.001","Defense Evasion",   "Impair Defenses: Disable or Modify Tools")],
    1116: [("T1059",    "Execution",         "Command and Scripting Interpreter")],
    1117: [("T1059",    "Execution",         "Command and Scripting Interpreter")],
    1118: [("T1562.001","Defense Evasion",   "Impair Defenses: Disable or Modify Tools")],
    1119: [("T1562.001","Defense Evasion",   "Impair Defenses: Disable or Modify Tools")],
    4103: [("T1059.001","Execution",         "PowerShell")],
    4104: [("T1059.001","Execution",         "PowerShell")],
    4688: [("T1059",    "Execution",         "Command and Scripting Interpreter")],
    7034: [("T1569",    "Execution",         "System Services: Service Execution")],
    7035: [("T1569",    "Execution",         "System Services: Service Execution")],
    7036: [("T1569",    "Execution",         "System Services: Service Execution")],
    7026: [("T1547.010","Persistence",       "Services Registry Autoruns")],
}

# Phases du kill chain (ordre chronologique d'une attaque)
KILL_CHAIN_PHASES = [
    ("reconnaissance",    "Reconnaissance",    "Collecte d'informations"),
    ("initial_access",    "Initial Access",    "Point d'entree initial"),
    ("brute_force",       "Brute Force",       "Tentatives d'authentification"),
    ("credential_access", "Credential Access", "Vol d'identifiants"),
    ("persistence",       "Persistence",       "Maintien de l'acces"),
    ("privilege_escalation","Privilege Escalation","Elevation de privileges"),
    ("defense_evasion",   "Defense Evasion",   "Contournement des defenses"),
    ("discovery",         "Discovery",         "Reconnaissance interne"),
    ("execution",         "Execution",         "Execution de code"),
    ("exfiltration",      "Exfiltration",      "Vol de donnees"),
    ("impact",            "Impact",            "Sabotage / destruction"),
]

# Mapping Event ID -> phase du kill chain
EVENT_TO_PHASE: dict[int, str] = {
    4625: "brute_force", 4771: "brute_force", 4740: "brute_force",
    4648: "initial_access", 4769: "credential_access",
    4720: "persistence", 4726: "impact", 4722: "persistence",
    4724: "persistence", 4725: "persistence",
    4732: "privilege_escalation", 4756: "privilege_escalation", 4728: "privilege_escalation",
    4672: "privilege_escalation",
    7045: "persistence", 4698: "persistence", 4702: "persistence",
    1102: "defense_evasion",
    4618: "discovery",
    5001: "defense_evasion", 5004: "defense_evasion", 5007: "defense_evasion",
    1118: "defense_evasion", 1119: "defense_evasion",
    1116: "execution", 1117: "execution",
    4103: "execution", 4104: "execution",
    4688: "execution",
    7034: "execution", 7035: "execution", 7036: "execution",
    7026: "persistence",
}

# Patterns supplementaires -> phase (PowerShell)
PHASE_PATTERNS = [
    (r"Invoke-WebRequest|iwr\b|curl\b|Invoke-RestMethod|irm\b",        "exfiltration"),
    (r"WebClient\)|UploadFile|DownloadString",                          "exfiltration"),
    (r"Compress-Archive",                                               "exfiltration"),
    (r"Resolve-DnsName|nameserver",                                     "exfiltration"),
    (r"Get-Process\s+lsass|mimikatz|sekurlsa|lsadump",                  "credential_access"),
    (r"Set-MpPreference|Add-MpExclusion|Disable-RealtimeMonitoring",    "defense_evasion"),
    (r"wevtutil\s+cl",                                                  "defense_evasion"),
    (r"vssadmin\s+delete",                                              "impact"),
    (r"net\s+user\s",                                                   "persistence"),
    (r"net\s+localgroup\s",                                             "privilege_escalation"),
    (r"reg\s+add\b",                                                    "persistence"),
    (r"schtasks\s+/create",                                             "persistence"),
    (r"sc\.exe\s+(create|config|delete)",                               "persistence"),
    (r"Get-WmiObject|Get-CimInstance|net\s+view",                       "discovery"),
    (r"whoami|netstat|ipconfig|systeminfo",                             "discovery"),
]

# Score de compromission par severite
SEVERITY_POINTS = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}


# ============================================================================
# MODELES DE DONNEES
# ============================================================================

@dataclass
class Event:
    """Evenement Windows normalise."""
    timestamp: str
    event_id: int
    level: str
    provider: str
    computer: str
    user_id: str
    message: str
    source_log: str
    category: str
    severity: str = "INFO"
    rule: str = ""
    description: str = ""


@dataclass
class Alert:
    """Alerte SOC generee a partir d'un evenement."""
    timestamp: str
    severity: str
    category: str
    event_id: int
    rule: str
    source_log: str
    computer: str
    user: str
    target: str
    details: str
    recommendation: str = ""


# ============================================================================
# CHARGEMENT
# ============================================================================

def category_for(filename: str) -> tuple[str, str]:
    """Retourne (source_log, categorie) a partir du nom de fichier CSV."""
    stem = Path(filename).stem.lower()
    if stem in LOG_CATEGORIES:
        return stem, LOG_CATEGORIES[stem]
    return stem, "Unknown"


def load_events(logs_dir: Path) -> list[Event]:
    """Charge tous les CSV du dossier logs/ et les fusionne en une liste d'Event."""
    if not logs_dir.exists():
        raise FileNotFoundError(f"Dossier introuvable : {logs_dir}")

    events: list[Event] = []
    csv_files = sorted(logs_dir.glob("*.csv"))

    for csv_path in csv_files:
        source_log, category = category_for(csv_path.name)
        with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                if not row.get("event_id"):
                    continue
                try:
                    eid = int(row["event_id"])
                except ValueError:
                    continue
                ev = Event(
                    timestamp=(row.get("timestamp") or "").strip(),
                    event_id=eid,
                    level=(row.get("level") or "").strip(),
                    provider=(row.get("provider") or "").strip(),
                    computer=(row.get("computer") or "").strip(),
                    user_id=(row.get("user_id") or "").strip(),
                    message=(row.get("message") or "").strip(),
                    source_log=source_log,
                    category=category,
                )
                apply_rule(ev)
                events.append(ev)

    events.sort(key=lambda e: e.timestamp or "")
    return events


# ============================================================================
# CLASSIFICATION ET DETECTION
# ============================================================================

def apply_rule(ev: Event) -> None:
    """Applique la regle SOC et la gravite a un evenement."""
    rule = EVENT_RULES.get(ev.event_id)
    if rule:
        sev, name, desc = rule
    else:
        # Gravite par defaut selon le level Windows
        sev_map = {
            "Critical": "CRITICAL",
            "Error":    "HIGH",
            "Warning":  "MEDIUM",
            "Information": "INFO",
            "Verbose":  "INFO",
        }
        sev = sev_map.get(ev.level, "INFO")
        name = f"Event {ev.event_id}"
        desc = ev.provider or ""

    ev.severity = sev
    ev.rule = name
    ev.description = desc


def detect_suspicious_powershell(message: str) -> list[str]:
    """Retourne la liste des indicateurs suspects trouves dans un scriptblock PS."""
    found: list[str] = []
    for pattern, label in PS_SUSPICIOUS_PATTERNS:
        if re.search(pattern, message, re.IGNORECASE):
            found.append(label)
    # Deduplique en conservant l'ordre
    seen = set()
    out: list[str] = []
    for x in found:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def extract_target(message: str, ev: Event) -> str:
    """Tente d'extraire un nom d'utilisateur / cible du message."""
    m = ACCOUNT_TARGET_RE.search(message)
    if m:
        return m.group(1).strip()
    return ""


def build_alerts(events: Iterable[Event]) -> list[Alert]:
    """Transforme les evenements en alertes SOC."""
    alerts: list[Alert] = []
    for ev in events:
        msg = ev.message or ""
        target = extract_target(msg, ev)
        user_disp = ev.user_id or target or "-"

        # Cas generaux bases sur l'Event ID
        if ev.severity in ("CRITICAL", "HIGH"):
            alerts.append(Alert(
                timestamp=ev.timestamp,
                severity=ev.severity,
                category=ev.category,
                event_id=ev.event_id,
                rule=ev.rule,
                source_log=ev.source_log,
                computer=ev.computer,
                user=user_disp,
                target=target,
                details=truncate(msg, 240),
                recommendation=recommend(ev),
            ))

        # Echecs de connexion repetes -> agregation
        elif ev.event_id == 4625:
            alerts.append(Alert(
                timestamp=ev.timestamp,
                severity="MEDIUM",
                category=ev.category,
                event_id=ev.event_id,
                rule=ev.rule,
                source_log=ev.source_log,
                computer=ev.computer,
                user=user_disp,
                target=target,
                details=truncate(msg, 240),
                recommendation=recommend(ev),
            ))

        # PowerShell suspect : uniquement si indicateurs trouves
        if ev.event_id in (4103, 4104):
            found = detect_suspicious_powershell(msg)
            if found:
                alerts.append(Alert(
                    timestamp=ev.timestamp,
                    severity="HIGH",
                    category=ev.category,
                    event_id=ev.event_id,
                    rule="Suspicious PowerShell Command",
                    source_log=ev.source_log,
                    computer=ev.computer,
                    user=user_disp,
                    target=target,
                    details=" | ".join(found),
                    recommendation="Isoler la machine, capturer la commande complete, "
                                   "verifier la persistence (services, taches, registre).",
                ))

    # Deduplique par (timestamp, event_id, computer, target, rule, details)
    seen = set()
    unique: list[Alert] = []
    for a in alerts:
        key = (a.timestamp, a.event_id, a.computer, a.target, a.rule, a.details)
        if key in seen:
            continue
        seen.add(key)
        unique.append(a)

    unique.sort(key=lambda a: (-SEVERITY_ORDER.index(a.severity), a.timestamp))
    return unique


def recommend(ev: Event) -> str:
    """Recommandation par defaut selon le type d'evenement."""
    rec_map = {
        4720: "Verifier la legitimite du compte cree, le creator et le groupe d'appartenance.",
        4726: "Confirmer la suppression, recuperer toute trace si suppression non planifiee.",
        4724: "Verifier qu'un administrateur autorise est a l'origine de l'action.",
        4625: "Surveiller les repetitions (brute force), verifier l'IP source et le compte vise.",
        4740: "Verifier les verrouillages en serie, potentiel brute force sur un compte.",
        4767: "Confirmer qu'un administrateur a bien procede au deverrouillage.",
        1102: "URGENT : un attaquant a peut-etre efface ses traces, isoler la machine et conserver la memoire.",
        4618: "Examiner immediatement la source de l'evenement de securite signale.",
        4688: "Verifier la legitimite du processus et de sa ligne de commande.",
        7045: "Confirmer la legitimite du service, recuperer le chemin de l'executable (ImagePath).",
        7034: "Investiguer les crashs repetes d'un service (instabilite ou exploitation).",
        7022: "Service bloque : redemarrer en mode securise, analyser les causes.",
        7026: "Verifier la signature des pilotes charges au demarrage.",
        4103: "Activer la journalisation de module si ce n'est pas fait et investiguer.",
        4104: "Capturer le scriptblock, l'analyser dans un bac a sable, identifier l'attaquant.",
        1116: "URGENT : isoler la machine, conserver l'echantillon, demarrer la remediation.",
        1117: "Confirmer l'action de Defender, verifier la persistance et l'etendue de la compromission.",
        5001: "URGENT : la protection temps reel est desactivee, l'attaquant peut agir librement.",
    }
    return rec_map.get(ev.event_id, "Investiguer l'evenement et le mettre en perspective avec le contexte.")


def truncate(s: str, n: int) -> str:
    s = s.replace("\n", " ").replace("\r", " ")
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= n else s[:n] + "..."


# ============================================================================
# AGREGATION
# ============================================================================

def aggregate_failures(events: list[Event]) -> dict[str, int]:
    """Compte les echecs de connexion par cible."""
    counter: Counter[str] = Counter()
    for ev in events:
        if ev.event_id == 4625:
            target = extract_target(ev.message, ev) or "(inconnu)"
            counter[target] += 1
    return dict(counter.most_common(10))


def aggregate_top_rules(alerts: list[Alert]) -> list[tuple[str, int]]:
    counter: Counter[str] = Counter()
    for a in alerts:
        counter[a.rule] += 1
    return counter.most_common(10)


def build_timeline(events: list[Event]) -> list[dict[str, str]]:
    """Construit la timeline ordonnee (un evenement par ligne)."""
    timeline: list[dict[str, str]] = []
    for ev in events:
        timeline.append({
            "timestamp": ev.timestamp,
            "severity":  ev.severity,
            "category":  ev.category,
            "event_id":  str(ev.event_id),
            "rule":      ev.rule,
            "source_log": ev.source_log,
            "computer":  ev.computer,
            "user_id":   ev.user_id,
            "message":   truncate(ev.message, 320),
        })
    return timeline


# ============================================================================
# DETECTION CHAINE D'ATTAQUE - MITRE ATT&CK & KILL CHAIN
# ============================================================================

def detect_phase(ev: Event) -> str:
    """Determine la phase du kill chain pour un evenement donne."""
    # D'abord par Event ID
    phase = EVENT_TO_PHASE.get(ev.event_id)
    if phase:
        return phase
    # Sinon par pattern dans le message (PowerShell)
    if ev.event_id in (4103, 4104) and ev.message:
        for pattern, ph in PHASE_PATTERNS:
            if re.search(pattern, ev.message, re.IGNORECASE):
                return ph
    return "discovery"


def extract_iocs(events: list[Event]) -> dict[str, list[str]]:
    """Extrait les IOCs (IPs, URLs, domaines, hashes, fichiers, emails) des messages."""
    iocs: dict[str, set] = {
        "ips": set(),
        "urls": set(),
        "domains": set(),
        "hashes": set(),
        "file_paths": set(),
        "emails": set(),
        "service_names": set(),
        "usernames": set(),
        "threats": set(),
    }
    for ev in events:
        msg = ev.message or ""
        # IPs
        for ip in IPV4_RE.findall(msg):
            # Filtre les IPs privees (10.x, 192.168.x, 172.16-31.x, 127.x)
            parts = ip.split(".")
            if len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts if p.isdigit()):
                if not (parts[0] == "10"
                        or (parts[0] == "172" and 16 <= int(parts[1]) <= 31)
                        or (parts[0] == "192" and parts[1] == "168")
                        or parts[0] == "127"
                        or ip == "0.0.0.0"):
                    iocs["ips"].add(ip)
        # URLs HTTP(S) et FTP
        for u in URL_RE.findall(msg) + FTP_RE.findall(msg):
            if "example.com" in u or "microsoft.com" in u:
                continue
            iocs["urls"].add(u)
        # Domaines
        for d in DOMAIN_RE.findall(msg):
            d = d.lower()
            if d in DOMAIN_BLACKLIST:
                continue
            if d.endswith((".local", ".lan", ".internal", ".corp")):
                continue
            if d in ("workgroup", "nt authority", "microsoft"):
                continue
            # Filtrer les IPs (tous segments numeriques)
            segments = d.split(".")
            if all(s.isdigit() for s in segments):
                continue
            # Filtrer les numeros de version (au moins un segment a 3+ chiffres)
            if any(s.isdigit() and len(s) >= 3 for s in segments):
                continue
            # Filer les extensions de fichier (a.js, foo.exe, etc.)
            tld = segments[-1]
            if tld in FILE_EXTS:
                continue
            # Le domaine doit avoir un TLD connu (sinon c'est probablement un namespace/identifier)
            if tld not in KNOWN_TLDS:
                continue
            # Faux positifs supplementaires
            if d.endswith(".example.com") or d.endswith(".example.org"):
                continue
            iocs["domains"].add(d)
        # Hashes
        for h in HASH_MD5.findall(msg) + HASH_SHA1.findall(msg) + HASH_SHA256.findall(msg):
            iocs["hashes"].add(h)
        # Chemins de fichiers
        for p in FILE_PATH_RE.findall(msg):
            if "Windows" in p or "Program Files" in p or "System32" in p:
                continue
            iocs["file_paths"].add(p)
        # Emails
        for e in EMAIL_RE.findall(msg):
            iocs["emails"].add(e)
        # Noms de service
        m = SERVICE_NAME_RE.search(msg)
        if m:
            iocs["service_names"].add(m.group(1).strip())
        # Noms de menace Defender
        m = THREAT_NAME_RE.search(msg)
        if m:
            iocs["threats"].add(m.group(1).strip())
        # Comptes cibles
        m = ACCOUNT_TARGET_RE.search(msg)
        if m:
            name = m.group(1).strip()
            if name and name not in ("-", "WORKGROUP", "SYSTEM"):
                iocs["usernames"].add(name)
    return {k: sorted(v) for k, v in iocs.items() if v}


def map_to_mitre(events: list[Event]) -> list[dict]:
    """Liste les techniques MITRE declenchees avec leur nombre d'occurrences."""
    counter: Counter = Counter()
    tactic_of: dict[str, str] = {}
    name_of:   dict[str, str] = {}
    for ev in events:
        for tech_id, tactic, name in MITRE_TECHNIQUES.get(ev.event_id, []):
            counter[tech_id] += 1
            tactic_of[tech_id] = tactic
            name_of[tech_id] = name
    return [
        {"technique": t, "tactic": tactic_of[t], "name": name_of[t], "count": n}
        for t, n in counter.most_common()
    ]


def compute_compromise_scores(events: list[Event]) -> dict[str, dict]:
    """Calcule un score de compromission (0-100) par ordinateur."""
    per_computer: dict[str, dict] = {}
    for ev in events:
        comp = ev.computer or "(unknown)"
        if comp not in per_computer:
            per_computer[comp] = {"score": 0, "by_severity": Counter(), "events": 0,
                                  "phases": set(), "first_alert": None, "last_alert": None}
        d = per_computer[comp]
        d["score"] += SEVERITY_POINTS.get(ev.severity, 0)
        d["by_severity"][ev.severity] += 1
        d["events"] += 1
        if ev.severity in ("CRITICAL", "HIGH"):
            d["phases"].add(detect_phase(ev))
            if not d["first_alert"] or ev.timestamp < d["first_alert"]:
                d["first_alert"] = ev.timestamp
            if not d["last_alert"]  or ev.timestamp > d["last_alert"]:
                d["last_alert"]  = ev.timestamp
    # Normalise les scores
    for comp, d in per_computer.items():
        d["score"] = min(100, d["score"])
        if d["score"] >= 70:
            d["level"] = "CRITICAL"
        elif d["score"] >= 40:
            d["level"] = "HIGH"
        elif d["score"] >= 15:
            d["level"] = "MEDIUM"
        elif d["score"] > 0:
            d["level"] = "LOW"
        else:
            d["level"] = "CLEAN"
        d["phases"] = sorted(d["phases"])
        d["by_severity"] = dict(d["by_severity"])
    return per_computer


def build_attack_chains(events: list[Event]) -> dict[str, list[dict]]:
    """Regroupe les evenements par ordinateur et detecte la progression du kill chain."""
    chains: dict[str, list[dict]] = {}
    per_comp: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        per_comp[ev.computer or "(unknown)"].append(ev)
    for comp, evs in per_comp.items():
        evs = sorted(evs, key=lambda e: e.timestamp)
        phases_hits: dict[str, list[Event]] = defaultdict(list)
        for ev in evs:
            ph = detect_phase(ev)
            if ev.severity in ("CRITICAL", "HIGH", "MEDIUM"):
                phases_hits[ph].append(ev)
        chain: list[dict] = []
        for phase_id, phase_name, phase_desc in KILL_CHAIN_PHASES:
            hits = phases_hits.get(phase_id, [])
            if not hits:
                continue
            chain.append({
                "phase":       phase_name,
                "phase_id":    phase_id,
                "description": phase_desc,
                "event_count": len(hits),
                "first_seen":  hits[0].timestamp,
                "last_seen":   hits[-1].timestamp,
                "highest_sev": max((h.severity for h in hits), key=lambda s: SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else 99),
                "sample_rules": sorted({h.rule for h in hits})[:5],
            })
        chains[comp] = chain
    return chains


def build_stats(events: list[Event], alerts: list[Alert]) -> dict:
    severity_counts = Counter(e.severity for e in events)
    category_counts = Counter(e.category for e in events)
    eid_counts      = Counter(e.event_id for e in events)
    log_counts      = Counter(e.source_log for e in events)
    sev_alerts      = Counter(a.severity for a in alerts)
    rule_top        = aggregate_top_rules(alerts)
    failed_logons   = aggregate_failures(events)

    return {
        "generated_at":  datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_events":  len(events),
        "total_alerts":  len(alerts),
        "events_by_severity": dict(severity_counts),
        "events_by_category": dict(category_counts),
        "events_by_log":      dict(log_counts),
        "alerts_by_severity": dict(sev_alerts),
        "top_event_ids":      eid_counts.most_common(15),
        "top_alert_rules":    rule_top,
        "top_failed_logon_targets": failed_logons,
        "mitre_techniques":   map_to_mitre(events),
        "compromise_scores":  compute_compromise_scores(events),
        "iocs":               extract_iocs(events),
        "attack_chains":      build_attack_chains(events),
    }


# ============================================================================
# SORTIES
# ============================================================================

def write_timeline(path: Path, timeline: list[dict[str, str]]) -> None:
    fieldnames = ["timestamp", "severity", "category", "event_id", "rule",
                  "source_log", "computer", "user_id", "message"]
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(timeline)


def write_alerts(path: Path, alerts: list[Alert]) -> None:
    fieldnames = ["timestamp", "severity", "category", "event_id", "rule",
                  "source_log", "computer", "user", "target", "details", "recommendation"]
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for a in alerts:
            w.writerow(asdict(a))


def write_stats(path: Path, stats: dict) -> None:
    # Convertit les tuples (event_id, count) en dict pour JSON
    payload = dict(stats)
    payload["top_event_ids"] = [{"event_id": eid, "count": n} for eid, n in stats["top_event_ids"]]
    payload["top_alert_rules"] = [{"rule": r, "count": n} for r, n in stats["top_alert_rules"]]
    with path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def write_report(path: Path, events: list[Event], alerts: list[Alert], stats: dict) -> None:
    if not events:
        path.write_text("# Rapport SOC - Mini-SOC\n\nAucun evenement a analyser.\n", encoding="utf-8")
        return

    first_ts = min(e.timestamp for e in events if e.timestamp) or "-"
    last_ts  = max(e.timestamp for e in events if e.timestamp) or "-"

    lines: list[str] = []
    lines.append("# Rapport SOC synthetique - Mini-SOC")
    lines.append("")
    lines.append(f"- **Genere le** : {stats['generated_at']}")
    lines.append(f"- **Periode analysee** : {first_ts} -> {last_ts}")
    lines.append(f"- **Source** : {len(stats['events_by_log'])} journal/journaux Windows")
    lines.append(f"- **Total evenements** : {stats['total_events']}")
    lines.append(f"- **Total alertes** : {stats['total_alerts']}")
    lines.append("")

    # ----- Synthese executive -----
    lines.append("## 1. Synthese executive")
    lines.append("")
    crit = stats["alerts_by_severity"].get("CRITICAL", 0)
    high = stats["alerts_by_severity"].get("HIGH", 0)
    med  = stats["alerts_by_severity"].get("MEDIUM", 0)
    low  = stats["alerts_by_severity"].get("LOW", 0)

    if crit > 0:
        verdict = "**CRITIQUE** - une action immediate est requise."
    elif high > 0:
        verdict = "**ELEVE** - plusieurs incidents importants detectes."
    elif med > 0:
        verdict = "**MODERE** - activite a surveiller."
    else:
        verdict = "**FAIBLE** - aucune activite suspecte notable."

    lines.append(f"- Niveau de risque global : {verdict}")
    lines.append(f"- Alertes CRITIQUES : **{crit}**")
    lines.append(f"- Alertes ELEVEES   : **{high}**")
    lines.append(f"- Alertes MOYENNES  : **{med}**")
    lines.append(f"- Alertes FAIBLES   : **{low}**")
    lines.append("")

    # ----- Repartition par gravite -----
    lines.append("## 2. Repartition des evenements par gravite")
    lines.append("")
    lines.append("| Gravite   | Evenements | Alertes |")
    lines.append("|-----------|-----------:|--------:|")
    for sev in SEVERITY_ORDER:
        ev_n  = stats["events_by_severity"].get(sev, 0)
        al_n  = stats["alerts_by_severity"].get(sev, 0)
        lines.append(f"| {sev:<9} | {ev_n:>10} | {al_n:>7} |")
    lines.append("")

    # ----- Repartition par journal -----
    lines.append("## 3. Repartition par journal")
    lines.append("")
    lines.append("| Journal        | Evenements |")
    lines.append("|----------------|-----------:|")
    for log, n in sorted(stats["events_by_log"].items(), key=lambda x: -x[1]):
        lines.append(f"| {log:<14} | {n:>10} |")
    lines.append("")

    # ----- Top Event IDs -----
    lines.append("## 4. Top 15 Event IDs observes")
    lines.append("")
    lines.append("| Event ID | Occurrences | Description SOC |")
    lines.append("|---------:|------------:|-----------------|")
    for eid, n in stats["top_event_ids"]:
        rule = EVENT_RULES.get(eid)
        desc = rule[1] if rule else "-"
        lines.append(f"| {eid:>8} | {n:>11} | {desc} |")
    lines.append("")

    # ----- Top regles d'alerte -----
    lines.append("## 5. Principales regles d'alerte declenchees")
    lines.append("")
    if stats["top_alert_rules"]:
        lines.append("| Regle                          | Occurrences |")
        lines.append("|--------------------------------|------------:|")
        for rule, n in stats["top_alert_rules"]:
            lines.append(f"| {rule:<30} | {n:>11} |")
    else:
        lines.append("_Aucune alerte declenchee._")
    lines.append("")

    # ----- Echecs de connexion -----
    lines.append("## 6. Top 10 des cibles d'echecs de connexion (4625)")
    lines.append("")
    if stats["top_failed_logon_targets"]:
        lines.append("| Compte cible        | Echecs |")
        lines.append("|---------------------|-------:|")
        for target, n in stats["top_failed_logon_targets"].items():
            lines.append(f"| {target:<19} | {n:>6} |")
    else:
        lines.append("_Aucun echec de connexion detecte._")
    lines.append("")

    # ----- Alertes prioritaires -----
    lines.append("## 7. Alertes prioritaires (CRITICAL + HIGH)")
    lines.append("")
    priority = [a for a in alerts if a.severity in ("CRITICAL", "HIGH")]
    if priority:
        lines.append("| Date/heure        | Sev   | Event | Regle                       | Ordinateur       | Utilisateur |")
        lines.append("|-------------------|-------|------:|-----------------------------|------------------|-------------|")
        for a in priority[:30]:
            ts = a.timestamp or "-"
            lines.append(
                f"| {ts:<17} | {a.severity:<5} | {a.event_id:>5} | {a.rule[:27]:<27} | "
                f"{a.computer[:16]:<16} | {a.user[:11]:<11} |"
            )
        if len(priority) > 30:
            lines.append("")
            lines.append(f"_... {len(priority) - 30} autres alertes prioritaires (voir `output/alerts.csv`)._")
    else:
        lines.append("_Aucune alerte critique ou elevee._")
    lines.append("")

    # ----- Recommandations -----
    lines.append("## 7b. Kill chain - chaine d'attaque par machine")
    lines.append("")
    chains = stats.get("attack_chains", {}) or {}
    scores = stats.get("compromise_scores", {}) or {}
    if chains:
        # Tableau de scores
        lines.append("**Score de compromission par machine (0-100)**")
        lines.append("")
        lines.append("| Ordinateur | Score | Niveau | Phases touchees | Periode |")
        lines.append("|------------|------:|--------|-----------------|---------|")
        for comp, chain in sorted(chains.items(), key=lambda x: -scores.get(x[0], {}).get("score", 0)):
            s = scores.get(comp, {})
            score  = s.get("score", 0)
            level  = s.get("level", "CLEAN")
            phases = s.get("phases", [])
            first  = s.get("first_alert") or "-"
            last   = s.get("last_alert")  or "-"
            lines.append(f"| {comp} | **{score}** | {level} | {len(phases)} ({', '.join(phases[:4])}{'...' if len(phases)>4 else ''}) | {first} -> {last} |")
        lines.append("")

        # Chaine detaillee par machine
        for comp, chain in chains.items():
            if not chain:
                continue
            lines.append(f"### Ordinateur : `{comp}`")
            lines.append("")
            lines.append("| Phase | Periode | Evenements | Severite max | Exemples de regles |")
            lines.append("|-------|---------|-----------:|--------------|--------------------|")
            for step in chain:
                rules = ", ".join(step["sample_rules"][:3])
                lines.append(
                    f"| {step['phase']} | {step['first_seen']} -> {step['last_seen']} | "
                    f"{step['event_count']} | {step['highest_sev']} | {rules} |"
                )
            lines.append("")
    else:
        lines.append("_Aucune chaine d'attaque detectee._")
        lines.append("")

    # ----- Mapping MITRE ATT&CK -----
    lines.append("## 7c. Mapping MITRE ATT&CK")
    lines.append("")
    mitre = stats.get("mitre_techniques", []) or []
    if mitre:
        lines.append("| Technique | Tactic | Nom | Occurrences |")
        lines.append("|-----------|--------|-----|------------:|")
        for m in mitre[:20]:
            lines.append(f"| {m['technique']} | {m['tactic']} | {m['name']} | {m['count']} |")
    else:
        lines.append("_Aucune technique MITRE detectee._")
    lines.append("")

    # ----- IOCs extraits -----
    lines.append("## 7d. IOCs extraits")
    lines.append("")
    iocs = stats.get("iocs", {}) or {}
    if iocs:
        for category, label in [
            ("ips", "Adresses IP"),
            ("urls", "URLs"),
            ("domains", "Domaines"),
            ("hashes", "Hashes"),
            ("file_paths", "Chemins de fichiers"),
            ("service_names", "Noms de services"),
            ("usernames", "Noms d'utilisateur"),
            ("threats", "Noms de menaces Defender"),
            ("emails", "Adresses email"),
        ]:
            items = iocs.get(category, [])
            if not items:
                continue
            lines.append(f"**{label}** ({len(items)})")
            lines.append("")
            for it in items[:15]:
                lines.append(f"- `{it}`")
            if len(items) > 15:
                lines.append(f"- _... {len(items) - 15} autres_")
            lines.append("")
    else:
        lines.append("_Aucun IOC extrait._")
        lines.append("")

    lines.append("## 8. Recommandations")
    lines.append("")
    if crit > 0:
        lines.append("- **Isoler immediatement** les machines concernees par les alertes CRITIQUES "
                     "(journal d'audit efface - 1102, detection Defender - 1116, Defender desactive - 5001).")
    if high > 0:
        lines.append("- **Investiguer en priorite** les alertes HIGH (creation de compte, suppression, "
                     "verrouillage en serie, service installe, scriptblock PS suspect).")
    lines.append("- **Verifier les echecs de connexion en serie** (Event 4625) : possibilite de brute force.")
    lines.append("- **Activer la journalisation PowerShell avancee** (ScriptBlockLogging 4104, "
                     "ModuleLogging 4103) si ce n'est pas deja fait via GPO.")
    lines.append("- **Centraliser** tous ces journaux vers un SIEM (Wazuh, Splunk, ELK) pour correlation.")
    lines.append("- **Revoir la politique de mots de passe** et la politique de verrouillage de compte.")
    lines.append("- **Planifier un audit** des comptes a privileges et des services installs.")
    lines.append("")

    # ----- Artefacts -----
    lines.append("## 9. Artefacts produits")
    lines.append("")
    lines.append("| Fichier                  | Description |")
    lines.append("|--------------------------|-------------|")
    lines.append("| `output/timeline.csv`    | Timeline complete de tous les evenements |")
    lines.append("| `output/alerts.csv`      | Liste detaillee de toutes les alertes SOC |")
    lines.append("| `output/stats.json`      | Statistiques structurees (JSON) |")
    lines.append("| `output/rapport_soc.md`  | Le present rapport |")
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("_Rapport genere automatiquement par `soc_analyzer.py`._")

    path.write_text("\n".join(lines), encoding="utf-8")


# ============================================================================
# POINT D'ENTREE
# ============================================================================

def main() -> int:
    print("=" * 70)
    print("  MINI-SOC  -  ANALYSE PYTHON DES LOGS WINDOWS")
    print("=" * 70)
    print(f"  Dossier logs  : {LOGS_DIR}")
    print(f"  Dossier sortie: {OUT_DIR}")
    print()

    if not LOGS_DIR.exists():
        print(f"[ERREUR] Dossier introuvable : {LOGS_DIR}")
        return 1

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Chargement
    print("[*] Lecture des CSV...")
    events = load_events(LOGS_DIR)
    print(f"    -> {len(events)} evenements charges")

    if not events:
        print("[!] Aucun evenement trouve. Verifiez que les CSV ne sont pas vides.")
        return 0

    # 2. Classification + detection
    print("[*] Classification par gravite et detection des evenements SOC...")
    alerts = build_alerts(events)
    print(f"    -> {len(alerts)} alertes generees")

    # 3. Timeline
    print("[*] Construction de la timeline...")
    timeline = build_timeline(events)
    write_timeline(TIMELINE, timeline)
    print(f"    -> {TIMELINE.relative_to(BASE_DIR)}")

    # 4. Alertes
    print("[*] Ecriture des alertes...")
    write_alerts(ALERTS, alerts)
    print(f"    -> {ALERTS.relative_to(BASE_DIR)}")

    # 5. Stats
    print("[*] Calcul des statistiques...")
    stats = build_stats(events, alerts)
    write_stats(STATS_JSON, stats)
    print(f"    -> {STATS_JSON.relative_to(BASE_DIR)}")

    # 6. Rapport
    print("[*] Generation du rapport SOC...")
    write_report(REPORT, events, alerts, stats)
    print(f"    -> {REPORT.relative_to(BASE_DIR)}")

    # 7. Resume console
    print()
    print("=" * 70)
    print("  RESUME")
    print("=" * 70)
    print(f"  Evenements analyses : {len(events)}")
    print(f"  Alertes generees    : {len(alerts)}")
    print(f"  CRITIQUES : {stats['alerts_by_severity'].get('CRITICAL', 0)} | "
          f"ELEVEES : {stats['alerts_by_severity'].get('HIGH', 0)} | "
          f"MOYENNES : {stats['alerts_by_severity'].get('MEDIUM', 0)} | "
          f"FAIBLES : {stats['alerts_by_severity'].get('LOW', 0)}")
    print()
    if stats["top_alert_rules"]:
        print("  Top 5 regles :")
        for rule, n in stats["top_alert_rules"][:5]:
            print(f"    - {rule} : {n}")
    print()
    print("[OK] Analyse terminee. Consultez output/rapport_soc.md")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
