#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Mini-SOC - Dashboard Streamlit (theme Terminal/Hacker).

Lit les artefacts produits par soc_analyzer.py et les affiche dans
une interface style terminal retro (fond noir, monospace, accents
vert/ambre, bordures ASCII).

Lancement :
    streamlit run dashboard.py

Auteur     : Etudiant Ingenierie - Securites Reseaux
Cours      : Python/PowerShell pour la Securite 2025-26
Enseignant : Dr. Salah Gontara
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st


# ============================================================================
# CONFIGURATION
# ============================================================================

BASE_DIR   = Path(__file__).resolve().parent
OUTPUT_DIR = BASE_DIR / "output"

TIMELINE_CSV = OUTPUT_DIR / "timeline.csv"
ALERTS_CSV   = OUTPUT_DIR / "alerts.csv"
STATS_JSON   = OUTPUT_DIR / "stats.json"

# Palette terminal
TERM_BG     = "#0a0e0a"     # fond presque noir, legerement vert
TERM_PANEL  = "#0f1410"     # panneaux
TERM_BORDER = "#1f3a1f"     # bordures subtiles
TERM_GREEN  = "#33ff33"     # vert fluo principal
TERM_DIM    = "#1f9c1f"     # vert secondaire
TERM_AMBER  = "#ffb000"     # ambre pour les alertes
TERM_RED    = "#ff3333"     # rouge pour CRITICAL
TERM_CYAN   = "#33d6ff"     # cyan pour info
TERM_GREY   = "#6a6a6a"     # gris pour elements secondaires
TERM_TEXT   = "#c8e6c8"     # texte principal (vert pale)

SEVERITY_COLORS = {
    "CRITICAL": TERM_RED,
    "HIGH":     "#ff8c33",
    "MEDIUM":   TERM_AMBER,
    "LOW":      TERM_CYAN,
    "INFO":     TERM_GREY,
}
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

CATEGORY_COLORS = {
    "Security":   TERM_RED,
    "PowerShell": "#b266ff",
    "System":     TERM_CYAN,
    "Defender":   "#33ff99",
    "Unknown":    TERM_GREY,
}


# ============================================================================
# CHARGEMENT
# ============================================================================

@st.cache_data
def load_timeline() -> pd.DataFrame:
    if not TIMELINE_CSV.exists():
        return pd.DataFrame()
    df = pd.read_csv(TIMELINE_CSV, encoding="utf-8")
    if df.empty:
        return df
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp").reset_index(drop=True)
    df["hour"] = df["timestamp"].dt.floor("h")
    return df


@st.cache_data
def load_alerts() -> pd.DataFrame:
    if not ALERTS_CSV.exists():
        return pd.DataFrame()
    df = pd.read_csv(ALERTS_CSV, encoding="utf-8")
    if df.empty:
        return df
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"]).reset_index(drop=True)
    return df


@st.cache_data
def load_stats() -> dict:
    import json
    if not STATS_JSON.exists():
        return {}
    with STATS_JSON.open("r", encoding="utf-8") as f:
        return json.load(f)


# ============================================================================
# STYLES
# ============================================================================

st.set_page_config(
    page_title="mini-soc :: terminal",
    page_icon=":computer:",
    layout="wide",
    initial_sidebar_state="expanded",
)

# CSS terminal complet
TERMINAL_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&display=swap');

/* === FOND GLOBAL === */
html, body, .stApp, [class*="css"] {
    font-family: 'JetBrains Mono', 'Fira Code', 'Courier New', monospace !important;
    background-color: #0a0e0a !important;
    color: #c8e6c8 !important;
}

/* === CONTAINER PRINCIPAL === */
.main .block-container {
    padding-top: 1rem;
    padding-bottom: 2rem;
    max-width: 100%;
}

/* === CACHES STREAMLIT === */
#MainMenu, header[data-testid="stHeader"], footer, .viewerBadge_link__qRIco {
    visibility: hidden !important;
    display: none !important;
}
.stDeployButton { display: none !important; }

/* === SCROLLBAR === */
::-webkit-scrollbar { width: 8px; height: 8px; }
::-webkit-scrollbar-track { background: #0a0e0a; }
::-webkit-scrollbar-thumb { background: #1f3a1f; border-radius: 4px; }
::-webkit-scrollbar-thumb:hover { background: #33ff33; }

/* === SIDEBAR === */
[data-testid="stSidebar"] {
    background-color: #050805 !important;
    border-right: 1px solid #1f3a1f !important;
}
[data-testid="stSidebar"] * {
    color: #c8e6c8 !important;
}

/* === TITRES === */
h1, h2, h3, h4, h5, h6 {
    font-family: 'JetBrains Mono', monospace !important;
    color: #33ff33 !important;
    font-weight: 700 !important;
    letter-spacing: 0.05em;
}
h1 { text-shadow: 0 0 8px rgba(51, 255, 51, 0.4); }

/* === METRIQUES (st.metric) === */
[data-testid="stMetric"] {
    background-color: #0f1410;
    border: 1px solid #1f3a1f;
    padding: 12px 16px;
    border-radius: 0;
    box-shadow: 0 0 0 1px #0a0e0a, 0 0 10px rgba(51, 255, 51, 0.05) inset;
}
[data-testid="stMetricValue"] {
    color: #33ff33 !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 1.8rem !important;
    font-weight: 700 !important;
    text-shadow: 0 0 6px rgba(51, 255, 51, 0.5);
}
[data-testid="stMetricLabel"] {
    color: #6a6a6a !important;
    font-size: 0.75rem !important;
    text-transform: uppercase;
    letter-spacing: 0.1em;
}

/* === BOUTONS === */
.stButton > button, .stDownloadButton > button {
    background-color: #0f1410 !important;
    color: #33ff33 !important;
    border: 1px solid #33ff33 !important;
    border-radius: 0 !important;
    font-family: 'JetBrains Mono', monospace !important;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    font-size: 0.8rem !important;
    padding: 0.4rem 1rem !important;
    transition: all 0.15s ease;
}
.stButton > button:hover, .stDownloadButton > button:hover {
    background-color: #1a2a1a !important;
    box-shadow: 0 0 12px rgba(51, 255, 51, 0.4) !important;
}

/* === INPUTS / SELECTS === */
.stTextInput input, .stMultiSelect div[data-baseweb="select"] > div,
.stDateInput input, .stSlider [data-baseweb="slider"] {
    background-color: #0f1410 !important;
    color: #c8e6c8 !important;
    border: 1px solid #1f3a1f !important;
    border-radius: 0 !important;
    font-family: 'JetBrains Mono', monospace !important;
}

/* === DATAFRAME / TABLE === */
[data-testid="stDataFrame"] {
    border: 1px solid #1f3a1f;
    background-color: #0f1410;
}
[data-testid="stDataFrame"] * {
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.8rem !important;
}

/* === EXPANDER === */
.streamlit-expanderHeader, [data-testid="stExpander"] details summary {
    background-color: #0f1410 !important;
    color: #33ff33 !important;
    border: 1px solid #1f3a1f !important;
    border-radius: 0 !important;
    font-family: 'JetBrains Mono', monospace !important;
}

/* === CAPTIONS / TEXT === */
.stCaption, .stMarkdown p, .stMarkdown li {
    color: #c8e6c8 !important;
    font-family: 'JetBrains Mono', monospace !important;
}

/* === DIVIDER === */
hr {
    border-color: #1f3a1f !important;
}

/* === BLINKING CURSOR === */
.cursor-blink::after {
    content: "▌";
    color: #33ff33;
    animation: blink 1s steps(2) infinite;
    margin-left: 4px;
}
@keyframes blink {
    0%, 50%   { opacity: 1; }
    50.01%, 100% { opacity: 0; }
}

/* === ASCII BOX === */
.term-box {
    border: 1px solid #33ff33;
    background-color: #0f1410;
    padding: 16px;
    margin: 8px 0;
    box-shadow: 0 0 10px rgba(51, 255, 51, 0.1);
    font-family: 'JetBrains Mono', monospace;
    white-space: pre;
    overflow-x: auto;
}

/* === PROMPT === */
.prompt { color: #33ff33; }
.prompt-user { color: #ffb000; }
.prompt-path { color: #33d6ff; }

/* === SEVERITY BADGES === */
.sev-CRITICAL { color: #ff3333; font-weight: 700; }
.sev-HIGH     { color: #ff8c33; font-weight: 700; }
.sev-MEDIUM   { color: #ffb000; font-weight: 700; }
.sev-LOW      { color: #33d6ff; font-weight: 700; }
.sev-INFO     { color: #6a6a6a; font-weight: 700; }
</style>
"""

st.markdown(TERMINAL_CSS, unsafe_allow_html=True)


# ============================================================================
# COMPOSANTS HTML
# ============================================================================

def ascii_header() -> str:
    """Banniere ASCII art."""
    return """
<pre style="color:#33ff33; font-family:'JetBrains Mono',monospace; line-height:1.1; text-shadow:0 0 8px rgba(51,255,51,0.3); font-size:0.9rem;">
███╗   ███╗██╗███╗   ██╗██╗    ███████╗ ██████╗  ██████╗
████╗ ████║██║████╗  ██║██║    ██╔════╝██╔═══██╗██╔════╝
██╔████╔██║██║██╔██╗ ██║██║    ███████╗██║   ██║██║
██║╚██╔╝██║██║██║╚██╗██║██║    ╚════██║██║   ██║██║
██║ ╚═╝ ██║██║██║ ╚████║██║    ███████║╚██████╔╝╚██████╗
╚═╝     ╚═╝╚═╝╚═╝  ╚═══╝╚═╝    ╚══════╝ ╚═════╝  ╚═════╝
</pre>
"""


def terminal_box(title: str, content: str, color: str = TERM_GREEN) -> str:
    """Boite terminal avec titre."""
    return f"""
<div class="term-box" style="border-color:{color};">
<span style="color:{color};">┌─[ <b>{title}</b> ]</span>
{content}
<span style="color:{color};">└─[ <span class="cursor-blink"></span></span>
</div>
"""


def prompt_line(cmd: str, output: str = "") -> str:
    """Ligne de terminal : prompt + commande + sortie."""
    return f"""
<div style="font-family:'JetBrains Mono',monospace; line-height:1.5; margin:2px 0;">
<span class="prompt">root@mini-soc</span>:<span class="prompt-path">/var/log/soc</span><span class="prompt">$</span> <span class="prompt-user">{cmd}</span>
{output}
</div>
"""


def metric_ascii(label: str, value: int, color: str = TERM_GREEN) -> str:
    """KPI en ASCII art."""
    bar = "█" * min(20, max(1, value // 10 if value > 50 else (5 if value > 0 else 0)))
    return f"""
<pre style="color:{color}; font-family:'JetBrains Mono',monospace; background:#0f1410; border:1px solid #1f3a1f; padding:8px; margin:4px 0; line-height:1.3;">
<b>{label.upper()}</b>
  value : <span style="color:{color}; text-shadow:0 0 6px {color};">{value:>5}</span>
  graph : <span style="color:{color};">{bar}</span>
</pre>
"""


def verdict_ascii(crit: int, high: int, med: int) -> str:
    """Verdict de risque en ASCII."""
    if crit > 0:
        return f"""
<pre style="color:{TERM_RED}; font-family:'JetBrains Mono',monospace; font-weight:700; text-shadow:0 0 6px {TERM_RED};">
  ╔══════════════════════════════════════════╗
  ║  STATUS : ██████ CRITICAL  ({crit} events)  ║
  ║  ACTION : IMMEDIATE ISOLATION REQUIRED   ║
  ╚══════════════════════════════════════════╝
</pre>
"""
    if high > 0:
        return f"""
<pre style="color:#ff8c33; font-family:'JetBrains Mono',monospace; font-weight:700; text-shadow:0 0 6px #ff8c33;">
  ┌──────────────────────────────────────────┐
  │  STATUS : [███████] HIGH  ({high} events)  │
  │  ACTION : PRIORITY INVESTIGATION         │
  └──────────────────────────────────────────┘
</pre>
"""
    if med > 0:
        return f"""
<pre style="color:{TERM_AMBER}; font-family:'JetBrains Mono',monospace; font-weight:700;">
  ┌─[ MODERATE :: {med} medium events ]──
</pre>
"""
    return f"""
<pre style="color:{TERM_GREEN}; font-family:'JetBrains Mono',monospace; font-weight:700;">
  └─[ LOW :: no suspicious activity ]──
</pre>
"""


def section_header(text: str, color: str = TERM_GREEN) -> str:
    """Header de section style terminal."""
    bar = "─" * (60 - len(text) - 4)
    return f"""
<pre style="color:{color}; font-family:'JetBrains Mono',monospace; line-height:1.2;">
<span style="color:{color};">┌──[ </span><b>{text}</b><span style="color:{color};"> ]{bar[:50]}</span>
</pre>
"""


# ============================================================================
# CHARGEMENT DES DONNEES
# ============================================================================

timeline = load_timeline()
alerts   = load_alerts()
stats    = load_stats()

if timeline.empty and alerts.empty:
    st.markdown(
        terminal_box(
            "ERROR :: no artifacts found",
            f"<span style='color:{TERM_RED};'>[!] No data in output/. Run: python3 soc_analyzer.py</span>",
            TERM_RED,
        ),
        unsafe_allow_html=True,
    )
    st.stop()


# ============================================================================
# HEADER ASCII
# ============================================================================

st.markdown(ascii_header(), unsafe_allow_html=True)
st.markdown(
    f"""
<div style="font-family:'JetBrains Mono',monospace; color:{TERM_GREY}; font-size:0.85rem; margin-top:-8px;">
<span class="prompt">root@mini-soc</span>:<span class="prompt-path">/var/log/soc</span><span class="prompt">$</span> <span class="prompt-user">./soc_analyzer --dashboard</span>
<br/>
<span style="color:{TERM_GREEN};">[*] Connected to <b>mini-soc</b> :: Windows Security Operations Center</span>
<span style="color:{TERM_DIM};">[*] Loading artifacts from output/ ...</span>
<span style="color:{TERM_DIM};">[*] Generated at {stats.get('generated_at', '-')}</span>
</div>
""",
    unsafe_allow_html=True,
)

st.markdown(
    section_header("SIDEBAR :: filters & exports"),
    unsafe_allow_html=True,
)


# ============================================================================
# SIDEBAR
# ============================================================================

with st.sidebar:
    st.markdown(
        f"""
<pre style="color:{TERM_GREEN}; font-family:'JetBrains Mono',monospace; font-size:0.85rem; line-height:1.3;">
┌─[ root@mini-soc ]─[ filters ]
│
│  Available commands :
│    --severity  [multi]
│    --category  [multi]
│    --log       [multi]
│    --computer  [multi]
│    --range     [slider]
│
└──╼ $
</pre>
""",
        unsafe_allow_html=True,
    )

    if not timeline.empty:
        sev_available = [s for s in SEVERITY_ORDER if s in timeline["severity"].unique()]
        sev_selected = st.multiselect("$ severity", sev_available, default=sev_available)

        cat_available = sorted(timeline["category"].unique().tolist())
        cat_selected = st.multiselect("$ category", cat_available, default=cat_available)

        log_available = sorted(timeline["source_log"].unique().tolist())
        log_selected = st.multiselect("$ log source", log_available, default=log_available)

        comp_available = sorted(timeline["computer"].unique().tolist())
        comp_selected = st.multiselect("$ computer", comp_available, default=comp_available)

        min_ts = timeline["timestamp"].min().to_pydatetime()
        max_ts = timeline["timestamp"].max().to_pydatetime()
        date_range = st.slider(
            "$ time range",
            min_value=min_ts,
            max_value=max_ts,
            value=(min_ts, max_ts),
            format="YYYY-MM-DD HH:mm",
        )

        t_filt = timeline[
            timeline["severity"].isin(sev_selected)
            & timeline["category"].isin(cat_selected)
            & timeline["source_log"].isin(log_selected)
            & timeline["computer"].isin(comp_selected)
            & (timeline["timestamp"] >= pd.Timestamp(date_range[0]))
            & (timeline["timestamp"] <= pd.Timestamp(date_range[1]))
        ]
    else:
        t_filt = timeline
        sev_selected = SEVERITY_ORDER

    if not alerts.empty and not timeline.empty:
        a_filt = alerts[
            alerts["timestamp"].between(pd.Timestamp(date_range[0]), pd.Timestamp(date_range[1]))
            & alerts["severity"].isin(sev_selected)
            & alerts["category"].isin(cat_selected)
            & alerts["source_log"].isin(log_selected)
            & alerts["computer"].isin(comp_selected)
        ]
    else:
        a_filt = alerts

    st.markdown("---")
    st.markdown(
        f"<pre style='color:{TERM_GREEN}; font-family:monospace;'>$ export --csv</pre>",
        unsafe_allow_html=True,
    )
    st.download_button(
        "TIMELINE.CSV",
        data=t_filt.to_csv(index=False).encode("utf-8"),
        file_name=f"timeline_{datetime.now():%Y%m%d_%H%M%S}.csv",
        mime="text/csv",
        use_container_width=True,
    )
    st.download_button(
        "ALERTS.CSV",
        data=a_filt.to_csv(index=False).encode("utf-8"),
        file_name=f"alerts_{datetime.now():%Y%m%d_%H%M%S}.csv",
        mime="text/csv",
        use_container_width=True,
    )


# ============================================================================
# LIGNE 1 :: KPI ASCII
# ============================================================================

def count_sev(df: pd.DataFrame, sev: str) -> int:
    if df.empty or "severity" not in df.columns:
        return 0
    return int((df["severity"] == sev).sum())


crit = count_sev(t_filt, "CRITICAL")
high = count_sev(t_filt, "HIGH")
med  = count_sev(t_filt, "MEDIUM")
low  = count_sev(t_filt, "LOW")

st.markdown(
    section_header("KPI :: event counters"),
    unsafe_allow_html=True,
)

c1, c2, c3, c4, c5, c6 = st.columns(6)
with c1:
    st.markdown(metric_ascii("events", len(t_filt), TERM_GREEN), unsafe_allow_html=True)
with c2:
    st.markdown(metric_ascii("critical", crit, TERM_RED), unsafe_allow_html=True)
with c3:
    st.markdown(metric_ascii("high", high, "#ff8c33"), unsafe_allow_html=True)
with c4:
    st.markdown(metric_ascii("medium", med, TERM_AMBER), unsafe_allow_html=True)
with c5:
    st.markdown(metric_ascii("low", low, TERM_CYAN), unsafe_allow_html=True)
with c6:
    st.markdown(metric_ascii("alerts", len(a_filt), TERM_AMBER), unsafe_allow_html=True)

# Verdict
st.markdown(verdict_ascii(crit, high, med), unsafe_allow_html=True)


# ============================================================================
# LIGNE 2 :: TIMELINE
# ============================================================================

st.markdown(
    section_header("TIMELINE :: events over time"),
    unsafe_allow_html=True,
)

if not t_filt.empty:
    timeline_hourly = (
        t_filt.groupby(["hour", "severity"])
        .size()
        .reset_index(name="count")
    )

    fig_timeline = px.area(
        timeline_hourly,
        x="hour",
        y="count",
        color="severity",
        color_discrete_map=SEVERITY_COLORS,
        category_orders={"severity": SEVERITY_ORDER},
        labels={"hour": "datetime", "count": "events", "severity": "sev"},
    )
    fig_timeline.update_layout(
        height=340,
        paper_bgcolor=TERM_BG,
        plot_bgcolor=TERM_PANEL,
        font=dict(family="JetBrains Mono, Courier New, monospace", color=TERM_TEXT, size=11),
        margin=dict(l=20, r=20, t=20, b=20),
        legend=dict(
            orientation="h", yanchor="bottom", y=1.02,
            xanchor="right", x=1,
            bgcolor="rgba(0,0,0,0)",
            font=dict(color=TERM_GREEN),
        ),
        hoverlabel=dict(bgcolor=TERM_PANEL, bordercolor=TERM_GREEN, font=dict(family="JetBrains Mono, monospace")),
        xaxis=dict(
            gridcolor=TERM_BORDER, zerolinecolor=TERM_BORDER,
            linecolor=TERM_BORDER, tickfont=dict(color=TERM_DIM),
        ),
        yaxis=dict(
            gridcolor=TERM_BORDER, zerolinecolor=TERM_BORDER,
            linecolor=TERM_BORDER, tickfont=dict(color=TERM_DIM),
        ),
    )
    st.plotly_chart(fig_timeline, use_container_width=True)
else:
    st.markdown(
        terminal_box("WARN", f"<span style='color:{TERM_AMBER};'>no data for current selection</span>", TERM_AMBER),
        unsafe_allow_html=True,
    )


# ============================================================================
# LIGNE 3 :: REPARTITIONS
# ============================================================================

st.markdown(
    section_header("DISTRIBUTION :: category & severity"),
    unsafe_allow_html=True,
)

col_left, col_right = st.columns(2)

with col_left:
    st.markdown(
        f"<pre style='color:{TERM_GREEN}; font-family:monospace;'>$ cat data/timeline.csv | group by category</pre>",
        unsafe_allow_html=True,
    )
    if not t_filt.empty:
        cat_counts = t_filt["category"].value_counts().reset_index()
        cat_counts.columns = ["category", "count"]
        fig_cat = px.pie(
            cat_counts, names="category", values="count",
            color="category", color_discrete_map=CATEGORY_COLORS, hole=0.5,
        )
        fig_cat.update_traces(
            textposition="inside", textinfo="percent+label",
            textfont=dict(family="JetBrains Mono, monospace", color=TERM_BG, size=12),
        )
        fig_cat.update_layout(
            height=320, paper_bgcolor=TERM_BG, plot_bgcolor=TERM_BG,
            font=dict(family="JetBrains Mono, monospace", color=TERM_GREEN),
            margin=dict(l=10, r=10, t=10, b=10),
            legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color=TERM_TEXT)),
        )
        st.plotly_chart(fig_cat, use_container_width=True)

with col_right:
    st.markdown(
        f"<pre style='color:{TERM_GREEN}; font-family:monospace;'>$ cat data/timeline.csv | group by severity</pre>",
        unsafe_allow_html=True,
    )
    if not t_filt.empty:
        sev_counts = (
            t_filt["severity"]
            .value_counts()
            .reindex([s for s in SEVERITY_ORDER if s in t_filt["severity"].unique()])
            .reset_index()
        )
        sev_counts.columns = ["severity", "count"]
        fig_sev = px.pie(
            sev_counts, names="severity", values="count",
            color="severity", color_discrete_map=SEVERITY_COLORS, hole=0.5,
        )
        fig_sev.update_traces(
            textposition="inside", textinfo="percent+label",
            textfont=dict(family="JetBrains Mono, monospace", color=TERM_BG, size=12),
        )
        fig_sev.update_layout(
            height=320, paper_bgcolor=TERM_BG, plot_bgcolor=TERM_BG,
            font=dict(family="JetBrains Mono, monospace", color=TERM_GREEN),
            margin=dict(l=10, r=10, t=10, b=10),
            legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color=TERM_TEXT)),
        )
        st.plotly_chart(fig_sev, use_container_width=True)


# ============================================================================
# LIGNE 4 :: TOP EVENT IDS / REGLES
# ============================================================================

st.markdown(
    section_header("TOP RULES :: event_ids & alerts"),
    unsafe_allow_html=True,
)

col_l, col_r = st.columns(2)

with col_l:
    st.markdown(
        f"<pre style='color:{TERM_GREEN}; font-family:monospace;'>$ cat data/timeline.csv | sort | uniq -c | sort -rn | head -15</pre>",
        unsafe_allow_html=True,
    )
    if not t_filt.empty:
        eid_df = (
            t_filt.groupby(["event_id", "severity"])
            .size()
            .reset_index(name="count")
            .sort_values("count", ascending=True)
            .tail(15)
        )
        eid_df["label"] = eid_df["event_id"].astype(str)
        fig_eid = px.bar(
            eid_df, x="count", y="label", color="severity",
            orientation="h", color_discrete_map=SEVERITY_COLORS,
            category_orders={"severity": SEVERITY_ORDER},
        )
        fig_eid.update_layout(
            height=380, paper_bgcolor=TERM_BG, plot_bgcolor=TERM_PANEL,
            font=dict(family="JetBrains Mono, monospace", color=TERM_TEXT, size=10),
            margin=dict(l=10, r=10, t=10, b=10),
            xaxis=dict(gridcolor=TERM_BORDER, zerolinecolor=TERM_BORDER, tickfont=dict(color=TERM_DIM)),
            yaxis=dict(gridcolor=TERM_BORDER, tickfont=dict(color=TERM_GREEN)),
            legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color=TERM_GREEN)),
            showlegend=True,
        )
        st.plotly_chart(fig_eid, use_container_width=True)

with col_r:
    st.markdown(
        f"<pre style='color:{TERM_GREEN}; font-family:monospace;'>$ cat data/alerts.csv | awk -F, '{{print $5}}' | sort | uniq -c | sort -rn | head -15</pre>",
        unsafe_allow_html=True,
    )
    if not a_filt.empty:
        rule_df = a_filt["rule"].value_counts().head(15).reset_index()
        rule_df.columns = ["rule", "count"]
        fig_rule = px.bar(
            rule_df, x="count", y="rule", orientation="h",
            color="count", color_continuous_scale=[[0, TERM_DIM], [1, TERM_AMBER]],
        )
        fig_rule.update_layout(
            height=380, paper_bgcolor=TERM_BG, plot_bgcolor=TERM_PANEL,
            font=dict(family="JetBrains Mono, monospace", color=TERM_TEXT, size=10),
            margin=dict(l=10, r=10, t=10, b=10),
            xaxis=dict(gridcolor=TERM_BORDER, zerolinecolor=TERM_BORDER, tickfont=dict(color=TERM_DIM)),
            yaxis=dict(gridcolor=TERM_BORDER, tickfont=dict(color=TERM_GREEN), autorange="reversed"),
            coloraxis_showscale=False,
        )
        st.plotly_chart(fig_rule, use_container_width=True)
    else:
        st.markdown(
            terminal_box("INFO", f"<span style='color:{TERM_GREY};'>no alerts for current selection</span>", TERM_GREY),
            unsafe_allow_html=True,
        )


# ============================================================================
# LIGNE 5 :: CIBLES 4625
# ============================================================================

failed_targets = stats.get("top_failed_logon_targets", {}) or {}
if failed_targets:
    st.markdown(
        section_header("BRUTE FORCE :: top 4625 targets"),
        unsafe_allow_html=True,
    )
    fail_df = pd.DataFrame(
        [{"target": k, "failures": v} for k, v in failed_targets.items()]
    )
    fig_fail = px.bar(
        fail_df, x="target", y="failures",
        color="failures", color_continuous_scale=[[0, TERM_AMBER], [1, TERM_RED]],
    )
    fig_fail.update_layout(
        height=300, paper_bgcolor=TERM_BG, plot_bgcolor=TERM_PANEL,
        font=dict(family="JetBrains Mono, monospace", color=TERM_TEXT, size=11),
        margin=dict(l=10, r=10, t=10, b=10),
        xaxis=dict(gridcolor=TERM_BORDER, tickfont=dict(color=TERM_GREEN)),
        yaxis=dict(gridcolor=TERM_BORDER, tickfont=dict(color=TERM_DIM)),
        coloraxis_showscale=False,
    )
    st.plotly_chart(fig_fail, use_container_width=True)


# ============================================================================
# LIGNE 5b :: KILL CHAIN - SCORE DE COMPROMISSION PAR MACHINE
# ============================================================================

scores = stats.get("compromise_scores", {}) or {}
chains = stats.get("attack_chains", {}) or {}

if scores and any(s.get("score", 0) > 0 for s in scores.values()):
    st.markdown(
        section_header("KILL CHAIN :: compromise score per host"),
        unsafe_allow_html=True,
    )

    # Tableau de bord des scores
    score_df = pd.DataFrame([
        {
            "computer":   c,
            "score":      d.get("score", 0),
            "level":      d.get("level", "CLEAN"),
            "phases":     len(d.get("phases", [])),
            "first_alert": d.get("first_alert") or "-",
            "last_alert":  d.get("last_alert")  or "-",
        }
        for c, d in scores.items()
    ]).sort_values("score", ascending=True)

    LEVEL_COLORS_DASH = {
        "CRITICAL": TERM_RED,
        "HIGH":     "#ff8c33",
        "MEDIUM":   TERM_AMBER,
        "LOW":      TERM_CYAN,
        "CLEAN":    TERM_GREY,
    }
    score_df["color"] = score_df["level"].map(LEVEL_COLORS_DASH)

    fig_score = px.bar(
        score_df,
        x="score", y="computer",
        orientation="h",
        color="level",
        color_discrete_map=LEVEL_COLORS_DASH,
        category_orders={"level": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN"]},
        labels={"score": "score (0-100)", "computer": "host", "level": "level"},
        text="score",
    )
    fig_score.update_traces(textposition="outside", textfont=dict(family="JetBrains Mono", color=TERM_GREEN))
    fig_score.update_layout(
        height=350, paper_bgcolor=TERM_BG, plot_bgcolor=TERM_PANEL,
        font=dict(family="JetBrains Mono, monospace", color=TERM_TEXT, size=11),
        margin=dict(l=10, r=60, t=10, b=10),
        xaxis=dict(range=[0, 105], gridcolor=TERM_BORDER, tickfont=dict(color=TERM_DIM)),
        yaxis=dict(gridcolor=TERM_BORDER, tickfont=dict(color=TERM_GREEN)),
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color=TERM_GREEN), orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
    )
    st.plotly_chart(fig_score, use_container_width=True)

    # Chaine d'attaque par machine (table)
    with st.expander("$ view kill-chain progression per host", expanded=False):
        for comp, chain in chains.items():
            if not chain:
                continue
            level = scores.get(comp, {}).get("level", "CLEAN")
            color = LEVEL_COLORS_DASH.get(level, TERM_GREEN)
            st.markdown(
                f"<pre style='color:{color}; font-family:monospace; font-weight:700;'>"
                f"[{level}] {comp}</pre>",
                unsafe_allow_html=True,
            )
            chain_df = pd.DataFrame([
                {
                    "phase":       s["phase"],
                    "first_seen":  s["first_seen"],
                    "last_seen":   s["last_seen"],
                    "events":      s["event_count"],
                    "max_sev":     s["highest_sev"],
                    "rules":       ", ".join(s["sample_rules"][:3]),
                }
                for s in chain
            ])
            st.dataframe(
                chain_df, use_container_width=True, hide_index=True,
                column_config={
                    "phase":       st.column_config.TextColumn("Phase"),
                    "first_seen":  st.column_config.TextColumn("First seen"),
                    "last_seen":   st.column_config.TextColumn("Last seen"),
                    "events":      st.column_config.NumberColumn("Events"),
                    "max_sev":     st.column_config.TextColumn("Max sev"),
                    "rules":       st.column_config.TextColumn("Sample rules"),
                },
            )


# ============================================================================
# LIGNE 5c :: MITRE ATT&CK
# ============================================================================

mitre = stats.get("mitre_techniques", []) or []
if mitre:
    st.markdown(
        section_header(f"MITRE ATT&CK :: {len(mitre)} techniques triggered"),
        unsafe_allow_html=True,
    )

    mitre_df = pd.DataFrame(mitre).sort_values("count", ascending=True).tail(20)
    fig_mitre = px.bar(
        mitre_df,
        x="count", y="technique",
        orientation="h",
        color="tactic",
        labels={"count": "events", "technique": "technique", "tactic": "tactic"},
        hover_data=["name"],
    )
    fig_mitre.update_layout(
        height=400, paper_bgcolor=TERM_BG, plot_bgcolor=TERM_PANEL,
        font=dict(family="JetBrains Mono, monospace", color=TERM_TEXT, size=10),
        margin=dict(l=10, r=10, t=10, b=10),
        xaxis=dict(gridcolor=TERM_BORDER, tickfont=dict(color=TERM_DIM)),
        yaxis=dict(gridcolor=TERM_BORDER, tickfont=dict(color=TERM_GREEN)),
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color=TERM_GREEN), orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
    )
    st.plotly_chart(fig_mitre, use_container_width=True)


# ============================================================================
# LIGNE 5d :: IOCs EXTRACTED
# ============================================================================

iocs = stats.get("iocs", {}) or {}
if iocs:
    st.markdown(
        section_header(f"IOCS :: {sum(len(v) for v in iocs.values())} indicators extracted"),
        unsafe_allow_html=True,
    )

    cols = st.columns(min(3, len(iocs)))
    IOC_LABELS = {
        "ips":           "IPs (public)",
        "urls":          "URLs",
        "domains":       "Domains",
        "hashes":        "Hashes",
        "file_paths":    "File paths",
        "service_names": "Service names",
        "usernames":     "Usernames",
        "threats":       "Threats",
        "emails":        "Emails",
    }
    for i, (k, items) in enumerate(iocs.items()):
        with cols[i % len(cols)]:
            label = IOC_LABELS.get(k, k)
            st.markdown(
                f"<pre style='color:{TERM_AMBER}; font-family:monospace;'>"
                f"$ {label}  ({len(items)})</pre>",
                unsafe_allow_html=True,
            )
            items_html = "\n".join(f"<code style='color:{TERM_GREEN};'>{x}</code>" for x in items[:20])
            if len(items) > 20:
                items_html += f"\n<code style='color:{TERM_DIM};'>... +{len(items)-20} more</code>"
            st.markdown(
                f"<div style='background:#0f1410; border:1px solid {TERM_BORDER}; "
                f"padding:8px; max-height:200px; overflow-y:auto; font-family:monospace; "
                f"font-size:0.78rem; line-height:1.4;'>{items_html}</div>",
                unsafe_allow_html=True,
            )


# ============================================================================
# LIGNE 6 :: TABLEAU D'ALERTES
# ============================================================================

st.markdown(
    section_header(f"ALERTS :: {len(a_filt)} entries"),
    unsafe_allow_html=True,
)

if not a_filt.empty:
    q = st.text_input(
        "$ grep --search",
        placeholder="ex: service, mimikatz, 7045, computer name...",
    )

    if q.strip():
        mask = (
            a_filt["rule"].astype(str).str.contains(q, case=False, na=False)
            | a_filt["computer"].astype(str).str.contains(q, case=False, na=False)
            | a_filt["user"].astype(str).str.contains(q, case=False, na=False)
            | a_filt["target"].astype(str).str.contains(q, case=False, na=False)
            | a_filt["details"].astype(str).str.contains(q, case=False, na=False)
        )
        a_view = a_filt[mask]
    else:
        a_view = a_filt

    a_view = a_view.copy()
    a_view["sev_rank"] = a_view["severity"].map({s: i for i, s in enumerate(SEVERITY_ORDER)})
    a_view = a_view.sort_values(["sev_rank", "timestamp"]).drop(columns=["sev_rank"])

    def color_severity(val: str) -> str:
        c = SEVERITY_COLORS.get(val, TERM_GREY)
        return f"background-color: {c}; color: #0a0e0a; font-weight: 700"

    styled = a_view.style.map(color_severity, subset=["severity"])
    st.dataframe(
        styled,
        use_container_width=True,
        height=480,
        column_config={
            "timestamp": st.column_config.DatetimeColumn("datetime", format="YYYY-MM-DD HH:mm:ss"),
            "severity": st.column_config.TextColumn("sev"),
            "category": st.column_config.TextColumn("category"),
            "event_id": st.column_config.NumberColumn("eid"),
            "rule": st.column_config.TextColumn("rule"),
            "source_log": st.column_config.TextColumn("log"),
            "computer": st.column_config.TextColumn("computer"),
            "user": st.column_config.TextColumn("user"),
            "target": st.column_config.TextColumn("target"),
            "details": st.column_config.TextColumn("details", width="medium"),
            "recommendation": st.column_config.TextColumn("recommendation", width="medium"),
        },
        hide_index=True,
    )

    st.markdown(
        f"<pre style='color:{TERM_DIM}; font-family:monospace;'>$ echo \"{len(a_view)} of {len(a_filt)} alerts displayed\"</pre>",
        unsafe_allow_html=True,
    )
else:
    st.markdown(
        terminal_box("OK", f"<span style='color:{TERM_GREEN};'>no alerts for current selection</span>", TERM_GREEN),
        unsafe_allow_html=True,
    )


# ============================================================================
# PIED DE PAGE
# ============================================================================

st.markdown(
    f"""
<pre style="color:{TERM_DIM}; font-family:'JetBrains Mono',monospace; line-height:1.3; margin-top:30px;">
═══════════════════════════════════════════════════════════════════
  mini-soc dashboard v1.0   ::   
═══════════════════════════════════════════════════════════════════
root@mini-soc:/var/log/soc$<span class="cursor-blink"></span></span>
</pre>
""",
    unsafe_allow_html=True,
)

