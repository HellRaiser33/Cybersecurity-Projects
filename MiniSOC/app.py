
import sys
import html
import ipaddress
from pathlib import Path
from datetime import datetime

import gradio as gr
import pandas as pd
import plotly.express as px

ROOT = Path("/content/MiniSOC")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from soc.collectors.log_collector import collect_log_file
from soc.collectors.network_collector import check_port
from soc.detection.threat_engine import run_detection_engine
from soc.alerts.alert_manager import AlertManager
from soc.storage.event_store import EventStore

alert_manager = AlertManager()
event_store = EventStore()

REPORT_DIR = ROOT / "reports"
REPORT_DIR.mkdir(parents=True, exist_ok=True)

ALERT_COLUMNS = [
    "alert_type", "source_ip", "severity",
    "attempts", "destination_port", "description"
]

EVENT_COLUMNS = [
    "timestamp", "source_ip", "event_type", "username", "port"
]

CSS = """
/* Main application layout */
html, body, #root {
    width: 100% !important;
    min-height: 100% !important;
    margin: 0 !important;
    padding: 0 !important;
    background: #080F1C !important;
}

.gradio-container {
    width: 100% !important;
    max-width: none !important;
    min-height: 100vh !important;
    margin: 0 auto !important;
    padding: 24px clamp(16px, 3vw, 48px) !important;
    box-sizing: border-box !important;
    background: #080F1C !important;
}

/* Remove unnecessary width restrictions */
.gradio-container .wrap,
.gradio-container .contain {
    max-width: none !important;
}

/* Header */
.main-header {
    width: 100%;
    box-sizing: border-box;
    background: linear-gradient(120deg, #10243C, #0B1728 60%, #102C3D);
    border: 1px solid #1E4058;
    border-radius: 18px;
    padding: clamp(24px, 3vw, 42px);
    margin-bottom: 24px;
}

.eyebrow {
    color: #22D3EE;
    letter-spacing: 3px;
    font-size: 13px;
    font-weight: 800;
}

.main-title {
    color: #F8FAFC;
    font-size: clamp(27px, 3vw, 42px);
    font-weight: 800;
    margin: 12px 0;
    line-height: 1.25;
}

.main-subtitle {
    color: #A9BDD0;
    font-size: clamp(14px, 1.2vw, 17px);
    line-height: 1.6;
}

.status-pill {
    display: inline-block;
    background: #123D35;
    color: #4ADE80;
    border: 1px solid #237A5A;
    border-radius: 30px;
    padding: 8px 16px;
    font-size: 13px;
    font-weight: 700;
}

/* Dashboard metric cards */
.metric-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 18px;
    width: 100%;
    margin: 18px 0 28px;
}

.metric-card {
    min-height: 125px;
    box-sizing: border-box;
    background: linear-gradient(145deg, #14263B, #101B2B);
    border: 1px solid #263E57;
    border-radius: 15px;
    padding: 22px;
}

.metric-label {
    color: #9DB2C8;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 1px;
    text-transform: uppercase;
}

.metric-value {
    color: #F8FAFC;
    font-size: clamp(28px, 2.5vw, 38px);
    font-weight: 800;
    margin-top: 12px;
}

.metric-note {
    color: #8DA5BB;
    font-size: 12px;
    margin-top: 7px;
}

/* Section headings */
.section-heading {
    color: #E2E8F0;
    font-size: clamp(18px, 1.5vw, 22px);
    font-weight: 750;
    margin: 22px 0 16px;
}

/* Reports */
.report-panel {
    width: 100%;
    box-sizing: border-box;
    background: #101D2D;
    border: 1px solid #29445E;
    border-radius: 15px;
    padding: clamp(20px, 2.5vw, 32px);
    color: #DCE8F3;
    font-size: 15px;
    line-height: 1.7;
}

.report-panel h2 {
    color: #67E8F9;
    font-size: 25px;
    margin-top: 0;
}

.report-panel h3 {
    color: #E2E8F0;
    font-size: 18px;
}

.report-panel p {
    color: #B6C7D8;
}

.report-meta {
    color: #829BB3;
    font-size: 12px;
}

/* Incident cards */
.incident {
    background: #172235;
    border: 1px solid #334A63;
    border-left: 5px solid #F87171;
    border-radius: 10px;
    padding: 18px;
    margin: 12px 0;
}

.incident.medium {
    border-left-color: #FBBF24;
}

.incident.low {
    border-left-color: #38BDF8;
}

.incident strong {
    color: #F8FAFC;
}

.incident p {
    color: #B6C7D8;
    margin-bottom: 0;
}

.small-note {
    color: #91A7BD;
    font-size: 13px;
}

/* Tables and charts */
.gradio-container .table-wrap {
    width: 100% !important;
}

.gradio-container .plot-container,
.gradio-container .gradio-plot {
    width: 100% !important;
    min-height: 350px;
}

.gradio-container button {
    min-height: 44px;
    font-weight: 650;
}

/* Responsive layout for smaller laptops */
@media (max-width: 1100px) {
    .metric-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .main-title {
        font-size: 29px;
    }
}

@media (max-width: 650px) {
    .gradio-container {
        padding: 12px !important;
    }

    .metric-grid {
        grid-template-columns: 1fr;
        gap: 12px;
    }

    .main-header {
        padding: 20px;
    }

    .main-title {
        font-size: 25px;
    }
}
"""


def dataframe(records, columns):
    return pd.DataFrame(records, columns=columns)


def metric_card(label, value, note, accent="#22D3EE"):
    return f"""
    <div class="metric-card" style="border-top:3px solid {accent}">
      <div class="metric-label">{html.escape(str(label))}</div>
      <div class="metric-value">{html.escape(str(value))}</div>
      <div class="metric-note">{html.escape(str(note))}</div>
    </div>
    """


def metrics_html(total_events, total_alerts, critical, unique_ips):
    cards = [
        metric_card("Events analyzed", total_events, "Processed security records", "#22D3EE"),
        metric_card("Total incidents", total_alerts, "Recorded security alerts", "#FBBF24"),
        metric_card("Critical alerts", critical, "Priority investigation required", "#F87171"),
        metric_card("Unique source IPs", unique_ips, "Distinct observed addresses", "#A78BFA")
    ]

    return '<div class="metric-grid">' + "".join(cards) + "</div>"


def chart_or_empty(data, x, title, color=None):
    if not data:
        fig = px.bar(title=title)
        fig.add_annotation(
            text="No data available yet",
            x=0.5, y=0.5, xref="paper", yref="paper",
            showarrow=False, font=dict(color="#94A3B8", size=14)
        )
    else:
        frame = pd.DataFrame(data)
        fig = px.bar(
            frame,
            x=x,
            y="count",
            color=color if color else x,
            title=title,
            template="plotly_dark",
            text="count"
        )
        fig.update_traces(textposition="outside")

    fig.update_layout(
        paper_bgcolor="#101D2D",
        plot_bgcolor="#101D2D",
        font_color="#DCE8F3",
        title_font_color="#67E8F9",
        margin=dict(l=25, r=25, t=55, b=35),
        showlegend=False
    )
    return fig


def get_overview():
    alerts = alert_manager.load_alerts()
    events = event_store.load_events()
    summary = alert_manager.get_alert_summary()

    critical = summary.get("CRITICAL", 0)
    unique_ips = len({e.get("source_ip") for e in events if e.get("source_ip")})

    cards = metrics_html(
        len(events), len(alerts), critical, unique_ips
    )

    event_counts = {}
    for event in events:
        kind = event.get("event_type", "UNKNOWN")
        event_counts[kind] = event_counts.get(kind, 0) + 1

    severity_counts = {
        level: summary.get(level, 0)
        for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    }

    event_data = [
        {"event_type": key, "count": value}
        for key, value in event_counts.items()
    ]

    severity_data = [
        {"severity": key, "count": value}
        for key, value in severity_counts.items()
    ]

    event_chart = chart_or_empty(
        event_data, "event_type", "Security Event Distribution"
    )
    severity_chart = chart_or_empty(
        severity_data, "severity", "Incident Severity Breakdown"
    )

    recent = list(reversed(alerts[-10:]))
    return cards, event_chart, severity_chart, dataframe(recent, ALERT_COLUMNS)


def build_report(result, alerts):
    timestamp = datetime.now().strftime("%d %b %Y, %H:%M:%S")

    severity_counts = {
        level: sum(1 for a in alerts if a.get("severity") == level)
        for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    }

    incident_html = ""

    for alert in alerts:
        severity = alert.get("severity", "LOW").lower()
        incident_html += f"""
        <div class="incident {html.escape(severity)}">
          <strong>{html.escape(alert.get("alert_type", "SECURITY ALERT"))}</strong>
          &nbsp; | &nbsp; {html.escape(alert.get("severity", "LOW"))}
          <p>{html.escape(alert.get("description", ""))}</p>
          <p>Source IP: {html.escape(str(alert.get("source_ip", "Unknown")))}</p>
        </div>
        """

    if not incident_html:
        incident_html = "<p>No suspicious activity was detected in this file.</p>"

    return f"""
    <div class="report-panel">
      <div class="report-meta">MINI SOC / SECURITY ANALYSIS REPORT</div>
      <h2>Log Analysis Report</h2>
      <p>File: <strong>{html.escape(result["file"])}</strong></p>
      <p>Generated: {html.escape(timestamp)}</p>
      <hr>
      <h3>Processing Summary</h3>
      <p>Total records: <strong>{result["total_records"]}</strong></p>
      <p>Valid records: <strong>{result["valid_records"]}</strong></p>
      <p>Invalid records: <strong>{result["invalid_records"]}</strong></p>
      <p>Security alerts: <strong>{len(alerts)}</strong></p>
      <hr>
      <h3>Severity Breakdown</h3>
      <p>Critical: {severity_counts["CRITICAL"]} &nbsp; | &nbsp;
         High: {severity_counts["HIGH"]} &nbsp; | &nbsp;
         Medium: {severity_counts["MEDIUM"]} &nbsp; | &nbsp;
         Low: {severity_counts["LOW"]}</p>
      <hr>
      <h3>Incident Findings</h3>
      {incident_html}
      <p class="report-meta">Generated by Mini Security Operations Center</p>
    </div>
    """


def analyze_uploaded_log(file_path):
    if not file_path:
        raise gr.Error("Please upload a supported log file.")

    try:
        result = collect_log_file(file_path)
        events = result["events"]
        alerts = run_detection_engine(events)

        event_store.save_events(events)
        alert_manager.save_alerts(alerts)

        report = build_report(result, alerts)

        report_document = f"""
        <html><head><meta charset="utf-8">
        <title>Mini SOC Analysis Report</title>
        <style>
        body {{ background:#080F1C; color:#DCE8F3; font-family:Arial,sans-serif;
               max-width:900px; margin:40px auto; padding:20px; }}
        .report-panel {{ background:#101D2D; border:1px solid #29445E;
                         border-radius:14px; padding:25px; }}
        h2 {{ color:#67E8F9; }}
        .incident {{ background:#172235; border-left:5px solid #F87171;
                     padding:15px; margin:12px 0; }}
        .medium {{ border-color:#FBBF24; }}
        .low {{ border-color:#38BDF8; }}
        </style></head><body>{report}</body></html>
        """

        report_path = REPORT_DIR / (
            "SOC_Report_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".html"
        )
        report_path.write_text(report_document, encoding="utf-8")

        return (
            report,
            dataframe(events, EVENT_COLUMNS),
            dataframe(alerts, ALERT_COLUMNS),
            dataframe(result["errors"], ["line_number", "error", "content"]),
            str(report_path)
        )

    except (OSError, ValueError, TypeError) as error:
        raise gr.Error(f"Analysis failed: {error}")



def run_network_check(host, port):
    if not host or not str(host).strip():
        raise gr.Error("Please enter an IP address.")

    host = str(host).strip()

    # Strict IPv4 / IPv6 validation
    try:
        validated_ip = ipaddress.ip_address(host)
        host = str(validated_ip)
    except ValueError:
        raise gr.Error(
            "Invalid IP address. Enter a valid IPv4 or IPv6 address. "
            "Example: 192.168.1.10"
        )

    # Validate TCP port
    try:
        if port is None or int(port) != float(port):
            raise ValueError()

        port = int(port)

        if not 1 <= port <= 65535:
            raise ValueError()

    except (ValueError, TypeError, OverflowError):
        raise gr.Error(
            "Invalid TCP port. Enter a whole number between 1 and 65535."
        )

    try:
        result = check_port(host, port)

        if result["reachable"]:
            color = "#4ADE80"
            headline = "CONNECTION REACHABLE"
            explanation = "The target accepted a TCP connection."
        else:
            color = "#FBBF24"
            headline = "CONNECTION UNREACHABLE"
            explanation = "No TCP connection could be established."

        return f"""
        <div class="report-panel">
          <div style="color:{color};font-weight:800;font-size:19px">
            ● {headline}
          </div>
          <h2>Network Connectivity Report</h2>
          <p>Validated IP Address:
             <strong>{html.escape(host)}</strong></p>
          <p>TCP Port: <strong>{port}</strong></p>
          <p>Status: {html.escape(str(result["status"]))}</p>
          <p>{explanation}</p>
          <p class="report-meta">
            Checked: {html.escape(str(result["checked_at"]))}
          </p>
          <p class="small-note">
            {html.escape(str(result.get("error") or ""))}
          </p>
          <p class="small-note">
            Connectivity result only; this is not a vulnerability assessment.
          </p>
        </div>
        """

    except (OSError, ValueError, TypeError) as error:
        raise gr.Error(f"Network check failed: {error}")


def severity_summary_html(summary):
    cards = [
        metric_card("Critical", summary.get("CRITICAL", 0), "Priority incidents", "#F87171"),
        metric_card("High", summary.get("HIGH", 0), "High-priority incidents", "#FB923C"),
        metric_card("Medium", summary.get("MEDIUM", 0), "Moderate incidents", "#FBBF24"),
        metric_card("Low", summary.get("LOW", 0), "Low-priority incidents", "#38BDF8")
    ]
    return '<div class="metric-grid">' + "".join(cards) + "</div>"


def get_alert_history():
    alerts = alert_manager.load_alerts()
    summary = alert_manager.get_alert_summary()

    return (
        severity_summary_html(summary),
        dataframe(list(reversed(alerts)), ALERT_COLUMNS + ["recorded_at"])
    )


def clear_alert_history():
    alert_manager.clear_alerts()
    summary = alert_manager.get_alert_summary()

    return (
        severity_summary_html(summary),
        dataframe([], ALERT_COLUMNS)
    )


def get_event_history():
    return dataframe(event_store.load_events(), EVENT_COLUMNS)


with gr.Blocks(
    title="NEXUS | Mini SOC",
    theme=gr.themes.Soft(
        primary_hue="cyan",
        secondary_hue="blue",
        neutral_hue="slate"
    ),
    css=CSS
) as demo:

    gr.HTML("""
    <div class="main-header">
      <div class="eyebrow">NEXUS SECURITY INTELLIGENCE PLATFORM</div>
      <div class="main-title">◈ MINI SECURITY OPERATIONS CENTER</div>
      <div class="main-subtitle">
        Centralized log analysis · Threat detection · Network monitoring · Incident management
      </div>
      <br>
      <span class="status-pill">● SOC WORKSPACE READY</span>
    </div>
    """)

    with gr.Tab("◈ Command Center"):
        gr.HTML('<div class="section-heading">Security Operations Overview</div>')
        refresh = gr.Button("↻ Refresh Command Center", variant="primary")

        overview_cards = gr.HTML()
        with gr.Row():
            event_plot = gr.Plot(label="Event Distribution")
            severity_plot = gr.Plot(label="Severity Breakdown")

        gr.HTML('<div class="section-heading">Latest Security Incidents</div>')
        recent_alerts = gr.Dataframe(
            label="Incident Register",
            interactive=False,
            wrap=True
        )

        refresh.click(
            get_overview,
            outputs=[overview_cards, event_plot, severity_plot, recent_alerts]
        )

    with gr.Tab("▤ Log Intelligence"):
        gr.HTML("""
        <div class="section-heading">Log Intelligence & Threat Analysis</div>
        <p class="small-note">
        Upload supported security logs for normalization, analysis and threat detection.
        </p>
        """)

        upload = gr.File(
            label="Select security log",
            file_types=[".csv", ".json", ".jsonl", ".log", ".txt"],
            type="filepath"
        )

        analyze = gr.Button("▶ ANALYZE SECURITY LOG", variant="primary")

        report_view = gr.HTML(label="Security Analysis Report")

        with gr.Row():
            report_download = gr.File(label="Download HTML Report")

        gr.HTML('<div class="section-heading">Normalized Security Events</div>')
        events_table = gr.Dataframe(interactive=False, wrap=True)

        gr.HTML('<div class="section-heading">Detected Security Incidents</div>')
        alerts_table = gr.Dataframe(interactive=False, wrap=True)

        gr.HTML('<div class="section-heading">Parsing Exceptions</div>')
        errors_table = gr.Dataframe(interactive=False, wrap=True)

        analyze.click(
            analyze_uploaded_log,
            inputs=[upload],
            outputs=[
                report_view,
                events_table,
                alerts_table,
                errors_table,
                report_download
            ]
        )

    with gr.Tab("⌁ Network Watch"):
        gr.HTML("""
        <div class="section-heading">Network Connectivity Monitor</div>
        <p class="small-note">
        Check a specific host and TCP port that you are authorized to monitor.
        </p>
        """)

        with gr.Row():
            host = gr.Textbox(label="Host / IP Address", value="127.0.0.1")
            port = gr.Number(label="TCP Port", value=80, precision=0)

        network_button = gr.Button("⌁ CHECK CONNECTIVITY", variant="primary")
        network_output = gr.HTML()

        network_button.click(
            run_network_check,
            inputs=[host, port],
            outputs=[network_output]
        )

    with gr.Tab("⚑ Incident Center"):
        gr.HTML('<div class="section-heading">Incident Management & History</div>')

        load_alerts = gr.Button("Load Incident Register", variant="primary")
        clear_alerts = gr.Button("Clear Incident History", variant="stop")

        severity_summary = gr.HTML(label="Severity Totals")
        incident_history = gr.Dataframe(interactive=False, wrap=True)

        load_alerts.click(
            get_alert_history,
            outputs=[severity_summary, incident_history]
        )

        clear_alerts.click(
            clear_alert_history,
            outputs=[severity_summary, incident_history]
        )

    with gr.Tab("▣ Event Repository"):
        gr.HTML('<div class="section-heading">Stored Security Event Repository</div>')
        load_events = gr.Button("Load Event Records", variant="primary")
        event_history = gr.Dataframe(interactive=False, wrap=True)

        load_events.click(get_event_history, outputs=[event_history])

    gr.HTML("""
    <hr style="border-color:#263E57">
    <div style="text-align:center;color:#8198AE;padding:15px;font-size:12px">
      NEXUS MINI SOC · PYTHON SECURITY MONITORING PLATFORM
      <br>For authorized security monitoring and educational use
    </div>
    """)


if __name__ == "__main__":
    demo.launch(share=True)
