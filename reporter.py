from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.units import cm
from datetime import datetime


def generate_report(summary: dict, filename="network_report.pdf"):
    doc = SimpleDocTemplate(filename, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    story = []

    # Title
    title_style = ParagraphStyle("title", fontSize=18, fontName="Helvetica-Bold",
                                  spaceAfter=6, textColor=colors.HexColor("#185FA5"))
    story.append(Paragraph("Network Traffic Analysis Report", title_style))
    story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                            styles["Normal"]))
    story.append(Spacer(1, 0.5*cm))

    # Summary section
    story.append(Paragraph("Summary", styles["Heading2"]))
    summary_data = [
        ["Metric", "Value"],
        ["Total Packets Captured", str(summary["total_packets"])],
        ["Capture Duration", f"{summary['duration_seconds']} seconds"],
        ["TCP Retransmissions", str(summary["retransmissions"])],
        ["Alerts Triggered", str(len(summary["alerts"]))],
    ]
    t = Table(summary_data, colWidths=[8*cm, 8*cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#185FA5")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.HexColor("#F5F5F5"), colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CCCCCC")),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)
    story.append(Spacer(1, 0.4*cm))

    # Protocol breakdown
    story.append(Paragraph("Protocol Breakdown", styles["Heading2"]))
    proto_data = [["Protocol", "Packet Count"]]
    for proto, count in summary["protocol_breakdown"].items():
        proto_data.append([proto, str(count)])
    if len(proto_data) > 1:
        pt = Table(proto_data, colWidths=[8*cm, 8*cm])
        pt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F6E56")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.HexColor("#F5F5F5"), colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CCCCCC")),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(pt)
    story.append(Spacer(1, 0.4*cm))

    # Top IPs
    story.append(Paragraph("Top Talkers (IPs by traffic volume)", styles["Heading2"]))
    ip_data = [["IP Address", "Packets Sent"]]
    for ip, count in summary["top_ips"]:
        ip_data.append([ip, str(count)])
    if len(ip_data) > 1:
        it = Table(ip_data, colWidths=[8*cm, 8*cm])
        it.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#854F0B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.HexColor("#F5F5F5"), colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CCCCCC")),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(it)
    story.append(Spacer(1, 0.4*cm))

    # Alerts
    story.append(Paragraph("Alerts & Anomalies", styles["Heading2"]))
    if summary["alerts"]:
        for alert in summary["alerts"]:
            story.append(Paragraph(f"• {alert}",
                ParagraphStyle("alert", fontSize=10,
                               textColor=colors.HexColor("#993C1D"), spaceAfter=4)))
    else:
        story.append(Paragraph("No anomalies detected during this capture.",
                                styles["Normal"]))
    story.append(Spacer(1, 0.4*cm))

    # Packet log
    story.append(Paragraph("Packet Log (first 50 packets)", styles["Heading2"]))
    log_data = [["Time", "Source IP", "Dest IP", "Protocol", "Size"]]
    for entry in summary["packet_log"]:
        log_data.append([
            entry["time"], entry["src"], entry["dst"],
            entry["protocol"], f"{entry['size']} B"
        ])
    if len(log_data) > 1:
        lt = Table(log_data, colWidths=[2.5*cm, 4*cm, 4*cm, 2.5*cm, 3*cm])
        lt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#534AB7")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.HexColor("#F5F5F5"), colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CCCCCC")),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(lt)

    doc.build(story)
    print(f"\n[+] Report saved as: {filename}")