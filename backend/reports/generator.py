"""Investigation report assembly (JSON) and PDF export (reportlab)."""
from __future__ import annotations

from typing import Any

from backend import db


def build_report(investigation_id: str) -> dict[str, Any] | None:
    inv = db.get("investigations", investigation_id)
    if not inv:
        return None
    target = db.get("targets", inv["target_id"])
    findings = db.query("SELECT * FROM findings WHERE investigation_id=? ORDER BY confidence DESC",
                        (investigation_id,))
    exchanges = db.query("SELECT id,method,url,status,elapsed_ms,note,created_at FROM http_exchanges "
                         "WHERE investigation_id=? ORDER BY created_at", (investigation_id,))
    return {
        "investigation": {k: inv[k] for k in ("id", "skill", "mode", "status", "progress",
                                              "requests_used", "created_at", "finished_at", "error")},
        "target": None if not target else {k: target[k] for k in
                  ("id", "name", "base_url", "environment", "allowed_hosts",
                   "active_testing_authorized", "authorization_note")},
        "summary": inv.get("summary"),
        "llm_analysis": inv.get("llm_analysis"),
        "findings": findings,
        "rag_reports": inv.get("rag_results"),
        "ml_predictions": inv.get("ml_predictions"),
        "scanner_results": inv.get("scanner_results"),
        "http_exchanges_count": len(exchanges),
        "http_exchanges": exchanges,
        "steps": inv.get("steps"),
        "disclaimer": "Results are evidence-based observations from authorized testing. 'Confirmed' "
                      "findings rest on strong, reproducible technical evidence; 'potential' findings "
                      "require manual verification. Similar public reports and ML/LLM outputs are "
                      "supporting context, not proof.",
    }


def to_pdf(investigation_id: str, out_path: str) -> str | None:
    rep = build_report(investigation_id)
    if not rep:
        return None
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle("small", parent=styles["Normal"], fontSize=8, leading=10))
    story = []
    inv, tgt = rep["investigation"], rep["target"] or {}
    story.append(Paragraph("VulnHunter AI — Investigation Report", styles["Title"]))
    story.append(Paragraph(f"Skill: <b>{inv['skill'].upper()}</b> &nbsp; Mode: {inv['mode']} &nbsp; "
                           f"Status: {inv['status']}", styles["Normal"]))
    story.append(Paragraph(f"Target: {tgt.get('base_url','?')} ({tgt.get('environment','?')})",
                           styles["Normal"]))
    story.append(Paragraph(f"Requests used: {inv.get('requests_used')} &nbsp; "
                           f"Finished: {inv.get('finished_at')}", styles["small"]))
    story.append(Spacer(1, 6 * mm))

    s = rep.get("summary") or {}
    story.append(Paragraph(f"<b>Summary:</b> {s.get('confirmed',0)} confirmed, "
                           f"{s.get('potential',0)} potential, "
                           f"{s.get('endpoints_tested_clean',0)} clean checks.", styles["Normal"]))
    story.append(Spacer(1, 4 * mm))

    if rep["findings"]:
        data = [["Status", "Category", "Endpoint", "Param", "Conf."]]
        for f in rep["findings"]:
            data.append([f["status"], f["category"].upper(),
                         Paragraph(f["endpoint"], styles["small"]), f.get("parameter") or "-",
                         f"{f['confidence']:.2f}"])
        t = Table(data, colWidths=[22*mm, 20*mm, 85*mm, 22*mm, 14*mm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(t)
        story.append(Spacer(1, 5 * mm))

    for f in rep["findings"]:
        story.append(Paragraph(f"<b>{f['title']}</b> — {f['endpoint']} "
                               f"(param: {f.get('parameter') or '-'})", styles["Normal"]))
        story.append(Paragraph(f"Status: {f['status']} | Severity: {f['severity']} | "
                               f"Confidence: {f['confidence']:.2f} | Sources: {', '.join(f['sources'])}",
                               styles["small"]))
        for e in f["evidence"][:6]:
            story.append(Paragraph(f"• [{e.get('strength')}] {e.get('kind')}: {e.get('detail','')}",
                                   styles["small"]))
        story.append(Paragraph(f"<i>Risk:</i> {f['risk']}", styles["small"]))
        story.append(Paragraph(f"<i>Remediation:</i> {f['remediation']}", styles["small"]))
        if f.get("related_reports"):
            refs = "; ".join(f"{r['title']} ({r['url']})" for r in f["related_reports"][:3])
            story.append(Paragraph(f"<i>Related public reports:</i> {refs}", styles["small"]))
        story.append(Spacer(1, 3 * mm))

    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(rep["disclaimer"], styles["small"]))
    SimpleDocTemplate(out_path, pagesize=A4, title="VulnHunter AI Report").build(story)
    return out_path
