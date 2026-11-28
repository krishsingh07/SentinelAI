import csv
from io import BytesIO, StringIO
from xml.sax.saxutils import escape

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import DemoReportHistory, Scan, Target, TestCase, TestResult, User, Vulnerability
from app.security import get_current_user


router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("/history")
def report_history(
    include_demo: bool = Query(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    statement = (
        select(DemoReportHistory, Target)
        .join(Target, DemoReportHistory.target_id == Target.id)
        .order_by(DemoReportHistory.generated_at.desc())
    )
    if user.role != "admin":
        statement = statement.where(Target.owner_id == user.id)
    if not include_demo:
        statement = statement.where(DemoReportHistory.is_demo.is_(False))
    return [
        {
            "id": report.id,
            "targetId": target.id,
            "targetName": target.name,
            "reportType": report.report_type,
            "generatedAt": report.generated_at.isoformat(),
            "summary": report.summary,
            "isDemo": report.is_demo,
            "findingCount": db.scalar(
                select(func.count(Vulnerability.id)).where(
                    Vulnerability.target_id == target.id,
                    Vulnerability.is_demo == report.is_demo,
                )
            ) or 0,
        }
        for report, target in db.execute(statement)
    ]


def _target_report_data(target_id: str, user: User, db: Session, include_demo: bool = True):
    target = db.get(Target, target_id)
    if target is None or (user.role != "admin" and target.owner_id != user.id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    finding_query = select(Vulnerability).where(Vulnerability.target_id == target.id).order_by(Vulnerability.detected_at.desc())
    scan_query = select(Scan).where(Scan.target_id == target.id).order_by(Scan.started_at.desc())
    result_query = select(TestResult).where(TestResult.target_id == target.id).order_by(TestResult.executed_at)
    if not include_demo:
        finding_query = finding_query.where(Vulnerability.is_demo.is_(False))
        scan_query = scan_query.where(Scan.is_demo.is_(False))
        result_query = result_query.where(TestResult.is_demo.is_(False))
    findings = list(db.scalars(finding_query))
    scans = list(db.scalars(scan_query))
    results = list(db.scalars(result_query))
    latest_by_finding = {
        result.vulnerability_id: result
        for result in results
        if result.vulnerability_id and result.status in {"reproduced", "not_reproduced"}
    }
    retested = list(latest_by_finding.values())
    reviewed = [finding for finding in findings if finding.status in {"confirmed", "false_positive", "resolved"}]
    reproduced = sum(result.status == "reproduced" for result in retested)
    false_positives = sum(finding.status == "false_positive" for finding in reviewed)
    return target, findings, scans, results, reproduced, len(retested), false_positives, len(reviewed)


@router.get("/{target_id}/summary")
def report_summary(
    target_id: str,
    include_demo: bool = Query(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target, findings, scans, results, reproduced, retested, false_positives, reviewed = _target_report_data(target_id, user, db, include_demo)
    return {
        "target": {"id": target.id, "name": target.name, "url": target.url, "scope": target.scope_definition, "isDemo": target.is_demo},
        "latestScanAt": scans[0].completed_at.isoformat() if scans else None,
        "scanCount": len(scans),
        "findings": [
            {
                "id": item.id,
                "name": item.name,
                "category": item.category,
                "severity": item.severity,
                "status": item.status,
                "evidence": item.evidence,
                "remediation": item.remediation,
                "testCaseId": item.test_case_id,
                "detectedAt": item.detected_at.isoformat(),
                "isDemo": item.is_demo,
            }
            for item in findings
        ],
        "severityCounts": {
            severity: sum(item.severity == severity for item in findings)
            for severity in ("critical", "high", "medium", "low", "informational")
        },
        "reproducibility": {
            "numerator": reproduced,
            "denominator": retested,
            "rate": round(reproduced * 100 / retested, 1) if retested else None,
        },
        "falsePositives": {
            "numerator": false_positives,
            "denominator": reviewed,
            "rate": round(false_positives * 100 / reviewed, 1) if reviewed else None,
        },
        "testRuns": len(results),
        "baseline": {"label": "Automated scanner only", "findingCount": len(findings)},
        "proposed": {
            "label": "Scanner plus recorded retests and review",
            "findingCount": len(findings),
            "retestedFindings": retested,
            "reviewedFindings": reviewed,
        },
        "limitations": "Report reflects database records only. Seeded/demo records are not proof of a real assessment; no World Monitor assessment is implied.",
    }


@router.get("/{target_id}/findings.csv")
def export_findings_csv(
    target_id: str,
    include_demo: bool = Query(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    target, findings, *_ = _target_report_data(target_id, user, db, include_demo)
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["Finding ID", "Target", "Name", "Category", "Severity", "Status", "Test Case ID", "Evidence", "Detected At", "Remediation", "Origin"])
    for finding in findings:
        writer.writerow([
            finding.id, target.name, finding.name, finding.category, finding.severity,
            finding.status, finding.test_case_id or "", finding.evidence,
            finding.detected_at.isoformat(), finding.remediation,
            "SIMULATED DEMO" if finding.is_demo else "Observed scan",
        ])
    return Response(
        output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="sentinelai-{target.id}-findings.csv"'},
    )


@router.get("/{target_id}/test-suite.json")
def export_test_suite_json(
    target_id: str,
    include_demo: bool = Query(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    target, _, _, test_results, *_ = _target_report_data(target_id, user, db, include_demo)
    test_case_ids = {result.test_case_id for result in test_results}
    test_cases = {
        test_case.id: test_case
        for test_case in db.scalars(select(TestCase).where(TestCase.id.in_(test_case_ids)))
    }
    return [
        {
            "testCaseId": result.test_case_id,
            "targetId": target.id,
            "targetName": target.name,
            "name": test_cases[result.test_case_id].name if result.test_case_id in test_cases else result.test_case_id,
            "status": result.status,
            "steps": test_cases[result.test_case_id].steps if result.test_case_id in test_cases else [],
            "expectedResult": test_cases[result.test_case_id].expected_result if result.test_case_id in test_cases else None,
            "observedResult": result.actual_result,
            "evidence": result.evidence,
            "executedAt": result.executed_at.isoformat(),
            "isDemo": result.is_demo,
        }
        for result in test_results
    ]


@router.get("/{target_id}/test-suite.csv")
def export_test_suite_csv(
    target_id: str,
    include_demo: bool = Query(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    target, _, _, test_results, *_ = _target_report_data(target_id, user, db, include_demo)
    test_case_ids = {result.test_case_id for result in test_results}
    test_cases = {
        test_case.id: test_case
        for test_case in db.scalars(select(TestCase).where(TestCase.id.in_(test_case_ids)))
    }
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["Test Case ID", "Test Case Name", "Target", "Status", "Execution Steps", "Expected Result", "Observed Result", "Observed Evidence", "Executed At", "Origin"])
    for result in test_results:
        tc = test_cases.get(result.test_case_id)
        steps_str = "; ".join(tc.steps) if tc and tc.steps else ""
        writer.writerow([
            result.test_case_id,
            tc.name if tc else "",
            target.name,
            result.status,
            steps_str,
            tc.expected_result if tc else "",
            result.actual_result,
            result.evidence,
            result.executed_at.isoformat(),
            "SIMULATED DEMO" if result.is_demo else "Observed execution",
        ])
    return Response(
        output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="sentinelai-{target.id}-test-suite.csv"'},
    )


@router.get("/{target_id}/pdf")
def export_report_pdf(
    target_id: str,
    include_demo: bool = Query(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    target, findings, scans, test_results, reproduced, retested, false_positives, reviewed = _target_report_data(
        target_id, user, db, include_demo
    )
    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=landscape(A4), title=f"SentinelAI Assessment - {target.name}")
    styles = getSampleStyleSheet()
    test_cell_style = ParagraphStyle(
        "TestCell",
        parent=styles["BodyText"],
        fontSize=6.5,
        leading=8,
    )
    story = [
        *([Paragraph("DEMO TARGET REPORT — seeded rows are labelled; confirm each record's origin", styles["Heading2"])] if target.is_demo else []),
        Paragraph("SentinelAI Security Assessment Report", styles["Title"]),
        Paragraph(f"Target: {target.name} ({target.url})", styles["Normal"]),
        Paragraph(f"Approved scope: {target.scope_definition}", styles["Normal"]),
        Paragraph(f"Latest scan: {scans[0].completed_at.isoformat() if scans else 'No scan recorded'}", styles["Normal"]),
        Spacer(1, 12),
        Paragraph("Database findings (may include demonstration records; not proof of a live assessment)", styles["Heading2"]),
    ]
    data = [["Finding", "Origin", "Category", "Severity", "Status", "Evidence", "Remediation"]]
    data.extend([
        [
            item.name,
            "Simulated demo" if item.is_demo else "Observed scan",
            item.category,
            item.severity,
            item.status,
            item.evidence[:180],
            item.remediation[:220],
        ]
        for item in findings
    ])
    table = Table(data, repeatRows=1, colWidths=[100, 75, 80, 50, 55, 155, 170])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#eff6ff")]),
    ]))
    story.extend([
        table,
        Spacer(1, 14),
        Paragraph(
            f"Reproducibility: {reproduced}/{retested} retested findings "
            f"({(f'{reproduced * 100 / retested:.1f}%' if retested else 'N/A')}). "
            f"False positives: {false_positives}/{reviewed} reviewed findings "
            f"({(f'{false_positives * 100 / reviewed:.1f}%' if reviewed else 'N/A')}).",
            styles["Normal"],
        ),
        Paragraph(
            f"Baseline: automated scanner only ({len(findings)} recorded findings). "
            f"Proposed process: scanner plus recorded retests and review. "
            "Counts are activity summaries; they do not prove improved effectiveness.",
            styles["Normal"],
        ),
        Paragraph(
            "Method: one safe HTTP request to the exact registered URL; redirects are not followed. "
            "No exploitation, brute force, or destructive checks are performed.",
            styles["Normal"],
        ),
        Paragraph(
            "Limitations: report reflects stored database records only. No World Monitor assessment is implied.",
            styles["Normal"],
        ),
    ])
    story.extend([Spacer(1, 14), Paragraph("Executed Reproducible Test Cases", styles["Heading2"])])
    if test_results:
        test_case_ids = {result.test_case_id for result in test_results}
        test_cases = {
            test_case.id: test_case
            for test_case in db.scalars(select(TestCase).where(TestCase.id.in_(test_case_ids)))
        }

        def test_cell(value: str) -> Paragraph:
            return Paragraph(escape(value).replace("\n", "<br/>"), test_cell_style)

        test_data = [[
            test_cell("Test Case ID"),
            test_cell("Status"),
            test_cell("Steps"),
            test_cell("Expected Result"),
            test_cell("Observed Result"),
            test_cell("Observed Evidence"),
        ]]
        for result in test_results:
            test_case = test_cases.get(result.test_case_id)
            steps = "\n".join(
                f"{index}. {step}"
                for index, step in enumerate(test_case.steps if test_case else [], start=1)
            ) or "Test case definition unavailable."
            test_data.append([
                test_cell(result.test_case_id),
                test_cell(result.status),
                test_cell(steps),
                test_cell(test_case.expected_result if test_case else "Test case definition unavailable."),
                test_cell(result.actual_result),
                test_cell(result.evidence),
            ])
        test_table = Table(test_data, repeatRows=1, colWidths=[26, 24, 48, 48, 48, 52])
        test_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTSIZE", (0, 0), (-1, -1), 6.5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#eff6ff")]),
        ]))
        story.append(test_table)
    else:
        story.append(Paragraph("No executed test case records are available for this target.", styles["Normal"]))
    doc.build(story)
    return Response(
        output.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="sentinelai-{target.id}-assessment.pdf"'},
    )
