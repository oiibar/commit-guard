from sqlalchemy import func, select
from sqlalchemy.orm import Session,selectinload

from models import Alert, Analysis, Feedback

ALERT_FIELDS = ("alert_id", "rule_id", "file", "start_line", "end_line", "severity",
                "message", "language", "cwe", "label", "confidence")


def save_analysis(db:Session, result):
    analysis = Analysis(
        repo=result["repo"],
        sha=result["sha"],
        message=result["message"] or "",
        risk_level=result["risk_level"],
        model_version=result["model_version"],
        threshold=result["threshold"],
        semgrep_errors=result["semgrep_errors"],
        timings=result["timings"],
        files=result["files"],
        alerts=[Alert(**{key: a.get(key) for key in ALERT_FIELDS}) for a in result["alerts"]],
    )
    db.add(analysis)
    db.commit()
    return analysis


def alert_dict(alert: Alert):
    data = {key: getattr(alert, key) for key in ALERT_FIELDS}
    data["id"] = alert.id
    data["feedback"] = alert.feedback.verdict if alert.feedback else None
    return data


def analysis_dict(analysis: Analysis):
    return {
        "analysis_id": analysis.id,
        "repo": analysis.repo,
        "sha": analysis.sha,
        "message": analysis.message,
        "risk_level": analysis.risk_level,
        "model_version": analysis.model_version,
        "threshold": analysis.threshold,
        "alerts": [alert_dict(a) for a in analysis.alerts],
        "semgrep_errors": analysis.semgrep_errors,
        "timings": analysis.timings,
        "files": analysis.files,
        "created_at": analysis.created_at.isoformat(),
    }


def get_analysis(db: Session, analysis_id):
    query = (select(Analysis).where(Analysis.id == analysis_id)
             .options(selectinload(Analysis.alerts).selectinload(Alert.feedback)))
    return db.scalars(query).first()


def list_analyses(db: Session, limit=20, offset=0, repo=None):
    tp = func.count(Alert.id).filter(Alert.label == "TP")
    query = (select(Analysis, func.count(Alert.id), tp)
             .outerjoin(Alert, Alert.analysis_id == Analysis.id)
             .group_by(Analysis.id)
             .order_by(Analysis.created_at.desc(), Analysis.id.desc())
             .limit(limit).offset(offset))
    if repo:
        query = query.where(Analysis.repo == repo)
    return [
        {
            "analysis_id": a.id,
            "repo": a.repo,
            "sha": a.sha,
            "title": a.message.splitlines()[0] if a.message else "",
            "risk_level": a.risk_level,
            "alerts": total,
            "tp_alerts": kept,
            "model_version": a.model_version,
            "created_at": a.created_at.isoformat(),
        }
        for a, total, kept in db.execute(query).all()
    ]


def set_feedback(db: Session, alert_id, verdict):
    alert = db.get(Alert, alert_id)
    if alert is None:
        return None
    if alert.feedback is None:
        alert.feedback = Feedback(verdict=verdict)
    else:
        alert.feedback.verdict = verdict
    db.commit()
    return alert


def delete_feedback(db: Session, alert_id):
    feedback = db.scalars(select(Feedback).where(Feedback.alert_id == alert_id)).first()
    if feedback is None:
        return False
    db.delete(feedback)
    db.commit()
    return True
    