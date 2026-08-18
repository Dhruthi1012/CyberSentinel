from app.models import db, Alert, DetectionRule
from app.services.risk_engine import RiskEngine


class AlertService:

    def __init__(self):
        self.risk_engine = RiskEngine()

    def get_or_create_rule(self, detection):
        rule = DetectionRule.query.filter_by(
            rule_type=detection["rule"]
        ).first()

        if not rule:
            rule = DetectionRule(
                name=detection["rule"],
                description=detection["description"],
                rule_type=detection["rule"],
                severity=detection["severity"],
                enabled=True
            )

            db.session.add(rule)
            db.session.flush()

        return rule

    def find_existing_alert(self, detection):
        return Alert.query.filter_by(
            title=detection["rule"],
            username=detection.get("username"),
            source_ip=detection.get("source_ip"),
            status="open"
        ).first()

    def create_alert(self, detection):
        assessed_detection = self.risk_engine.assess(detection)

        existing_alert = self.find_existing_alert(
            assessed_detection
        )

        if existing_alert:
            return existing_alert

        rule = self.get_or_create_rule(
            assessed_detection
        )

        alert = Alert(
            title=assessed_detection["rule"],
            description=assessed_detection["description"],
            severity=assessed_detection["severity"],
            risk_score=assessed_detection["risk_score"],
            status="open",
            source_ip=assessed_detection.get("source_ip"),
            username=assessed_detection.get("username"),
            rule_id=rule.id
        )

        db.session.add(alert)
        db.session.commit()

        return alert

    def create_alerts(self, detections):
        alerts = []

        for detection in detections:
            alert = self.create_alert(detection)

            if alert not in alerts:
                alerts.append(alert)

        return alerts