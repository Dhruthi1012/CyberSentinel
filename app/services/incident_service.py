from app.models import db, Alert, Incident


class IncidentService:

    def create_incident_from_alert(self, alert):

        if alert.incident_id:
            return Incident.query.get(alert.incident_id)

        incident = Incident(
            title=f"Security Incident: {alert.title}",
            description=alert.description,
            severity=alert.severity,
            risk_score=alert.risk_score,
            status="open"
        )

        db.session.add(incident)
        db.session.flush()

        alert.incident_id = incident.id

        db.session.commit()

        return incident

    def create_incidents_from_alerts(self, alerts):

        incidents = []

        for alert in alerts:

            if alert.severity == "CRITICAL":

                incident = self.create_incident_from_alert(
                    alert
                )

                if incident not in incidents:
                    incidents.append(incident)

        return incidents