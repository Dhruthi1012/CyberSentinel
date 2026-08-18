from app.models import db, Incident


class IncidentActionService:

    VALID_STATUSES = {
        "open",
        "investigating",
        "contained",
        "resolved"
    }

    def get_incident(self, incident_id):

        incident = Incident.query.get(
            incident_id
        )

        if not incident:
            raise ValueError(
                "Incident not found"
            )

        return incident

    def update_status(
        self,
        incident_id,
        status
    ):

        if status not in self.VALID_STATUSES:

            raise ValueError(
                "Invalid incident status"
            )

        incident = self.get_incident(
            incident_id
        )

        incident.status = status

        db.session.commit()

        return incident

    def assign_analyst(
        self,
        incident_id,
        user_id
    ):

        incident = self.get_incident(
            incident_id
        )

        incident.assigned_to = user_id

        db.session.commit()

        return incident

    def investigate(
        self,
        incident_id
    ):

        return self.update_status(
            incident_id,
            "investigating"
        )

    def contain(
        self,
        incident_id
    ):

        return self.update_status(
            incident_id,
            "contained"
        )

    def resolve(
        self,
        incident_id
    ):

        return self.update_status(
            incident_id,
            "resolved"
        )

    def reopen(
        self,
        incident_id
    ):

        return self.update_status(
            incident_id,
            "open"
        )

    def get_recommended_actions(
        self,
        incident
    ):

        actions = []

        if incident.severity == "CRITICAL":

            actions.extend([
                "Immediately investigate the linked alerts.",
                "Review the affected user accounts.",
                "Review authentication and security logs.",
                "Investigate the source IP addresses.",
                "Contain the incident if malicious activity is confirmed."
            ])

        elif incident.severity == "HIGH":

            actions.extend([
                "Investigate the linked alerts.",
                "Review the affected user account.",
                "Check recent authentication activity.",
                "Review the source IP address.",
                "Contain the incident if suspicious activity continues."
            ])

        else:

            actions.extend([
                "Review the incident details.",
                "Validate the associated security events.",
                "Check the affected account or source.",
                "Review relevant logs.",
                "Escalate if additional suspicious activity is found."
            ])

        return actions