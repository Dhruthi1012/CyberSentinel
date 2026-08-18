from app.models import db, SecurityEvent


class EventStorage:
    """
    Saves normalized security events into the database.
    """

    def save_event(self, event):
        security_event = SecurityEvent(
            timestamp=event["timestamp"],
            source=event["source"],
            event_type=event["event_type"],
            username=event["username"],
            source_ip=event["source_ip"],
            destination=event["destination"],
            status=event["status"],
            severity=event["severity"],
            raw_message=event["raw_message"]
        )

        db.session.add(security_event)
        db.session.commit()

        return security_event

    def save_events(self, events):
        saved_events = []

        for event in events:
            saved_event = self.save_event(event)
            saved_events.append(saved_event)

        return saved_events