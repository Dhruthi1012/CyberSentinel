from app import create_app
from app.models import db, SecurityEvent, Alert, Incident


app = create_app()


with app.app_context():

    print("=" * 60)
    print("CYBERSENTINEL SIEM TEST DATA CLEANUP")
    print("=" * 60)

    incidents_deleted = Incident.query.delete(
        synchronize_session=False
    )

    alerts_deleted = Alert.query.delete(
        synchronize_session=False
    )

    events_deleted = SecurityEvent.query.delete(
        synchronize_session=False
    )

    db.session.commit()

    print()
    print(f"Incidents deleted: {incidents_deleted}")
    print(f"Alerts deleted: {alerts_deleted}")
    print(f"Security events deleted: {events_deleted}")

    print()
    print("SIEM test data cleanup complete.")
    print("=" * 60)