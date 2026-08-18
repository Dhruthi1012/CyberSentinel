from app import create_app
from app.models import SecurityEvent
from app.services.correlation_engine import CorrelationEngine


app = create_app()

with app.app_context():

    events = SecurityEvent.query.order_by(
        SecurityEvent.timestamp.asc()
    ).all()

    engine = CorrelationEngine()

    detections = engine.detect_suspicious_ip(
        events,
        threshold=5
    )

    print("=" * 60)
    print("CYBERSENTINEL SUSPICIOUS IP TEST")
    print("=" * 60)

    print(f"\nEvents processed: {len(events)}")
    print(f"Detections: {len(detections)}")

    for detection in detections:

        print("-" * 60)
        print(f"Rule: {detection['rule']}")
        print(f"User: {detection['username']}")
        print(f"Source IP: {detection['source_ip']}")
        print(f"Event Count: {detection['event_count']}")
        print(f"Severity: {detection['severity']}")
        print(f"Description: {detection['description']}")