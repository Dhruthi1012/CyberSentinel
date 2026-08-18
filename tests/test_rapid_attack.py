from app import create_app
from app.models import SecurityEvent
from app.services.correlation_engine import CorrelationEngine


app = create_app()

with app.app_context():

    events = SecurityEvent.query.order_by(
        SecurityEvent.timestamp.asc()
    ).all()

    engine = CorrelationEngine()

    detections = engine.detect_rapid_attack(
        events,
        threshold=5,
        window_seconds=60
    )

    print("=" * 60)
    print("CYBERSENTINEL RAPID ATTACK TEST")
    print("=" * 60)

    print(f"\nEvents processed: {len(events)}")
    print(f"Detections: {len(detections)}")

    for detection in detections:

        print("-" * 60)
        print(f"Rule: {detection['rule']}")
        print(f"Users: {detection['username']}")
        print(f"Source IP: {detection['source_ip']}")
        print(
            f"Related events: "
            f"{detection['related_events']}"
        )
        print(
            f"Risk Score: "
            f"{detection['risk_score']}"
        )
        print(
            f"Severity: "
            f"{detection['severity']}"
        )
        print(
            f"Description: "
            f"{detection['description']}"
        )