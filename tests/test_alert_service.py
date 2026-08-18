from app import create_app
from app.models import SecurityEvent
from app.services.correlation_engine import CorrelationEngine
from app.services.alert_service import AlertService


app = create_app()

with app.app_context():

    events = SecurityEvent.query.order_by(
        SecurityEvent.timestamp
    ).all()

    engine = CorrelationEngine()
    alert_service = AlertService()

    detections = []

    # Rule 1
    detections.extend(
        engine.detect_brute_force(events)
    )

    # Rule 2
    detections.extend(
        engine.detect_success_after_failures(events)
    )

    # Rule 3
    detections.extend(
        engine.detect_privilege_escalation_after_login(events)
    )

    # Rule 4
    detections.extend(
        engine.detect_account_compromise(events)
    )

    # Rule 5
    detections.extend(
        engine.detect_suspicious_ip(events)
    )

    # Rule 6
    detections.extend(
        engine.detect_unusual_login(events)
    )

    # Rule 7
    detections.extend(
        engine.detect_multiple_account_attack(events)
    )

    # Rule 8
    detections.extend(
        engine.detect_rapid_attack(
            events,
            threshold=5,
            window_seconds=60
        )
    )

    alerts = alert_service.create_alerts(
        detections
    )

    print("=" * 60)
    print("CYBERSENTINEL ALERT PIPELINE TEST")
    print("=" * 60)

    print(
        f"\nDetections: {len(detections)}"
    )

    print(
        f"Alerts created: {len(alerts)}"
    )

    print("\nAlert Results:")

    for alert in alerts:

        print("-" * 60)

        print(
            f"ID: {alert.id}"
        )

        print(
            f"Rule: {alert.title}"
        )

        print(
            f"User: {alert.username}"
        )

        print(
            f"Source IP: {alert.source_ip}"
        )

        print(
            f"Risk Score: {alert.risk_score}"
        )

        print(
            f"Severity: {alert.severity}"
        )

        print(
            f"Status: {alert.status}"
        )