from app import create_app
from app.models import SecurityEvent
from app.services.correlation_engine import CorrelationEngine


app = create_app()

with app.app_context():

    events = SecurityEvent.query.order_by(
        SecurityEvent.timestamp.asc()
    ).all()

    engine = CorrelationEngine()

    print("=" * 60)
    print("CYBERSENTINEL CORRELATION TEST")
    print("=" * 60)

    # ---------------------------------------------------------
    # RULE 1 - BRUTE FORCE
    # ---------------------------------------------------------

    print("\n[Rule 1] Brute-Force Detection")
    print("-" * 60)

    detections = engine.detect_brute_force(events)

    for detection in detections:

        print(
            f"User: {detection['username']}"
        )

        print(
            f"IP: {detection['source_ip']}"
        )

        print(
            f"Failed attempts: "
            f"{detection['event_count']}"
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

    # ---------------------------------------------------------
    # RULE 2 - SUCCESS AFTER FAILURES
    # ---------------------------------------------------------

    print("\n[Rule 2] Successful Login After Failures")
    print("-" * 60)

    detections = engine.detect_success_after_failures(
        events
    )

    for detection in detections:

        print(
            f"User: {detection['username']}"
        )

        print(
            f"IP: {detection['source_ip']}"
        )

        print(
            f"Failed attempts: "
            f"{detection['event_count']}"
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

    # ---------------------------------------------------------
    # RULE 3 - PRIVILEGE ESCALATION
    # ---------------------------------------------------------

    print("\n[Rule 3] Login to Privilege Escalation")
    print("-" * 60)

    detections = engine.detect_privilege_escalation_after_login(
        events
    )

    for detection in detections:

        print(
            f"User: {detection['username']}"
        )

        print(
            f"IP: {detection['source_ip']}"
        )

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

    # ---------------------------------------------------------
    # RULE 4 - ACCOUNT COMPROMISE
    # ---------------------------------------------------------

    print("\n[Rule 4] Account Compromise Correlation")
    print("-" * 60)

    detections = engine.detect_account_compromise(
        events
    )

    for detection in detections:

        print(
            f"User: {detection['username']}"
        )

        print(
            f"IP: {detection['source_ip']}"
        )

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

    # ---------------------------------------------------------
    # RULE 5 - SUSPICIOUS SOURCE IP
    # ---------------------------------------------------------

    print("\n[Rule 5] Suspicious Source IP")
    print("-" * 60)

    detections = engine.detect_suspicious_ip(
        events
    )

    for detection in detections:

        print(
            f"User: {detection['username']}"
        )

        print(
            f"IP: {detection['source_ip']}"
        )

        print(
            f"Failed attempts: "
            f"{detection['event_count']}"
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

    # ---------------------------------------------------------
    # RULE 6 - UNUSUAL LOGIN
    # ---------------------------------------------------------

    print("\n[Rule 6] Unusual Login Location")
    print("-" * 60)

    detections = engine.detect_unusual_login(
        events
    )

    for detection in detections:

        print(
            f"User: {detection['username']}"
        )

        print(
            f"Source IPs: "
            f"{detection['source_ip']}"
        )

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

    # ---------------------------------------------------------
    # RULE 7 - MULTIPLE ACCOUNT ATTACK
    # ---------------------------------------------------------

    print("\n[Rule 7] Multiple Account Attack")
    print("-" * 60)

    detections = engine.detect_multiple_account_attack(
        events
    )

    for detection in detections:

        print(
            f"Users: {detection['username']}"
        )

        print(
            f"IP: {detection['source_ip']}"
        )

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

    # ---------------------------------------------------------
    # RULE 8 - RAPID ATTACK
    # ---------------------------------------------------------

    print("\n[Rule 8] Rapid Attack")
    print("-" * 60)

    detections = engine.detect_rapid_attack(
        events,
        threshold=5,
        window_seconds=60
    )

    for detection in detections:

        print(
            f"Users: {detection['username']}"
        )

        print(
            f"IP: {detection['source_ip']}"
        )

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

    print("\n" + "=" * 60)
    print("CORRELATION TEST COMPLETE")
    print("=" * 60)