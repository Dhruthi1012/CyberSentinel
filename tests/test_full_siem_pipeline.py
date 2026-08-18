from app import create_app
from app.models import SecurityEvent

from app.services.log_processor import LogProcessor
from app.services.event_storage import EventStorage
from app.services.correlation_engine import CorrelationEngine
from app.services.alert_service import AlertService
from app.services.incident_service import IncidentService


app = create_app()


with app.app_context():

    print("=" * 60)
    print("CYBERSENTINEL FULL SIEM PIPELINE TEST")
    print("=" * 60)


    # ========================================================
    # 1. LOG INGESTION
    # ========================================================

    log_file = "data/logs/auth.log"

    processor = LogProcessor()

    events = processor.process_file(
        log_file
    )

    print("\n[1] LOG INGESTION")
    print("-" * 60)

    print(
        f"Log file: {log_file}"
    )

    print(
        f"Events processed: {len(events)}"
    )


    # ========================================================
    # 2. EVENT STORAGE
    # ========================================================

    storage = EventStorage()

    saved_events = storage.save_events(
        events
    )

    print("\n[2] EVENT STORAGE")
    print("-" * 60)

    print(
        f"Events saved: {len(saved_events)}"
    )

    total_events = SecurityEvent.query.count()

    print(
        f"Total events in database: {total_events}"
    )


    # ========================================================
    # 3. EVENT CORRELATION
    # ========================================================

    # IMPORTANT:
    # Only correlate the events processed during this run.
    # This prevents previously stored duplicate test events
    # from affecting the current demonstration.

    all_events = saved_events

    engine = CorrelationEngine()

    detections = []


    # --------------------------------------------------------
    # BRUTE-FORCE LOGIN DETECTION
    # --------------------------------------------------------

    detections.extend(
        engine.detect_brute_force(
            all_events
        )
    )


    # --------------------------------------------------------
    # SUCCESSFUL LOGIN AFTER FAILURES
    # --------------------------------------------------------

    detections.extend(
        engine.detect_success_after_failures(
            all_events
        )
    )


    # --------------------------------------------------------
    # PRIVILEGE ESCALATION AFTER LOGIN
    # --------------------------------------------------------

    detections.extend(
        engine.detect_privilege_escalation_after_login(
            all_events
        )
    )


    # --------------------------------------------------------
    # ACCOUNT COMPROMISE
    # --------------------------------------------------------

    detections.extend(
        engine.detect_account_compromise(
            all_events
        )
    )


    # --------------------------------------------------------
    # SUSPICIOUS IP
    # --------------------------------------------------------

    detections.extend(
        engine.detect_suspicious_ip(
            all_events
        )
    )


    # --------------------------------------------------------
    # RAPID ATTACK
    # --------------------------------------------------------

    detections.extend(
        engine.detect_rapid_attack(
            all_events
        )
    )


    print("\n[3] EVENT CORRELATION")
    print("-" * 60)

    print(
        f"Detections generated: {len(detections)}"
    )


    for detection in detections:

        print("-" * 60)

        print(
            f"Rule: {detection['rule']}"
        )

        print(
            f"Severity: {detection['severity']}"
        )

        print(
            f"Risk Score: "
            f"{detection.get('risk_score', 'N/A')}"
        )

        print(
            f"Description: "
            f"{detection['description']}"
        )


    # ========================================================
    # 4. ALERT GENERATION
    # ========================================================

    alert_service = AlertService()

    alerts = alert_service.create_alerts(
        detections
    )

    print("\n[4] ALERT GENERATION")
    print("-" * 60)

    print(
        f"Alerts created/found: {len(alerts)}"
    )


    for alert in alerts:

        print("-" * 60)

        print(
            f"Alert ID: {alert.id}"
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


    # ========================================================
    # 5. INCIDENT CREATION
    # ========================================================

    incident_service = IncidentService()

    incidents = (
        incident_service.create_incidents_from_alerts(
            alerts
        )
    )

    print("\n[5] INCIDENT CREATION")
    print("-" * 60)

    print(
        f"Incidents created/found: "
        f"{len(incidents)}"
    )


    for incident in incidents:

        print("-" * 60)

        print(
            f"Incident ID: {incident.id}"
        )

        print(
            f"Title: {incident.title}"
        )

        print(
            f"Severity: {incident.severity}"
        )

        print(
            f"Risk Score: {incident.risk_score}"
        )

        print(
            f"Status: {incident.status}"
        )


    # ========================================================
    # 6. REQUIRED COLLEGE DETECTIONS
    # ========================================================

    brute_force_detected = any(
        detection["rule"] == "BRUTE_FORCE_LOGIN"
        for detection in detections
    )


    privilege_escalation_detected = any(
        detection["rule"]
        == "LOGIN_TO_PRIVILEGE_ESCALATION"
        for detection in detections
    )


    print("\n[6] REQUIRED SIEM DETECTIONS")
    print("-" * 60)


    print(
        "Brute-force detection: "
        + (
            "PASS"
            if brute_force_detected
            else "FAIL"
        )
    )


    print(
        "Privilege-escalation detection: "
        + (
            "PASS"
            if privilege_escalation_detected
            else "FAIL"
        )
    )


    # ========================================================
    # 7. FINAL RESULT
    # ========================================================

    print("\n" + "=" * 60)
    print("CYBERSENTINEL SIEM PIPELINE COMPLETE")
    print("=" * 60)


    if (
        brute_force_detected
        and privilege_escalation_detected
        and len(alerts) > 0
        and len(incidents) > 0
    ):

        print(
            "\nFINAL RESULT: SIEM PIPELINE PASS"
        )

    else:

        print(
            "\nFINAL RESULT: SIEM PIPELINE CHECK REQUIRED"
        )


    print("=" * 60)
