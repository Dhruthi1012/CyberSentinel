from app.services.risk_engine import RiskEngine


engine = RiskEngine()


detections = [
    {
        "rule": "BRUTE_FORCE_LOGIN",
        "severity": "HIGH",
        "event_count": 5
    },
    {
        "rule": "SUCCESS_AFTER_FAILURES",
        "severity": "HIGH",
        "event_count": 5
    },
    {
        "rule": "LOGIN_TO_PRIVILEGE_ESCALATION",
        "severity": "CRITICAL",
        "event_count": 2
    },
    {
        "rule": "ACCOUNT_COMPROMISE",
        "severity": "CRITICAL",
        "event_count": 5,
        "related_events": 9
    }
]


for detection in detections:

    result = engine.assess(detection)

    print("-" * 60)
    print(f"Rule: {result['rule']}")
    print(f"Risk Score: {result['risk_score']}")
    print(f"Severity: {result['severity']}")