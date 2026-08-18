from app import create_app
from app.models import db, DetectionRule


app = create_app()

with app.app_context():

    rules = [
        {
            "name": "SUSPICIOUS_SOURCE_IP",
            "description": (
                "Suspicious activity detected from a source IP "
                "with multiple failed login attempts."
            ),
            "rule_type": "SUSPICIOUS_SOURCE_IP",
            "severity": "HIGH"
        },
        {
            "name": "UNUSUAL_LOGIN_LOCATION",
            "description": (
                "User successfully logged in from multiple "
                "source IP addresses."
            ),
            "rule_type": "UNUSUAL_LOGIN_LOCATION",
            "severity": "HIGH"
        },
        {
            "name": "MULTIPLE_ACCOUNT_ATTACK",
            "description": (
                "A source IP attempted authentication against "
                "multiple different usernames."
            ),
            "rule_type": "MULTIPLE_ACCOUNT_ATTACK",
            "severity": "HIGH"
        },
        {
            "name": "RAPID_ATTACK",
            "description": (
                "Rapid repeated authentication failures detected "
                "within a short time window."
            ),
            "rule_type": "RAPID_ATTACK",
            "severity": "CRITICAL"
        }
    ]

    added = 0

    for rule_data in rules:

        existing_rule = DetectionRule.query.filter_by(
            name=rule_data["name"]
        ).first()

        if existing_rule:

            print(
                f"Already exists: "
                f"{rule_data['name']}"
            )

            continue

        rule = DetectionRule(
            name=rule_data["name"],
            description=rule_data["description"],
            rule_type=rule_data["rule_type"],
            severity=rule_data["severity"],
            enabled=True
        )

        db.session.add(rule)

        added += 1

        print(
            f"Added: "
            f"{rule_data['name']}"
        )

    db.session.commit()

    print("-" * 60)

    print(
        f"Rules added: {added}"
    )

    print(
        f"Total detection rules: "
        f"{DetectionRule.query.count()}"
    )