class RiskEngine:

    severity_scores = {
        "LOW": 20,
        "MEDIUM": 35,
        "HIGH": 55,
        "CRITICAL": 75
    }

    def calculate_score(self, detection):

        score = self.severity_scores.get(
            detection.get("severity", "LOW"),
            20
        )

        event_count = detection.get("event_count", 0)
        related_events = detection.get("related_events", 0)

        if event_count >= 5:
            score += 10
        elif event_count >= 3:
            score += 5

        if related_events >= 8:
            score += 10
        elif related_events >= 5:
            score += 5

        rule = detection.get("rule")

        if rule == "SUCCESS_AFTER_FAILURES":
            score += 15

        if rule == "LOGIN_TO_PRIVILEGE_ESCALATION":
            score += 25

        if rule == "ACCOUNT_COMPROMISE":
            score += 20

        return min(score, 100)

    def get_severity(self, score):

        if score <= 25:
            return "LOW"

        if score <= 50:
            return "MEDIUM"

        if score <= 75:
            return "HIGH"

        return "CRITICAL"

    def assess(self, detection):

        score = self.calculate_score(detection)
        severity = self.get_severity(score)

        return {
            **detection,
            "risk_score": score,
            "severity": severity
        }