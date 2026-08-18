from datetime import timedelta

from app.models import DetectionRule


class CorrelationEngine:

    def is_rule_enabled(self, rule_name):

        rule = DetectionRule.query.filter_by(
            name=rule_name
        ).first()

        if not rule:
            return True

        return rule.enabled

    def detect_success_after_failures(
        self,
        events,
        failure_threshold=3,
        window_minutes=5
    ):

        if not self.is_rule_enabled(
            "SUCCESS_AFTER_FAILURES"
        ):
            return []

        failures = [
            event
            for event in events
            if event.event_type == "LOGIN_FAILURE"
        ]

        successes = [
            event
            for event in events
            if event.event_type == "LOGIN_SUCCESS"
        ]

        detections = []

        for success in successes:

            start_time = success.timestamp - timedelta(
                minutes=window_minutes
            )

            recent_failures = [
                event
                for event in failures
                if (
                    event.username == success.username
                    and event.source_ip == success.source_ip
                    and start_time <= event.timestamp < success.timestamp
                )
            ]

            if len(recent_failures) >= failure_threshold:

                detections.append({
                    "rule": "SUCCESS_AFTER_FAILURES",
                    "username": success.username,
                    "source_ip": success.source_ip,
                    "event_count": len(recent_failures),
                    "related_events": len(recent_failures) + 1,
                    "risk_score": 80,
                    "severity": "HIGH",
                    "description": (
                        f"Successful login for user "
                        f"'{success.username}' occurred after "
                        f"{len(recent_failures)} failed login attempts "
                        f"from {success.source_ip}."
                    )
                })

        return detections

    def detect_privilege_escalation_after_login(
        self,
        events,
        window_minutes=5
    ):

        if not self.is_rule_enabled(
            "LOGIN_TO_PRIVILEGE_ESCALATION"
        ):
            return []

        successes = [
            event
            for event in events
            if event.event_type == "LOGIN_SUCCESS"
        ]

        privilege_events = [
            event
            for event in events
            if event.event_type == "PRIVILEGE_ESCALATION"
        ]

        detections = []

        for privilege_event in privilege_events:

            matching_logins = [
                event
                for event in successes
                if (
                    event.username == privilege_event.username
                    and event.timestamp <= privilege_event.timestamp
                    and privilege_event.timestamp - event.timestamp
                    <= timedelta(minutes=window_minutes)
                )
            ]

            if matching_logins:

                login_event = matching_logins[-1]

                detections.append({
                    "rule": "LOGIN_TO_PRIVILEGE_ESCALATION",
                    "username": privilege_event.username,
                    "source_ip": login_event.source_ip,
                    "event_count": 2,
                    "related_events": 2,
                    "risk_score": 100,
                    "severity": "CRITICAL",
                    "description": (
                        f"User '{privilege_event.username}' performed "
                        f"privilege escalation within "
                        f"{window_minutes} minutes of a successful login."
                    )
                })

        return detections

    def detect_brute_force(
        self,
        events,
        threshold=5,
        window_minutes=5
    ):

        if not self.is_rule_enabled(
            "BRUTE_FORCE_LOGIN"
        ):
            return []

        failed_events = [
            event
            for event in events
            if event.event_type == "LOGIN_FAILURE"
        ]

        suspicious_groups = {}

        for event in failed_events:

            key = (
                event.username,
                event.source_ip
            )

            if key not in suspicious_groups:
                suspicious_groups[key] = []

            suspicious_groups[key].append(event)

        detections = []

        for (
            username,
            source_ip
        ), user_events in suspicious_groups.items():

            user_events.sort(
                key=lambda event: event.timestamp
            )

            for index in range(len(user_events)):

                start_time = user_events[index].timestamp

                matching_events = [
                    event
                    for event in user_events[index:]
                    if (
                        event.timestamp - start_time
                        <= timedelta(minutes=window_minutes)
                    )
                ]

                if len(matching_events) >= threshold:

                    detections.append({
                        "rule": "BRUTE_FORCE_LOGIN",
                        "username": username,
                        "source_ip": source_ip,
                        "event_count": len(matching_events),
                        "related_events": len(matching_events),
                        "risk_score": 65,
                        "severity": "HIGH",
                        "description": (
                            f"{len(matching_events)} failed login attempts "
                            f"detected for user '{username}' from "
                            f"{source_ip} within "
                            f"{window_minutes} minutes."
                        )
                    })

                    break

        return detections

    def detect_account_compromise(
        self,
        events,
        window_minutes=10
    ):

        if not self.is_rule_enabled(
            "ACCOUNT_COMPROMISE"
        ):
            return []

        detections = []

        for event in events:

            if event.event_type != "LOGIN_SUCCESS":
                continue

            privilege_events = [
                privilege_event
                for privilege_event in events
                if (
                    privilege_event.event_type
                    == "PRIVILEGE_ESCALATION"
                    and privilege_event.username
                    == event.username
                    and privilege_event.timestamp
                    >= event.timestamp
                    and privilege_event.timestamp - event.timestamp
                    <= timedelta(minutes=window_minutes)
                )
            ]

            if privilege_events:

                detections.append({
                    "rule": "ACCOUNT_COMPROMISE",
                    "username": event.username,
                    "source_ip": event.source_ip,
                    "event_count": 2,
                    "related_events": 2,
                    "risk_score": 100,
                    "severity": "CRITICAL",
                    "description": (
                        f"Potential account compromise detected for "
                        f"user '{event.username}' following a successful "
                        f"login and privilege escalation."
                    )
                })

        return detections

    def detect_suspicious_ip(
        self,
        events,
        threshold=5
    ):

        if not self.is_rule_enabled(
            "SUSPICIOUS_SOURCE_IP"
        ):
            return []

        failed_events = [
            event
            for event in events
            if (
                event.event_type == "LOGIN_FAILURE"
                and event.source_ip
            )
        ]

        ip_groups = {}

        for event in failed_events:

            if event.source_ip not in ip_groups:
                ip_groups[event.source_ip] = []

            ip_groups[event.source_ip].append(event)

        detections = []

        for source_ip, ip_events in ip_groups.items():

            if len(ip_events) >= threshold:

                detections.append({
                    "rule": "SUSPICIOUS_SOURCE_IP",
                    "username": ip_events[0].username,
                    "source_ip": source_ip,
                    "event_count": len(ip_events),
                    "related_events": len(ip_events),
                    "risk_score": 65,
                    "severity": "HIGH",
                    "description": (
                        f"Suspicious activity detected from "
                        f"{source_ip} with "
                        f"{len(ip_events)} failed login attempts."
                    )
                })

        return detections

    def detect_unusual_login(
        self,
        events
    ):

        if not self.is_rule_enabled(
            "UNUSUAL_LOGIN_LOCATION"
        ):
            return []

        successful_logins = [
            event
            for event in events
            if (
                event.event_type == "LOGIN_SUCCESS"
                and event.username
                and event.source_ip
            )
        ]

        user_ips = {}

        for event in successful_logins:

            if event.username not in user_ips:
                user_ips[event.username] = set()

            user_ips[event.username].add(
                event.source_ip
            )

        detections = []

        for username, ips in user_ips.items():

            if len(ips) > 1:

                detections.append({
                    "rule": "UNUSUAL_LOGIN_LOCATION",
                    "username": username,
                    "source_ip": ", ".join(
                        sorted(ips)
                    ),
                    "event_count": len(ips),
                    "related_events": len(ips),
                    "risk_score": 70,
                    "severity": "HIGH",
                    "description": (
                        f"User '{username}' successfully logged in "
                        f"from multiple source IP addresses: "
                        f"{', '.join(sorted(ips))}."
                    )
                })

        return detections
    def detect_multiple_account_attack(
        self,
        events,
        threshold=3
    ):

        if not self.is_rule_enabled(
            "MULTIPLE_ACCOUNT_ATTACK"
        ):
            return []

        failed_events = [
            event
            for event in events
            if (
                event.event_type == "LOGIN_FAILURE"
                and event.source_ip
                and event.username
            )
        ]

        ip_users = {}

        for event in failed_events:

            if event.source_ip not in ip_users:
                ip_users[event.source_ip] = set()

            ip_users[event.source_ip].add(
                event.username
            )

        detections = []

        for source_ip, usernames in ip_users.items():

            if len(usernames) >= threshold:

                detections.append({
                    "rule": "MULTIPLE_ACCOUNT_ATTACK",
                    "username": ", ".join(
                        sorted(usernames)
                    ),
                    "source_ip": source_ip,
                    "event_count": len(usernames),
                    "related_events": len(usernames),
                    "risk_score": 75,
                    "severity": "HIGH",
                    "description": (
                        f"Source IP {source_ip} attempted "
                        f"authentication against "
                        f"{len(usernames)} different usernames: "
                        f"{', '.join(sorted(usernames))}."
                    )
                })

        return detections
    def detect_rapid_attack(
        self,
        events,
        threshold=5,
        window_seconds=60
    ):

        if not self.is_rule_enabled(
            "RAPID_ATTACK"
        ):
            return []

        failed_events = [
            event
            for event in events
            if (
                event.event_type == "LOGIN_FAILURE"
                and event.source_ip
            )
        ]

        ip_groups = {}

        for event in failed_events:

            if event.source_ip not in ip_groups:
                ip_groups[event.source_ip] = []

            ip_groups[event.source_ip].append(event)

        detections = []

        for source_ip, ip_events in ip_groups.items():

            ip_events.sort(
                key=lambda event: event.timestamp
            )

            for index in range(len(ip_events)):

                start_time = ip_events[index].timestamp

                matching_events = [
                    event
                    for event in ip_events[index:]
                    if (
                        event.timestamp - start_time
                        <= timedelta(
                            seconds=window_seconds
                        )
                    )
                ]

                if len(matching_events) >= threshold:

                    usernames = sorted({
                        event.username
                        for event in matching_events
                        if event.username
                    })

                    detections.append({
                        "rule": "RAPID_ATTACK",
                        "username": ", ".join(
                            usernames
                        ),
                        "source_ip": source_ip,
                        "event_count": len(
                            matching_events
                        ),
                        "related_events": len(
                            matching_events
                        ),
                        "risk_score": 85,
                        "severity": "CRITICAL",
                        "description": (
                            f"Rapid authentication attack detected "
                            f"from {source_ip}: "
                            f"{len(matching_events)} failed attempts "
                            f"within {window_seconds} seconds."
                        )
                    })

                    break

        return detections