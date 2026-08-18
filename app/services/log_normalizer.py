import re
from datetime import datetime


class LogNormalizer:
    """
    Converts raw authentication logs into a standardized
    CyberSentinel security-event format.
    """

    def normalize(self, raw_log):
        raw_log = raw_log.strip()

        # Failed SSH login
        failed_match = re.search(
            r"Failed password for (\w+) from ([\d.]+)",
            raw_log
        )

        if failed_match:
            username = failed_match.group(1)
            source_ip = failed_match.group(2)

            return {
                "timestamp": self._extract_timestamp(raw_log),
                "source": "SSH",
                "event_type": "LOGIN_FAILURE",
                "username": username,
                "source_ip": source_ip,
                "destination": None,
                "status": "FAILED",
                "severity": "MEDIUM",
                "raw_message": raw_log
            }

        # Successful SSH login
        success_match = re.search(
            r"Accepted password for (\w+) from ([\d.]+)",
            raw_log
        )

        if success_match:
            username = success_match.group(1)
            source_ip = success_match.group(2)

            return {
                "timestamp": self._extract_timestamp(raw_log),
                "source": "SSH",
                "event_type": "LOGIN_SUCCESS",
                "username": username,
                "source_ip": source_ip,
                "destination": None,
                "status": "SUCCESS",
                "severity": "LOW",
                "raw_message": raw_log
            }

        # Sudo / privilege escalation event
        sudo_match = re.search(
            r"sudo\[\d+\]: (\w+) .* USER=(\w+) .* COMMAND=(.+)",
            raw_log
        )

        if sudo_match:
            username = sudo_match.group(1)
            target_user = sudo_match.group(2)
            command = sudo_match.group(3)

            return {
                "timestamp": self._extract_timestamp(raw_log),
                "source": "SUDO",
                "event_type": "PRIVILEGE_ESCALATION",
                "username": username,
                "source_ip": None,
                "destination": target_user,
                "status": "SUCCESS",
                "severity": "HIGH",
                "raw_message": raw_log
            }

        # Unknown event
        return {
            "timestamp": self._extract_timestamp(raw_log),
            "source": "UNKNOWN",
            "event_type": "UNKNOWN",
            "username": None,
            "source_ip": None,
            "destination": None,
            "status": "UNKNOWN",
            "severity": "LOW",
            "raw_message": raw_log
        }

    def _extract_timestamp(self, raw_log):
        """
        Extracts the timestamp from the log.
        Example: Aug 16 22:15:01
        """

        match = re.search(
            r"([A-Z][a-z]{2} \d{1,2} \d{2}:\d{2}:\d{2})",
            raw_log
        )

        if not match:
            return datetime.now()

        timestamp_string = match.group(1)

        current_year = datetime.now().year

        return datetime.strptime(
            f"{current_year} {timestamp_string}",
            "%Y %b %d %H:%M:%S"
        )