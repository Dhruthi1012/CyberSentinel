import json
import urllib.request
import urllib.error


class AIService:

    def __init__(
        self,
        model="llama3:latest",
        base_url="http://127.0.0.1:11434"
    ):
        self.model = model
        self.base_url = base_url

    def is_available(self):

        try:

            request = urllib.request.Request(
                f"{self.base_url}/api/tags",
                method="GET"
            )

            with urllib.request.urlopen(
                request,
                timeout=5
            ) as response:

                return response.status == 200

        except Exception:

            return False

    def _generate(self, prompt):

        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False
        }

        data = json.dumps(
            payload
        ).encode("utf-8")

        request = urllib.request.Request(
            f"{self.base_url}/api/generate",
            data=data,
            headers={
                "Content-Type": "application/json"
            },
            method="POST"
        )

        try:

            with urllib.request.urlopen(
                request,
                timeout=120
            ) as response:

                response_data = json.loads(
                    response.read().decode("utf-8")
                )

                return response_data.get(
                    "response",
                    "No AI response generated."
                )

        except urllib.error.URLError as error:

            return (
                "AI service unavailable. "
                f"Error: {error}"
            )

        except Exception as error:

            return (
                "AI analysis failed. "
                f"Error: {error}"
            )

    def analyze_alert(self, alert):

        prompt = f"""
You are a cybersecurity analyst assisting a Security Operations Center.

Analyze this security alert.

Alert Rule: {alert.title}
Username: {alert.username or "Unknown"}
Source IP: {alert.source_ip or "Unknown"}
Severity: {alert.severity}
Risk Score: {alert.risk_score}
Description: {alert.description or "No description available."}

IMPORTANT:
Only make claims supported by the available evidence.
Do not state that an account was compromised unless the evidence confirms it.
Clearly distinguish observed evidence from possible impact.

Use exactly these sections:

THREAT:
Explain what the alert means.

ATTACK_SCENARIO:
Explain the most likely scenario. Clearly label assumptions.

IMPACT:
Explain possible consequences if the activity continues.

RECOMMENDATIONS:
Give 5 practical defensive actions.

PRIORITY:
State exactly one:
IMMEDIATE
SOON
ROUTINE

REMEDIATION:
Give a short defensive response plan for the analyst.

Do not provide offensive instructions.
"""

        return self._generate(prompt)

    def analyze_incident(self, incident):

        alerts_text = []

        for alert in incident.alerts:

            alerts_text.append(
                f"""
Alert: {alert.title}
Username: {alert.username or "Unknown"}
Source IP: {alert.source_ip or "Unknown"}
Severity: {alert.severity}
Risk Score: {alert.risk_score}
Status: {alert.status}
Description: {alert.description or "No description"}
"""
            )

        linked_alerts = "\n".join(
            alerts_text
        )

        prompt = f"""
You are a senior cybersecurity analyst investigating a SOC incident.

Analyze the complete incident using the information provided.

INCIDENT INFORMATION

Incident ID: {incident.id}
Title: {incident.title}
Severity: {incident.severity}
Risk Score: {incident.risk_score}
Status: {incident.status}
Description: {incident.description or "No description available."}

LINKED ALERTS:
{linked_alerts}

IMPORTANT:
Only use evidence provided in the incident and linked alerts.
Do not claim that an attack succeeded unless the evidence confirms it.
Clearly separate observed evidence from possible scenarios.
Do not invent users, IP addresses, events, or attack techniques.

Provide exactly these sections:

INCIDENT_SUMMARY:
Summarize what is happening.

ATTACK_TIMELINE:
Explain the likely sequence of events using only the linked alerts.

LIKELY_ROOT_CAUSE:
Explain the most likely reason for the incident.
Clearly identify assumptions.

POTENTIAL_IMPACT:
Explain what could happen if the activity is not contained.

RECOMMENDED_RESPONSE:
Give 5 practical defensive actions for the SOC analyst.

INVESTIGATION_PRIORITY:
State exactly one:
IMMEDIATE
SOON
ROUTINE

NEXT_STEPS:
Give a concise step-by-step investigation and containment plan.

Do not provide offensive instructions.
"""

        return self._generate(prompt)