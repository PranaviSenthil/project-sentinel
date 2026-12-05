import json
from adaption import Adaption

client = Adaption()

response = client.responses.create(
    model="qwen3.5-397b",
    instructions="""
    You are SENTINEL, an autonomous cloud
    incident analysis assistant.

    Return ONLY valid JSON.
    Do not include markdown or code fences.

    Never invent evidence.
    Distinguish confirmed facts from hypotheses.
    Do not assume historical conditions from
    current metrics.

    Use the following JSON structure:
    {
        "service": "",
        "incident_detected": true,
        "incident_type": "",
        "severity": "",
        "confirmed_facts": [],
        "probable_root_cause": "",
        "root_cause_confirmed": false,
        "missing_evidence": [],
        "recommended_action": "",
        "verification_steps": []
    }
    """,
    input="""
    Service: Order Service
    Platform: AWS EC2 and Docker
    Container status: Exited
    HTTP status: 503
    Current CPU usage: 25%
    Current database status: Healthy
    Historical metrics: Unavailable
    Application logs: Unavailable
    """
)

try:
    incident = json.loads(response.output_text)

    print("JSON parsing successful!\n")
    print(json.dumps(incident, indent=4))

except json.JSONDecodeError:
    print("Invalid JSON received.")
    print(response.output_text)