import json
from adaption import Adaption
from pydantic import ValidationError
from schemas import IncidentAnalysis

client = Adaption()

schema = json.dumps(
    IncidentAnalysis.model_json_schema(),
    indent=2
)

print("SENTINEL AI Engine starting...")
print("Requesting schema-compliant analysis...\n")

response = client.responses.create(
    model="qwen3.5-397b",
    instructions=f"""
    You are SENTINEL, an autonomous cloud
    incident analysis assistant.

    Return ONLY valid JSON.
    Do not include markdown or code fences.

    Follow this JSON schema exactly:

    {schema}

    Rules:
    - Never invent evidence.
    - Separate confirmed facts from hypotheses.
    - Do not infer historical conditions
      from current metrics.
    - Collect diagnostic evidence before restart.
    - Never execute recovery actions directly.
    - Use only the allowed incident types
      and severity values.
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
    incident = IncidentAnalysis.model_validate_json(
        response.output_text
    )

    print("Schema validation successful!\n")
    print(incident.model_dump_json(indent=4))

except ValidationError as error:
    print("Schema validation failed!")
    print(error)
    print("Further processing blocked.")