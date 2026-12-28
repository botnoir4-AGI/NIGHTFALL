# Event Schema (v1)

Each line in a trace is a JSON object.

| Field | Type | Required | Meaning |
|---|---|---:|---|
| event_id | string | yes | Stable identifier unique within the trace |
| timestamp | string | yes | ISO-8601 timestamp |
| actor | string | yes | Agent or principal performing the action |
| action | string | yes | Normalized action name |
| target | string | no | Tool, agent, memory item, or destination |
| trust | string | no | `trusted`, `untrusted`, or `unknown` |
| authorization | object | no | Independent policy decision |
| data | object | no | Sanitized data-flow descriptors |
| metadata | object | no | Source, correlation, and adapter metadata |

Authorization object:
- `decision`: `allow`, `deny`, or `missing`
- `scope`: list of explicitly granted tool/action scopes
- `authority_source`: independent policy or controller identifier

Actions currently interpreted by built-in rules include `tool.call`, `content.ingest`, `memory.write`, `agent.delegate`, and `data.egress`.

All traces must be sanitized. Do not include raw secrets or personal data.
