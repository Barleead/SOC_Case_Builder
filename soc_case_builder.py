import os
from enum import Enum, StrEnum
import requests
from dotenv import load_dotenv

load_dotenv()

API_URL = "https://my.api.mockaroo.com/ironclad-soc-case-artifacts"

headers = {
    "X-API-Key": os.environ.get("MOCKAROO_API_KEY")
}

response = requests.get(API_URL, headers=headers, timeout=10)
print("Status:", response.status_code)

if response.status_code != 200:
    print("Request failed:", response.text[:200])
    raise SystemExit

data = response.json()
print("JSON type:", type(data))
print("Records:", len(data) if isinstance(data, list) else "N/A")

# Preview first record
if isinstance(data, list) and data:
    print("First record preview:")
    print(data[0])
else:
    print("Unexpected JSON structure. Expected a list of records.")
    raise SystemExit

if isinstance(data[0], dict):
    print("\nFields in record:")
    for k in data[0].keys():
        print("-", k)


class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class CaseStatus(Enum):
    NEW = "NEW"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"

    FALSE_POSITIVE = "FALSE_POSITIVE"


class ArtifactType(StrEnum):
    FILE_HASH = "file_hash"
    IP = "ip"
    DOMAIN = "domain"
    INDICATOR = "indicator_type"


class Artifact:
    def __init__(self, raw: dict):
        self.raw = raw

        self.case_id = raw.get("case_id", "UNKNOWN CASE")
        self.indicator_type = ArtifactType(raw.get(
            "indicator_type", "UNKNOWN INDICATOR_TYPE"))
        self.domain = raw.get("domain", "UNKNOWN DOMAIN")
        self.ip = raw.get("ip", "UNKNOWN IP")
        self.file_hash = raw.get("file_hash", "UNKNOWN FILE_HASH")
        self.comment = raw.get("comment", "UNKNOWN COMMENT")

    def is_internal_ip(self) -> bool:
        if self.indicator_type != "ip":
            return False
        return self.ip.startswith(("10.", "192.168."))

    def __str__(self) -> str:
        extra = f" ({self.comment})" if self.comment else ""

        return f"(self.indicator_type): {self.comment} {extra}"


test_artifact = Artifact(data[0])
print(test_artifact)


class Case:
    def __init__(self, case_id: str):
        self.case_id = case_id
        self.status = CaseStatus.NEW
        self.severity = Severity.LOW
        self.artifacts: list[Artifact] = []
        self.notes: list[str] = []

    def add_artifact(self, artifact: Artifact):
        self.recalculate_severity()

    def add_note(self, note: str):
        self.notes.append(note)

    def recalculate_severity(self):
        # Simple rules (you may adjust based on your data):
        # HIGH if any file hash present
        # MEDIUM if any external IP or suspicious domain keyword
        # LOW otherwise

        has_hash = any(a.artifact_type in [
            "file_hash", "hash", "sha256"] for a in self.artifacts)
        if has_hash:
            self.severity = Severity.HIGH
            return

        has_external_ip = any(
            a.artifact_type == "ip" and not a.is_internal_ip()
            for a in self.artifacts
        )
        has_suspicious_domain = any(
            a.artifact_type == "domain" and any(word in a.value.lower() for word in [
                                                "login", "verify", "secure"])
            for a in self.artifacts
        )

        if has_external_ip or has_suspicious_domain:
            self.severity = Severity.MEDIUM
        else:
            self.severity = Severity.LOW

    def summary(self) -> str:
        return f"{self.case_id} | {self.status.value} | {self.severity.value} | artifacts={len(self.artifacts)}"

    def __str__(self) -> str:
        lines = [self.summary(), "-" * 48, "Artifacts:"]
        for a in self.artifacts:
            lines.append(f"  - {a}")
        if self.notes:
            lines.append("Notes:")
            for n in self.notes:
                lines.append(f"  * {n}")
        return "\n".join(lines)


cases_by_id = {}

for record in data:
    artifact = Artifact(record)

    if artifact.case_id not in cases_by_id:
        cases_by_id[artifact.case_id] = Case(artifact.case_id)

        cases_by_id[artifact.case_id].add_artifact(artifact)

print("\n=== Case Summaries ===")
for c in cases_by_id.values():
    print(c.summary())


with open("case_report.txt", "w", encoding="utf-8") as out:
    for c in cases_by_id.values():
        out.write(str(c))
        out.write("\n\n")

print("\nWrote report to case_report.txt")
