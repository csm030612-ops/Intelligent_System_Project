import re
from dataclasses import dataclass

# 공식 문서 주소는 이 표에서만 만들어진다. 사용자 입력은 URL에 들어가지 않는다.
BASE = "https://top10.owasp.org/2025/"


@dataclass(frozen=True)
class Category:
    num: int
    name: str
    slug: str

    @property
    def code(self) -> str:
        return f"A{self.num:02d}"

    @property
    def url(self) -> str:
        return f"{BASE}{self.slug}/"


CATEGORIES = (
    Category(1, "Broken Access Control", "A01_2025-Broken_Access_Control"),
    Category(2, "Security Misconfiguration", "A02_2025-Security_Misconfiguration"),
    Category(3, "Software Supply Chain Failures", "A03_2025-Software_Supply_Chain_Failures"),
    Category(4, "Cryptographic Failures", "A04_2025-Cryptographic_Failures"),
    Category(5, "Injection", "A05_2025-Injection"),
    Category(6, "Insecure Design", "A06_2025-Insecure_Design"),
    Category(7, "Authentication Failures", "A07_2025-Authentication_Failures"),
    Category(8, "Software or Data Integrity Failures", "A08_2025-Software_or_Data_Integrity_Failures"),
    Category(9, "Security Logging & Alerting Failures", "A09_2025-Security_Logging_and_Alerting_Failures"),
    Category(10, "Mishandling of Exceptional Conditions", "A10_2025-Mishandling_of_Exceptional_Conditions"),
)
BY_NUM = {c.num: c for c in CATEGORIES}

# \d는 전각 숫자도 통과시키고 int()도 그걸 받아주므로 [0-9]만 명시한다.
_ID = re.compile(r"10|[1-9]")


def parse_id(raw: str) -> Category:
    if not _ID.fullmatch(raw):
        raise ValueError("invalid category id")
    return BY_NUM[int(raw)]
