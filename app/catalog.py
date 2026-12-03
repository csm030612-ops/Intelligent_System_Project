import re
from dataclasses import dataclass

# 공식 문서 주소는 이 표에서만 만들어진다. 사용자 입력은 URL에 들어가지 않는다.
BASE = "https://top10.owasp.org/2025/"
CWE_PAGE = "https://cwe.mitre.org/data/definitions/"
MAX_CWE_ID = 99999


@dataclass(frozen=True)
class Category:
    num: int
    name: str
    slug: str

    kind = "owasp"
    label = "OWASP"

    @property
    def code(self) -> str:
        return f"A{self.num:02d}"

    @property
    def title(self) -> str:
        return f"OWASP Top 10:2025 {self.code} {self.name}"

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


@dataclass(frozen=True)
class CweSubject:
    num: int
    name: str
    kind = "cwe"
    label = "MITRE"

    @property
    def code(self) -> str:
        return f"CWE-{self.num}"

    @property
    def title(self) -> str:
        return f"{self.code} {self.name}"

    @property
    def url(self) -> str:
        # 화면에 보여줄 공식 페이지 주소. 번호는 검증된 정수만 들어온다.
        return f"{CWE_PAGE}{self.num}.html"


# 숫자는 [0-9]만 허용한다. \d는 전각 숫자도 통과시키고 int()도 그걸 받아준다.
# 변환 전에 자릿수부터 막아서 거대한 수나 음수가 int()까지 가지 못하게 한다.
_REF = re.compile(r"owasp-(10|[1-9])|cwe-([1-9][0-9]{0,4})")


def parse_ref(raw: str) -> tuple[str, int]:
    m = _REF.fullmatch(raw)
    if not m:
        raise ValueError("invalid ref")
    if m.group(1):
        return "owasp", int(m.group(1))
    num = int(m.group(2))
    if not 1 <= num <= MAX_CWE_ID:  # 정규식과 같은 범위를 한 번 더 확인
        raise ValueError("cwe out of range")
    return "cwe", num
