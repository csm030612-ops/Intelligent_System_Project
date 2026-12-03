from pathlib import Path

from dotenv import load_dotenv

# llm.py가 import되기 전에 .env를 읽어야 모델명도 반영된다. 이미 설정된 환경변수는 덮어쓰지 않는다.
load_dotenv(Path(__file__).resolve().parent.parent / ".env")
