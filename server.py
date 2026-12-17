"""Entry point for serverless hosts (Vercel)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "backend"))
from app.main import create_app  # noqa: E402

app = create_app()
