"""Vercel entry point: exposes the FastAPI application as a serverless function."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.main import app  # noqa: E402,F401  (Vercel looks for the ASGI object named `app`)
