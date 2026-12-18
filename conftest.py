"""Гарантирует, что корень проекта есть в sys.path (pytest + PyCharm)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))