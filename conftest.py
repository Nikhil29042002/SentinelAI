import os
import tempfile

_directory = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ["SENTINEL_DB"] = os.path.join(_directory.name, "tests.db")
os.environ["SENTINEL_KEY"] = ""
os.environ["OLLAMA_MODEL"] = ""
os.environ["RATE_LIMIT"] = "1000"
os.environ["BLOCK_SCORE"] = "70"
