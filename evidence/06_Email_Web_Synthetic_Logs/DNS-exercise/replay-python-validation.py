"""Replay the original Python detector against the separate three-query validation."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


here = Path(__file__).resolve().parent
with tempfile.TemporaryDirectory() as directory:
    temporary = Path(directory)
    shutil.copyfile(here / "detect.py", temporary / "detect.py")
    shutil.copyfile(here / "dns-validation.pcap", temporary / "dns-demo.pcap")
    result = subprocess.run([sys.executable, str(temporary / "detect.py")], capture_output=True, check=True)
    sys.stdout.buffer.write(result.stdout.replace(b"\r\n", b"\n"))
