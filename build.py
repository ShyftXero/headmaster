"""Compile HeadMaster.java against Burp's own jar using Burp's bundled JRE (no JDK needed).
Usage: python build.py   ->  HeadMaster.jar (load via Extensions > Add > Java), runs the self-check."""

import os
import pathlib
import shutil
import subprocess
import zipfile

burp = pathlib.Path(os.environ["LOCALAPPDATA"]) / "Programs/BurpSuitePro"
java = burp / "jre/bin/java.exe"
here = pathlib.Path(__file__).parent
out = here / "out"
shutil.rmtree(out, ignore_errors=True)
out.mkdir()

subprocess.run(
    [
        java,
        "-m",
        "jdk.compiler/com.sun.tools.javac.Main",
        "-Xlint:all",
        "-cp",
        burp / "burpsuite.jar",
        "-d",
        out,
        here / "HeadMaster.java",
    ],
    check=True,
)
subprocess.run(
    [java, "-ea", "-cp", f"{out};{burp / 'burpsuite.jar'}", "HeadMaster"], check=True
)

with zipfile.ZipFile(here / "HeadMaster.jar", "w", zipfile.ZIP_DEFLATED) as z:
    for f in out.rglob("*.class"):
        z.write(f, f.relative_to(out))
print("built", here / "HeadMaster.jar")
