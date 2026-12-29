"""Compile HeadMaster.java against Burp's own jar, run its self-check, and (only on success) replace HeadMaster.jar.

Usage: python3 build.py   ->  HeadMaster.jar (load via Extensions > Add > Java).

Portable + safe (HM-11):
  - Finds the Burp jar via BURP_JAR (explicit jar) -> BURP_HOME (dir holding burpsuite.jar) -> probing the usual
    Burp Pro AND Community install paths on Windows/macOS/Linux. Prints the jar it chose.
  - Prefers Burp's bundled JRE/JDK, else falls back to the system java/javac.
  - Checks the jar + compiler + java exist and bails out BEFORE touching the previous HeadMaster.jar if anything is
    missing. Builds into a temp dir, compiles + runs the -ea self-check there, and only then atomically replaces the
    jar (temp file + os.replace), so a failed build leaves the previous HeadMaster.jar intact.
"""

import glob
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
EXE = ".exe" if os.name == "nt" else ""


def fail(msg):
    print("build.py: " + msg, file=sys.stderr)
    sys.exit(1)


def jar_candidates():
    """Yield possible burpsuite.jar paths, most explicit first."""
    if os.environ.get("BURP_JAR"):
        yield pathlib.Path(os.environ["BURP_JAR"])
    if os.environ.get("BURP_HOME"):
        yield pathlib.Path(os.environ["BURP_HOME"]) / "burpsuite.jar"

    home = pathlib.Path.home()
    exact = []
    local = os.environ.get("LOCALAPPDATA")
    if local:  # Windows: both Pro and Community live under Programs
        exact += [pathlib.Path(local) / "Programs" / name / "burpsuite.jar"
                  for name in ("BurpSuitePro", "BurpSuite")]
    for p in exact:
        yield p

    # Globbed installs (Pro + Community) across macOS and Linux.
    patterns = [
        "/Applications/Burp Suite*/Contents/Resources/app/burpsuite.jar",  # macOS app bundle
        "/Applications/Burp Suite*/**/burpsuite.jar",
        str(home / "BurpSuite*" / "burpsuite.jar"),
        str(home / "stuff" / "BurpSuite*" / "burpsuite.jar"),
        "/opt/BurpSuite*/burpsuite.jar",
    ]
    for pat in patterns:
        for hit in sorted(glob.glob(pat, recursive="**" in pat)):
            yield pathlib.Path(hit)


def find_jar():
    for cand in jar_candidates():
        if cand.is_file():
            return cand.resolve()
    fail("could not find burpsuite.jar. Set BURP_JAR=/path/to/burpsuite.jar or BURP_HOME=/path/to/BurpSuite.")


def pick_tool(burp_home, name):
    """Burp's bundled JDK tool if present, else the system one on PATH."""
    bundled = burp_home / "jre" / "bin" / (name + EXE)
    if bundled.is_file():
        return str(bundled)
    found = shutil.which(name)
    return found  # may be None


def main():
    burp_jar = find_jar()
    print("using Burp jar:", burp_jar, flush=True)
    burp_home = burp_jar.parent

    java = pick_tool(burp_home, "java")
    if not java:
        fail("no 'java' found (bundled JRE missing and 'java' not on PATH).")

    # Compiler: a real javac binary if we have one, else drive javac from the (JDK) java runtime.
    javac = pick_tool(burp_home, "javac")
    if javac:
        compile_cmd_prefix = [javac]
    else:
        compile_cmd_prefix = [java, "-m", "jdk.compiler/com.sun.tools.javac.Main"]
        print("note: no 'javac' found; compiling via 'java -m jdk.compiler' (needs a JDK, not just a JRE).", flush=True)

    src = HERE / "HeadMaster.java"
    if not src.is_file():
        fail("HeadMaster.java not found next to build.py.")
    print("using java:", java, flush=True)
    print("using compiler:", " ".join(compile_cmd_prefix), flush=True)

    # Everything builds in a throwaway dir; the real HeadMaster.jar is untouched until the very end.
    build = pathlib.Path(tempfile.mkdtemp(prefix="headmaster-build-"))
    try:
        out = build / "out"
        out.mkdir()
        subprocess.run(
            compile_cmd_prefix + ["-Xlint:all", "-cp", str(burp_jar), "-d", str(out), str(src)],
            check=True,
        )
        # headless + timeout: the self-check builds Swing components, so a FAILED assertion leaves a non-daemon AWT thread
        # (and a running Swing timer) that would otherwise hang the JVM forever instead of reporting the failure.
        subprocess.run(
            [java, "-ea", "-Djava.awt.headless=true", "-cp", str(out) + os.pathsep + str(burp_jar), "HeadMaster"],
            check=True,
            timeout=120,
        )

        staged = build / "HeadMaster.jar"
        with zipfile.ZipFile(staged, "w", zipfile.ZIP_DEFLATED) as z:
            for f in sorted(out.rglob("*.class")):
                z.write(f, f.relative_to(out))

        # Atomic swap: write into the target dir, then os.replace (same filesystem) so a reader never sees a half jar.
        final = HERE / "HeadMaster.jar"
        tmp_final = HERE / ".HeadMaster.jar.tmp"
        try:
            shutil.copyfile(staged, tmp_final)
            os.replace(tmp_final, final)
        except OSError:
            tmp_final.unlink(missing_ok=True)  # don't leave a partial .tmp in the repo if the copy/replace fails
            raise
        print("built", final)
    except subprocess.CalledProcessError as e:
        fail("compile or self-check failed (exit %s); previous HeadMaster.jar left intact." % e.returncode)
    except subprocess.TimeoutExpired:
        fail("self-check timed out (a hung or very slow assertion); previous HeadMaster.jar left intact.")
    finally:
        shutil.rmtree(build, ignore_errors=True)


if __name__ == "__main__":
    main()
