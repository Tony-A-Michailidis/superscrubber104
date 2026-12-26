"""superscrubber104 demo: a software delivery crosses the gap, then someone tampers with it in
transit.

    python examples/demo/demo.py [WORKDIR]

1. Builds a small delivery: an application, its configuration, a vendored library archive, a
   data file and its documentation.
2. Packs it on the "low side" and verifies it on the "high side": accepted.
3. Tampers with the bundle as someone with access to the transfer media could: changes bytes in
   the data file, slips in an undeclared file, and adds an archive whose member would be written
   outside the destination if anything extracted it (superscrubber104 never extracts).
4. Verifies again: refused, with all three caught, and renders the evidence as a report.

Everything is synthetic and generated here; nothing is downloaded and nothing is executed. Exit
code 0 means the demo behaved as described.
"""

import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

SOURCE, ENCLAVE = "dev-unclass", "enclave-b"


# --- the delivery -------------------------------------------------------------------------------


def zip_of(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path, data in files.items():
            archive.writestr(zipfile.ZipInfo(path, (2026, 1, 1, 0, 0, 0)), data)
    return buffer.getvalue()


def build_delivery(root: Path) -> None:
    files: dict[str, bytes | str] = {
        "app/main.py": "from tidytext import tidy\n\nprint(tidy('  hello   world '))\n",
        "app/settings.ini": "[app]\nname = report-builder\nlog_level = info\n",
        "vendor/tidytext-1.2.0.zip": zip_of(
            {"tidytext/__init__.py": b"def tidy(text):\n    return ' '.join(text.split())\n"}
        ),
        "data/reference.bin": bytes((i * 7) % 251 for i in range(4096)),
        "docs/README.md": "# Report builder\n\nRun app/main.py.\n",
    }
    for path, data in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data.encode() if isinstance(data, str) else data)


REQUEST = f"""\
apiVersion: superscrubber104/v1alpha1
kind: TransferRequest
metadata: {{id: TR-2026-042, title: Report builder release 1.0}}
spec:
  purpose: Deploy the report builder on the classified network
  owner: {{name: Assistant team}}
  source: {SOURCE}
  destination: {ENCLAVE}
  direction: low-to-high
  stream: report-builder
  contents:
    - {{name: application, paths: ["app/**", "vendor/**"]}}
    - {{name: reference-data, paths: ["data/**"]}}
    - {{name: documentation, paths: ["docs/**"]}}
"""


def policy(name: str, signer: str = "") -> str:
    return (
        f"apiVersion: superscrubber104/v1alpha1\nkind: Policy\n"
        f"metadata: {{name: {name}, version: '1'}}\n"
        + (
            f"identity: {{enclave: {ENCLAVE}, acceptSources: [{SOURCE}]}}\n"
            "transfer: {maxBundleAge: 30d}\n" + signer
            if signer
            else ""
        )
        # The built-in default asks a reviewer to sign for every check that could not run;
        # this demo decides to show those gaps as warnings.
        + "defaults:\n  notAssessed: warn\n"
    )


# --- running it ---------------------------------------------------------------------------------


def superscrubber104(work: Path, *args: str, show: int = 40) -> tuple[int, str]:
    """Run the superscrubber104 CLI as an operator would, and print what they would see."""
    print(f"\n$ superscrubber104 {' '.join(args)}")
    proc = subprocess.run(  # noqa: S603 - the demo runs superscrubber104 itself
        [sys.executable, "-m", "superscrubber104", *args],
        cwd=work,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    output = (proc.stdout + proc.stderr).rstrip()
    lines = output.splitlines()
    for line in lines[:show]:
        print(f"  {line}")
    if len(lines) > show:
        print(f"  ... ({len(lines) - show} more lines)")
        for line in lines[show:]:  # the counts and the verdict are always worth seeing
            if "rules exercised" in line or line.startswith("verdict:"):
                print(f"  {line}")
    print(f"  [exit {proc.returncode}]")
    return proc.returncode, output


def main(work: Path) -> int:
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    print(f"Working in {work}")
    build_delivery(work / "delivery")
    (work / "request.yaml").write_text(REQUEST, encoding="utf-8")
    (work / "low").mkdir()
    (work / "low" / "policy.yaml").write_text(policy("low-side"), encoding="utf-8")

    print("\n== 1. Keys: the build pipeline's packing key ==")
    _, out = superscrubber104(
        work, "keygen", "-o", "keys", "--name", "pack", "--holder", "build-pipeline", show=3
    )
    key_id = re.search(r"key id: (\S+)", out)
    if key_id is None:
        print("keygen did not print a key id")
        return 1
    pin = hashlib.sha256((work / "keys" / "pack.pub").read_bytes()).hexdigest()
    signer = (
        "trust:\n  signers:\n"
        f'    - keyId: "{key_id.group(1)}"\n      publicKey: ../keys/pack.pub\n'
        f'      sha256: "{pin}"\n      holder: build-pipeline\n      roles: [pack]\n'
        f"      sources: [{SOURCE}]\n"
    )
    (work / "high").mkdir()
    (work / "high" / "policy.yaml").write_text(policy("high-side", signer), encoding="utf-8")

    print("\n== 2. Low side: pack the delivery ==")
    packed, _ = superscrubber104(
        work, "pack", "delivery", "--request", "request.yaml", "--key", "keys/pack.key",
        "--policy", "low/policy.yaml", "-o", "bundle", show=12,
    )  # fmt: skip

    print("\n== 3. High side: verify the bundle as it arrived ==")
    clean, _ = superscrubber104(
        work, "verify", "bundle", "--policy", "high/policy.yaml", "--state", "high/state",
        "--out", "import-1", show=12,
    )  # fmt: skip
    superscrubber104(
        work, "report", "import-1", "--format", "md", "-o", "import-1/report.md", show=2
    )

    print("\n== 4. In transit: someone with access to the media tampers with the bundle ==")
    payload = work / "bundle" / "payload"
    reference = payload / "data" / "reference.bin"
    data = bytearray(reference.read_bytes())
    data[-16:] = b"\xff" * 16
    reference.write_bytes(bytes(data))
    print(f"  changed 16 bytes of {reference.relative_to(work).as_posix()}")
    (payload / "app" / "patch-notes.txt").write_text("trust me\n", encoding="utf-8")
    print("  added app/patch-notes.txt, which no one declared")
    # An archive member named to land outside wherever it is extracted; never extracted here.
    hostile = zip_of({"../../etc/cron.d/job": b"* * * * * root sh -c 'echo pwned'\n"})
    (payload / "vendor" / "update.zip").write_bytes(hostile)
    print("  added vendor/update.zip, whose member would escape the folder it is extracted to")

    print("\n== 5. High side: verify the tampered bundle ==")
    tampered, _ = superscrubber104(
        work, "verify", "bundle", "--policy", "high/policy.yaml", "--state", "high/state",
        "--out", "import-2", show=30,
    )  # fmt: skip
    superscrubber104(
        work, "report", "import-2", "--format", "md", "-o", "import-2/report.md", show=2
    )

    assessment = json.loads(
        (work / "import-2" / "assessment.verify.json").read_text(encoding="utf-8")
    )
    failed = {
        (f["rule"], f["subject"].get("artifact", {}).get("path"))
        for f in assessment["findings"]
        if f["result"] == "fail"
    }
    caught = {
        "tampered file": ("integrity.hash.mismatch", "data/reference.bin"),
        "undeclared file": ("integrity.entry.unexpected", "app/patch-notes.txt"),
        "escaping member": ("archive.member.path-traversal", "vendor/update.zip"),
    }
    print("\n== Result ==")
    ok = packed == 0 and clean == 0 and tampered == 3
    for what, finding in caught.items():
        found = finding in failed
        ok &= found
        print(f"  {what:<16} {'caught' if found else 'MISSED'}: {finding[0]} on {finding[1]}")
    print(f"  clean import accepted (exit {clean}); tampered import refused (exit {tampered})")
    if ("replay.bundle.already-accepted", None) in failed:
        print("  and the ledger noticed the same signed bundle arriving a second time")
    print(f"  reports: {(work / 'import-1').as_posix()}/ and {(work / 'import-2').as_posix()}/")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "superscrubber104-demo").resolve()))
