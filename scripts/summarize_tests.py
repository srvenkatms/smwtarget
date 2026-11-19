"""Persist JUnit evidence in the CI job summary without consuming artifact quota."""
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def main():
    path = Path(sys.argv[1])
    summary = Path(os.environ["GITHUB_STEP_SUMMARY"])
    with summary.open("a", encoding="utf-8") as file:
        file.write("## Actual OpenPLC/runtime acceptance\n\n")
        if not path.is_file():
            file.write("**No test report produced.** Inspect the build/test failure logs.\n")
            return
        root = ET.parse(path).getroot()
        for suite in root.iter("testsuite"):
            file.write(f"Tests: {suite.get('tests')}; failures: {suite.get('failures')}; "
                       f"errors: {suite.get('errors')}; skipped: {suite.get('skipped')}.\n\n")
        for case in root.iter("testcase"):
            outcome = "FAIL" if case.find("failure") is not None or case.find("error") is not None else (
                "SKIP" if case.find("skipped") is not None else "PASS")
            file.write(f"- {outcome}: `{case.get('name')}`\n")


if __name__ == "__main__":
    main()
