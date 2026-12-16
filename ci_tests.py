"""Run unittest discovery and identify failed tests in the GitHub checks view."""
import os
from pathlib import Path
import re
import sys
import traceback
import unittest


class AnnotatedResult(unittest.TextTestResult):
    def annotate(self, test, err):
        if os.environ.get('GITHUB_ACTIONS') != 'true':
            return
        # Show test identifiers and source positions only, never raw exception text.
        label = re.sub(r'[^A-Za-z0-9_.-]', '_', test.id())[:180]
        kind = re.sub(r'[^A-Za-z0-9_.-]', '_', err[0].__name__)
        for frame in reversed(traceback.extract_tb(err[2])):
            path = Path(frame.filename).resolve()
            if path.parent == Path('tests').resolve() and re.fullmatch(r'test_\w+\.py', path.name):
                print(f'::error file=tests/{path.name},line={frame.lineno}::{label} ({kind})', flush=True)
                return
        print(f'::error::{label} ({kind})', flush=True)

    def addError(self, test, err):
        self.annotate(test, err)
        super().addError(test, err)

    def addFailure(self, test, err):
        self.annotate(test, err)
        super().addFailure(test, err)

    def addSubTest(self, test, subtest, err):
        if err is not None:
            self.annotate(test, err)
        super().addSubTest(test, subtest, err)


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.discover('tests')
    if not suite.countTestCases():
        sys.exit('No tests discovered')
    runner = unittest.TextTestRunner(verbosity=2, resultclass=AnnotatedResult)
    sys.exit(0 if runner.run(suite).wasSuccessful() else 1)
