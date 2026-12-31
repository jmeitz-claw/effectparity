"""Zero-dependency test runner for Python 3.9+ verification."""
from __future__ import annotations

import contextlib
import importlib
import inspect
import io
import os
import sys
import tempfile
import traceback
from pathlib import Path


class _SkipTest(Exception):
    pass


class _Mark:
    @staticmethod
    def parametrize(argnames, argvalues):
        names = [n.strip() for n in argnames.split(",")] if isinstance(argnames, str) else list(argnames)
        def deco(fn):
            fn._parametrize = (names, list(argvalues))
            return fn
        return deco


class _SimplePytest:
    mark = _Mark()

    @staticmethod
    def skip(msg: str = ""):
        raise _SkipTest(msg)

    class raises:
        def __init__(self, exc_type):
            self.exc_type = exc_type
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc_val, tb):
            if exc_type is None:
                raise AssertionError(f"Expected {self.exc_type} to be raised")
            return issubclass(exc_type, self.exc_type)

    @staticmethod
    def approx(val, rel=1e-6):
        class _Approx:
            def __eq__(self, other):
                return abs(other - val) <= abs(val) * rel + 1e-12
        return _Approx()


class _CapRes:
    def __init__(self, out: str, err: str):
        self.out = out
        self.err = err


class _RealCapsys:
    def __init__(self, out_buf: io.StringIO, err_buf: io.StringIO):
        self._out = out_buf
        self._err = err_buf

    def readouterr(self):
        out = self._out.getvalue()
        err = self._err.getvalue()
        self._out.seek(0)
        self._out.truncate(0)
        self._err.seek(0)
        self._err.truncate(0)
        return _CapRes(out, err)


def main() -> int:
    sys.modules["pytest"] = _SimplePytest  # type: ignore[assignment]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root not in sys.path:
        sys.path.insert(0, root)

    test_files = sorted(Path(root, "tests").glob("test_*.py"))
    passed = 0
    failed = 0
    skipped = 0
    for tf in test_files:
        mod_name = f"tests.{tf.stem}"
        mod = importlib.import_module(mod_name)
        for name, fn in sorted(inspect.getmembers(mod, inspect.isfunction)):
            if not name.startswith("test_"):
                continue
            sig = inspect.signature(fn)
            param_spec = getattr(fn, "_parametrize", None)
            cases = [{}]
            if param_spec:
                pnames, pvals = param_spec
                cases = []
                for v in pvals:
                    if len(pnames) == 1:
                        cases.append({pnames[0]: v})
                    else:
                        cases.append(dict(zip(pnames, v)))

            for case in cases:
                with tempfile.TemporaryDirectory(prefix="ep39-") as td:
                    kwargs = dict(case)
                    if "tmp_path" in sig.parameters:
                        kwargs["tmp_path"] = Path(td)
                    out_buf = io.StringIO()
                    err_buf = io.StringIO()
                    use_cap = "capsys" in sig.parameters
                    if use_cap:
                        kwargs["capsys"] = _RealCapsys(out_buf, err_buf)
                    try:
                        if use_cap:
                            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                                fn(**kwargs)
                        else:
                            fn(**kwargs)
                        passed += 1
                    except _SkipTest:
                        skipped += 1
                    except Exception:
                        failed += 1
                        print(f"FAIL {tf.name}::{name} {case}")
                        traceback.print_exc()
    print(f"Python {sys.version.split()[0]} summary: {passed} passed, {failed} failed, {skipped} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
