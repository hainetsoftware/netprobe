"""Use NetProbe's language for argparse's built-in help and diagnostics."""
from contextlib import contextmanager
import argparse

from core.i18n import t


@contextmanager
def localized_argparse():
    # argparse uses this gettext hook for help, usage and parser errors.
    # Limit the override to construction and parsing, restoring it on SystemExit.
    gettext = argparse._
    argparse._ = t
    try:
        yield
    finally:
        argparse._ = gettext
