# SPDX-License-Identifier: Apache-2.0
"""Errors that are not a verdict about the input."""
from __future__ import annotations


class HashComputationError(Exception):
    """The platform could not compute a SHA-256 (a missing or disabled digest,
    a FIPS-mode refusal, an out-of-memory failure).

    This says nothing about the data being hashed, so it is never a
    :class:`~scitt_cose.CoseError` (which means the input is malformed or its
    signature is bad): code that reads a ``CoseError`` as "invalid" must not
    read this as invalid. The original exception is kept as ``__cause__``.
    """
