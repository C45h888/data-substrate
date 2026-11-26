from __future__ import annotations


class CredentialDenied(Exception):
    pass


class CredentialNotFound(CredentialDenied):
    pass


class CredentialUnavailable(Exception):
    pass

