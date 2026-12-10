"""Identify the issuing certificate and key from archived PEMs"""

import hashlib
import json
from functools import lru_cache
from typing import NamedTuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID


class _PresentedCA(NamedTuple):
    certificate: x509.Certificate
    fingerprint: bytes
    spki: bytes


def _is_ca(certificate):
    try:
        return certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


@lru_cache(maxsize=2048)
def _presented_ca(pem):
    certificate = x509.load_pem_x509_certificate(pem.encode())
    if not _is_ca(certificate):
        return None
    spki = certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return _PresentedCA(certificate, certificate.fingerprint(hashes.SHA256()), spki)


def _verified_parents(child, candidates):
    parents = []
    for candidate in candidates:
        if child.issuer != candidate.certificate.subject:
            continue
        try:
            child.verify_directly_issued_by(candidate.certificate)
        except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
            continue
        parents.append(candidate)
    return parents


def _terminal_ca(first_parent, candidates):
    seen = set()
    current = first_parent
    while current.fingerprint not in seen:
        seen.add(current.fingerprint)
        parents = [
            parent for parent in _verified_parents(current.certificate, candidates)
            if parent.fingerprint != current.fingerprint
        ]
        if not parents:
            return current, len(seen)
        if len(parents) > 1:
            break
        current = parents[0]
    return None, None


def _label(value, secret):
    return hashlib.blake2b(value, key=secret, digest_size=16).hexdigest()


def verify_record(serialized, issuer, core, secret):
    """Return the direct issuer and terminal key identifiers with a status"""
    try:
        chain = json.loads(serialized)
        if not chain:
            return (), "unavailable"

        leaf = x509.load_pem_x509_certificate(chain[0]["Cert"].encode())
        if _is_ca(leaf):
            return (), "first_is_CA"

        common_names = leaf.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        organizations = leaf.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        if (
            not common_names
            or common_names[0].value != core.field(issuer, "CN")
            or not organizations
            or organizations[0].value.casefold() != (core.field(issuer, "O") or "").casefold()
        ):
            return (), "reported_issuer_mismatch"

        candidates_by_fingerprint = {}
        for entry in chain[1:]:
            candidate = _presented_ca(entry["Cert"])
            if candidate is not None:
                candidates_by_fingerprint[candidate.fingerprint] = candidate
        candidates = candidates_by_fingerprint.values()
        parents = _verified_parents(leaf, candidates)
        if not parents:
            return (), "no_verified_presented_parent"

        issuer_keys = {parent.spki for parent in parents}
        if len(issuer_keys) != 1:
            return (), "ambiguous_parent_key"
        key_id = _label(parents[0].spki, secret)

        # Cross-signed variants can resolve the signing key without resolving one certificate
        if len(parents) > 1:
            return (key_id, "", "", "", None), "verified"

        direct_issuer = parents[0]
        terminal_ca, depth = _terminal_ca(direct_issuer, candidates)
        identity = (
            key_id,
            _label(direct_issuer.fingerprint, secret),
            direct_issuer.fingerprint.hex().upper(),
            _label(terminal_ca.spki, secret) if terminal_ca else "",
            depth,
        )
        return identity, "verified"
    except (
        ValueError,
        TypeError,
        IndexError,
        KeyError,
        AttributeError,
        x509.DuplicateExtension,
        UnsupportedAlgorithm,
    ):
        return (), "decode_error"
