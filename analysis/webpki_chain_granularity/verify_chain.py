"""Identify the recorded issuing certificate/key from archived PEMs in memory.

No certificate material or identifiers are written by this module. This verifies
an observed parent signature, rather than performing browser trust validation.
"""
import hashlib
import json
import functools
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtensionOID, NameOID


@functools.lru_cache(maxsize=2048)
def ca_details(pem):
    cert=x509.load_pem_x509_certificate(pem.encode())
    try:
        is_ca=cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca
    except x509.ExtensionNotFound:
        is_ca=False
    spki=cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    return cert,is_ca,cert.fingerprint(hashes.SHA256()),spki


def verify_record(serialized,issuer,core,secret):
    """Return anonymous issuing certificate/key and terminal presented key labels."""
    try:
        chain=json.loads(serialized)
        if not chain:return (), 'unavailable'
        leaf=x509.load_pem_x509_certificate(chain[0]['Cert'].encode())
        try:
            if leaf.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca:
                return (), 'first_is_CA'
        except x509.ExtensionNotFound:
            pass
        cn=leaf.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        org=leaf.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        if not cn or cn[0].value!=core.field(issuer,'CN') or not org or org[0].value.casefold()!=(core.field(issuer,'O') or '').casefold():
            return (), 'reported_issuer_mismatch'
        candidates={}
        for entry in chain[1:]:
            cert,is_ca,fingerprint,spki=ca_details(entry['Cert'])
            if is_ca:candidates[fingerprint]=(cert,spki)
        def parents(child):
            verified=[]
            for fp,(cert,key) in candidates.items():
                if child.issuer!=cert.subject:continue
                try:child.verify_directly_issued_by(cert)
                except (InvalidSignature,UnsupportedAlgorithm,ValueError,TypeError):continue
                verified.append((fp,cert,key))
            return verified
        immediate=parents(leaf)
        if not immediate:return (), 'no_verified_presented_parent'
        distinct_keys={key for _,_,key in immediate}
        if len(distinct_keys)!=1:return (), 'ambiguous_parent_key'
        def anonymous(key):return hashlib.blake2b(key,key=secret,digest_size=16).hexdigest()
        direct_key=anonymous(next(iter(distinct_keys)))
        direct_cert=anonymous(immediate[0][0]) if len(immediate)==1 else ''
        fp=immediate[0][0].hex().upper() if len(immediate)==1 else ''
        terminal='';length=None
        if len(immediate)==1:
            seen=set();current=immediate[0];depth=0
            while current[0] not in seen:
                seen.add(current[0]);depth+=1
                next_parents=[p for p in parents(current[1]) if p[0]!=current[0]]
                if not next_parents:
                    terminal=anonymous(current[2]);length=depth;break
                if len(next_parents)!=1:break
                current=next_parents[0]
        return (direct_key,direct_cert,fp,terminal,length),'verified'
    except (ValueError,TypeError,IndexError,KeyError,AttributeError,x509.DuplicateExtension,UnsupportedAlgorithm):
        return (), 'decode_error'
