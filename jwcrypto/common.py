# Copyright (C) 2015 JWCrypto Project Contributors - see LICENSE file

import copy
import json
from base64 import urlsafe_b64decode, urlsafe_b64encode
from collections import namedtuple
from collections.abc import MutableMapping

# Padding stripping versions as described in
# RFC 7515 Appendix C


def base64url_encode(payload):
    if not isinstance(payload, bytes):
        payload = payload.encode('utf-8')
    encode = urlsafe_b64encode(payload)
    return encode.decode('utf-8').rstrip('=')


def base64url_decode(payload):
    size = len(payload) % 4
    if size == 2:
        padded = payload + '=='
    elif size == 3:
        padded = payload + '='
    elif size == 0:
        padded = payload
    else:
        raise ValueError('Invalid base64 string')
    decoded = urlsafe_b64decode(padded.encode('utf-8'))
    if base64url_encode(decoded) != payload:
        raise ValueError('Encoding was not canonical')
    return decoded


# JSON encoding/decoding helpers with good defaults

def json_encode(string):
    if isinstance(string, bytes):
        string = string.decode('utf-8')
    return json.dumps(string, separators=(',', ':'), sort_keys=True)


class InvalidJSONData(ValueError):
    """Raised when JSON data is invalid, e.g. duplicate keys."""


def _object_without_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise InvalidJSONData(
                'Duplicate key in JSON object: %r' % (key,))
        obj[key] = value
    return obj


def json_decode(string):
    if isinstance(string, bytes):
        string = string.decode('utf-8')
    return json.loads(
        string, object_pairs_hook=_object_without_duplicates)


class JWException(Exception):
    pass


class InvalidJWAAlgorithm(JWException):
    def __init__(self, message=None):
        msg = 'Invalid JWA Algorithm name'
        if message:
            msg += ' (%s)' % message
        super(InvalidJWAAlgorithm, self).__init__(msg)


class InvalidCEKeyLength(JWException):
    """Invalid CEK Key Length.

    This exception is raised when a Content Encryption Key does not match
    the required length.
    """

    def __init__(self, expected, obtained):
        msg = 'Expected key of length %d bits, got %d' % (expected, obtained)
        super(InvalidCEKeyLength, self).__init__(msg)


class InvalidJWEData(JWException):
    """Invalid JWE Object.

    This exception is raised when the JWE Object is invalid and/or
    improperly formatted.
    """

    def __init__(self, message=None, exception=None):
        msg = None
        if message:
            msg = message
        else:
            msg = 'Unknown Data Verification Failure'
        if exception:
            msg += ' {%s}' % str(exception)
        super(InvalidJWEData, self).__init__(msg)


class InvalidJWSEHeader(JWException):
    """Invalid JWSE Header.

    This exception is raised when a JWS or JWE Header is invalid and/or
    improperly formatted.
    """

    def __init__(self, message=None, exception=None):
        msg = message if message else 'Unknown Header Verification Failure'
        if exception:
            msg += ' {%s}' % str(exception)
        super(InvalidJWSEHeader, self).__init__(msg)


class InvalidJWEOperation(JWException):
    """Invalid JWS Object.

    This exception is raised when a requested operation cannot
    be execute due to unsatisfied conditions.
    """

    def __init__(self, message=None, exception=None):
        msg = None
        if message:
            msg = message
        else:
            msg = 'Unknown Operation Failure'
        if exception:
            msg += ' {%s}' % repr(exception)
        super(InvalidJWEOperation, self).__init__(msg)


class InvalidJWEKeyType(JWException):
    """Invalid JWE Key Type.

    This exception is raised when the provided JWK Key does not match
    the type required by the specified algorithm.
    """

    def __init__(self, expected, obtained):
        msg = 'Expected key type %s, got %s' % (expected, obtained)
        super(InvalidJWEKeyType, self).__init__(msg)


class InvalidJWEKeyLength(JWException):
    """Invalid JWE Key Length.

    This exception is raised when the provided JWK Key does not match
    the length required by the specified algorithm.
    """

    def __init__(self, expected, obtained):
        msg = 'Expected key of length %d, got %d' % (expected, obtained)
        super(InvalidJWEKeyLength, self).__init__(msg)


class InvalidJWSERegOperation(JWException):
    """Invalid JWSE Header Registry Operation.

    This exception is raised when there is an error in trying to add a JW
    Signature or Encryption header to the Registry.
    """

    def __init__(self, message=None, exception=None):
        msg = None
        if message:
            msg = message
        else:
            msg = 'Unknown Operation Failure'
        if exception:
            msg += ' {%s}' % repr(exception)
        super(InvalidJWSERegOperation, self).__init__(msg)


class JWKeyNotFound(JWException):
    """The key needed to complete the operation was not found.

    This exception is raised when a JWKSet is used to perform
    some operation and the key required to successfully complete
    the operation is not found.
    """

    def __init__(self, message=None):
        if message:
            msg = message
        else:
            msg = 'Key Not Found'
        super(JWKeyNotFound, self).__init__(msg)


# JWSE Header Registry definitions

# RFC 7515 - 9.1: JSON Web Signature and Encryption Header Parameters Registry
# HeaderParameters are for both JWS and JWE
JWSEHeaderParameter = namedtuple('Parameter',
                                 'description mustprotect supported check_fn')


class JWSEHeaderRegistry(MutableMapping):
    def __init__(self, init_registry=None):
        if init_registry:
            if isinstance(init_registry, dict):
                self._registry = copy.deepcopy(init_registry)
            else:
                raise InvalidJWSERegOperation('Unknown input type')
        else:
            self._registry = {}

        MutableMapping.__init__(self)

    def check_header(self, h, value):
        if h not in self._registry:
            raise InvalidJWSERegOperation('No header "%s" found in registry'
                                          % h)

        param = self._registry[h]
        if param.check_fn is None:
            return True
        else:
            return param.check_fn(value)

    def __getitem__(self, key):
        return self._registry.__getitem__(key)

    def __iter__(self):
        return self._registry.__iter__()

    def __delitem__(self, key):
        if self._registry[key].mustprotect or \
           self._registry[key].supported:
            raise InvalidJWSERegOperation('Unable to delete protected or '
                                          'supported field')
        else:
            self._registry.__delitem__(key)

    def __setitem__(self, h, jwse_header_param):
        # Check if a header is not supported
        if h in self._registry:
            p = self._registry[h]
            if p.supported:
                raise InvalidJWSERegOperation('Supported header already exists'
                                              ' in registry')
            elif p.mustprotect and not jwse_header_param.mustprotect:
                raise InvalidJWSERegOperation('Header specified should be'
                                              'a protected header')
            else:
                del self._registry[h]

        self._registry[h] = jwse_header_param

    def __len__(self):
        return self._registry.__len__()


def merge_headers(protected, *unprotected, registry=None):
    """Merges protected and unprotected headers and checks for duplicates.

    :param protected: A dict representing the protected header (or None).
    :param unprotected: One or more dicts representing unprotected headers.
    :param registry: Optional JWSEHeaderRegistry to enforce 'mustprotect'.

    :raises InvalidJWSEHeader: If duplicate keys are found or an unprotected
        header contains a parameter that must be protected.
    :return: A dictionary with the merged headers.
    """
    if protected is not None and not isinstance(protected, dict):
        raise InvalidJWSEHeader('Protected header must be a JSON object')
    merged = dict(protected) if protected is not None else {}

    for uh in unprotected:
        if uh is None:
            continue
        if not isinstance(uh, dict):
            raise InvalidJWSEHeader('Unprotected header must be a JSON object')
        for h in list(uh.keys()):
            if registry and h in registry and registry[h].mustprotect:
                raise InvalidJWSEHeader('"%s" must be protected' % h)
            if h in merged:
                raise InvalidJWSEHeader('Duplicate header: "%s"' % h)
            merged[h] = uh[h]

    return merged


def check_crit(merged, protected, registry=None):
    """Validates the 'crit' header according to RFC 7515 / RFC 7516.

    :param merged: A dict with the merged headers.
    :param protected: The protected header dict (or None).
    :param registry: Optional JWSEHeaderRegistry to check support.
    """
    if merged is None:
        return

    if 'crit' not in merged:
        return
    crit = merged['crit']

    if not isinstance(crit, list) or len(crit) == 0:
        raise InvalidJWSEHeader('"crit" header must be a non-empty list')

    if protected is None or 'crit' not in protected:
        raise InvalidJWSEHeader('"crit" must be protected')

    seen = set()
    for k in crit:
        if not isinstance(k, str):
            raise InvalidJWSEHeader('Critical header name must be a string')
        if k == 'crit':
            raise InvalidJWSEHeader('"crit" must not include itself')
        if k in seen:
            raise InvalidJWSEHeader('Duplicate critical header: "%s"' % k)
        seen.add(k)
        if registry is not None:
            if k not in registry:
                raise InvalidJWSEHeader('Unknown critical header: "%s"' % k)
            if not registry[k].supported:
                raise InvalidJWSEHeader(
                    'Unsupported critical header: "%s"' % k)
        if k not in merged:
            raise InvalidJWSEHeader('Missing critical header "%s"' % k)


def validate_headers(merged, registry=None, target=None):
    """Validates merged headers using registry check callbacks.

    :param merged: A dict with the merged headers.
    :param registry: Optional JWSEHeaderRegistry instance.
    :param target: Optional target object (JWS or JWE instance) passed
                   to check_header.
    """
    if merged is None:
        return

    if 'b64' in merged and not isinstance(merged['b64'], bool):
        raise InvalidJWSEHeader('b64 header must be a boolean')

    if registry is not None:
        for hdr in merged:
            if hdr in registry:
                if not registry.check_header(hdr, target):
                    raise InvalidJWSEHeader('Failed header check')


def merge_and_check_headers(protected, *unprotected, registry=None,
                            target=None):
    """Merges headers and runs critical and registry validation."""
    merged = merge_headers(protected, *unprotected, registry=registry)
    check_crit(merged, protected=protected, registry=registry)
    validate_headers(merged, registry=registry, target=target)
    return merged
