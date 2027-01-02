# Copyright (C) 2015  JWCrypto Project Contributors - see LICENSE file

import importlib.resources
import typing
import unittest

from jwcrypto.common import base64url_decode, base64url_encode
from jwcrypto.common import json_decode, json_encode
from jwcrypto.jwe import JWE
from jwcrypto.jwk import JWK, JWKSet
from jwcrypto.jws import JWS
from jwcrypto.jwt import JWT


class TestTypingAnnotations(unittest.TestCase):

    def test_py_typed_marker_present(self):
        # PEP 561 marker so type checkers discover inline annotations.
        package = importlib.resources.files('jwcrypto')
        marker = package.joinpath('py.typed')
        self.assertTrue(marker.is_file())

    def test_common_public_api_annotations(self):
        hints = typing.get_type_hints(base64url_encode)
        self.assertEqual(hints['payload'], typing.Union[bytes, str])
        self.assertIs(hints['return'], str)

        hints = typing.get_type_hints(base64url_decode)
        self.assertIs(hints['payload'], str)
        self.assertIs(hints['return'], bytes)

        hints = typing.get_type_hints(json_encode)
        self.assertEqual(hints['return'], str)

        hints = typing.get_type_hints(json_decode)
        self.assertEqual(hints['string'], typing.Union[str, bytes])

    def test_jwk_public_api_annotations(self):
        hints = typing.get_type_hints(JWK.generate)
        self.assertIs(hints['return'], JWK)

        hints = typing.get_type_hints(JWK.export)
        self.assertIs(hints['private_key'], bool)
        self.assertIs(hints['as_dict'], bool)

        hints = typing.get_type_hints(JWKSet.get_key)
        self.assertIs(hints['kid'], str)
        self.assertIs(hints['return'], JWK)

    def test_jws_jwe_jwt_public_api_annotations(self):
        hints = typing.get_type_hints(JWS.serialize)
        self.assertIs(hints['compact'], bool)
        self.assertIs(hints['return'], str)

        hints = typing.get_type_hints(JWS.verify)
        self.assertIn('key', hints)

        hints = typing.get_type_hints(JWE.serialize)
        self.assertIs(hints['compact'], bool)
        self.assertIs(hints['return'], str)

        hints = typing.get_type_hints(JWT.serialize)
        self.assertIs(hints['compact'], bool)
        self.assertIs(hints['return'], str)

        hints = typing.get_type_hints(JWT.__init__)
        self.assertIn('expected_type', hints)
        self.assertIn('strict_serialization', hints)
