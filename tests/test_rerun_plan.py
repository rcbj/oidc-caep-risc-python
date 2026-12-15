# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""A re-run against an application that exists: a single-valued field is SET
(/applications/set), a list value is ADDED (/applications/add).

    python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
for candidate in (HERE, HERE.parent / "scripts"):
    if (candidate / "configure_iya_sts.py").exists():
        sys.path.insert(0, str(candidate))
        break

import configure_iya_sts  # noqa: E402

BASE = "https://sts.example"
FILES = {
    "clientId": "demo-client",
    "redirectUri": "https://localhost:3000/callback",
    "postLogoutRedirectUri": "https://localhost:3000/",
    "scopes": ["openid", "ssf.read"],
    "tokenEndpointAuthMethod": "client_secret_basic",
}


class RerunPlanTests(unittest.TestCase):
    def setUp(self):
        self.exists = [call for call in configure_iya_sts.plan_for(FILES, BASE, "")
                       if call["when"] == "exists"]

    def door_of(self, attribute):
        doors = {call["path"].rsplit("/", 1)[1] for call in self.exists
                 if call["body"]["attribute"] == attribute}
        self.assertEqual(len(doors), 1, attribute)
        return doors.pop()

    def test_the_id_token_algorithm_is_set_not_added(self):
        self.assertEqual(self.door_of("oauthIdTokenSignedResponseAlg"), "set")
        call = next(call for call in self.exists if call["body"]["attribute"] == "oauthIdTokenSignedResponseAlg")
        self.assertEqual(call["body"], {"application": "demo-client",
                                        "attribute": "oauthIdTokenSignedResponseAlg", "value": "RS256"})

    def test_list_values_and_the_auth_method_stay_on_add(self):
        # iya-sts's /applications/add takes oauthTokenEndpointAuthMethod, and /applications/set refuses it.
        for attribute in ("oauthRedirectUri", "oauthPostLogoutRedirectUri", "oauthResponseType",
                          "oauthGrantType", "oauthAllowedScope", "oauthTokenEndpointAuthMethod",
                          "appAllowedProtocol"):
            self.assertEqual(self.door_of(attribute), "add", attribute)


if __name__ == "__main__":
    unittest.main()
