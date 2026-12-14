# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Reads a configuration file and says whether it names a confidential client. It does not print secrets."""

import sys

from .config import read_config_file
from .errors import OidcError


def usage():
    return """oidc-caep-risc — a confidential OpenID Connect client

Usage
  oidc-caep-risc check --config <file>   read the file and print the client, without its secret
  oidc-caep-risc generate-encryption-keys --out <file> [--alg <alg>]...
                                          write new private JWE decryption keys (a JWK Set, mode 0600)
                                          for encryptionKeys and print the public JWK Set to register;
                                          default --alg RSA-OAEP-256 and ECDH-ES
  oidc-caep-risc help

The library is RelyingParty, imported from oidc_caep_risc."""


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    command = argv[0] if argv else "help"
    if command in ("help", "--help", "-h"):
        print(usage())
        return 0
    if command == "generate-encryption-keys":
        return _generate_encryption_keys(argv[1:])
    if command != "check":
        print(f"unknown command {command}\n{usage()}", file=sys.stderr)
        return 1
    try:
        at = argv.index("--config")
    except ValueError:
        at = -1
    file = argv[at + 1] if at >= 0 and at + 1 < len(argv) else None
    if not file:
        print(f"check needs --config <file>\n{usage()}", file=sys.stderr)
        return 1
    try:
        config = read_config_file(file)
    except OidcError as err:
        print(err, file=sys.stderr)
        return 1
    metadata = config.get("metadataUrl") or (config.get("metadata") or {}).get("issuer") or "(file)"
    print(f"client_id:  {config['clientId']}")
    print(f"auth:       {config['tokenEndpointAuthMethod']}")
    print(f"redirect:   {config['redirectUri']}")
    print(f"scopes:     {config['scopes']}")
    print(f"metadata:   {metadata}")
    print(f"secret:     {'present' if config.get('clientSecret') else 'absent'}")
    print(f"par:        {config['par']}")
    print(f"dpop:       {config['dpop']}{' (dpopKey given)' if config.get('dpopKeyPem') else ''}")
    print(f"id token:   {config.get('idTokenSignedResponseAlg') or ', '.join(config['idTokenSigningAlgs'])}")
    print(f"tls ca:     {'present' if config.get('tlsCa') else 'absent'}")
    print(f"ssf:        {(config.get('ssf') or {}).get('transmitter') or 'not configured'}")
    return 0


def _generate_encryption_keys(args):
    import json
    import os

    from .jwe import KEY_MANAGEMENT_ALGS, generate_key, public_jwk

    algs, out, index = [], None, 0
    while index < len(args):
        if args[index] in ("--alg", "--out") and index + 1 < len(args):
            if args[index] == "--alg":
                algs.append(args[index + 1])
            else:
                out = args[index + 1]
            index += 2
            continue
        print(f"unknown argument {args[index]}\n{usage()}", file=sys.stderr)
        return 1
    if not out:
        print(f"generate-encryption-keys needs --out <file>\n{usage()}", file=sys.stderr)
        return 1
    if os.path.exists(out):
        print(f"{out} exists; it is left alone", file=sys.stderr)
        return 1
    for alg in algs:
        if alg not in KEY_MANAGEMENT_ALGS:
            print(f"--alg {alg} is not one of {', '.join(KEY_MANAGEMENT_ALGS)}", file=sys.stderr)
            return 1
    keys = [generate_key(alg) for alg in (algs or ["RSA-OAEP-256", "ECDH-ES"])]
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps({"keys": keys}, indent=2) + "\n")
    print(json.dumps({"keys": [public_jwk(key) for key in keys]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
