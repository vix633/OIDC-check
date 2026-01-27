#!/usr/bin/env python3
"""
Keycloak OIDC Configuration Checker
====================================

This script enumerates OIDC discovery information from a Keycloak realm
and checks for OIDC best practices.

Usage
-----
```
python check_keycloak_config.py https://keycloak.example.com/auth [--realm <realm>] [--timeout <seconds>]
```

Options
-------
* ``--realm`` – The realm to check. Defaults to ``master``.
* ``--timeout`` – HTTP request timeout in seconds. Defaults to 5.

Dependencies
------------
* ``requests`` – Install with ``pip install requests``.
"""

import argparse
import json
import sys
from urllib.parse import urljoin
from typing import Optional

import requests

def safe_get(url: str, timeout: int = 5) -> Optional[requests.Response]:
    """Perform a GET request with error handling."""
    try:
        resp = requests.get(url, timeout=timeout, allow_redirects=True)
        resp.raise_for_status()
        return resp
    except requests.RequestException:
        return None


def fetch_well_known(url: str, timeout: int) -> tuple[Optional[dict], Optional[str]]:
    """Fetch OIDC well-known configuration."""
    resp = safe_get(url, timeout)
    if resp is None:
        return None, f"Failed to fetch well-known configuration: {url}"
    try:
        return resp.json(), None
    except json.JSONDecodeError:
        return None, f"Invalid JSON from well-known endpoint: {url}"


def check_endpoint_reachable(url: str, timeout: int) -> bool:
    """Check if an endpoint is reachable."""
    return safe_get(url, timeout) is not None


def print_section(title: str, level: int = 1) -> None:
    """Print a formatted section header."""
    if level == 1:
        print(f"\n{title}")
        print("=" * len(title))
    else:
        print(f"\n{title}")
        print("-" * len(title))


def check_oidc_best_practices(config: dict) -> dict:
    """Check OIDC configuration against best practices."""
    checks = {}

    # Check for required OIDC endpoints
    required_endpoints = [
        "token_endpoint",
        "userinfo_endpoint",
        "jwks_uri",
        "authorization_endpoint",
    ]
    checks["required_endpoints"] = {
        ep: ep in config and bool(config[ep]) for ep in required_endpoints
    }

    # Check for OIDC best practices
    checks["best_practices"] = {}

    # PKCE support (RFC 7636)
    checks["best_practices"]["pkce_support"] = (
        config.get("code_challenge_methods_supported") is not None
    )

    # Token introspection
    checks["best_practices"]["token_introspection"] = (
        config.get("introspection_endpoint") is not None
    )

    # Token revocation
    checks["best_practices"]["token_revocation"] = (
        config.get("revocation_endpoint") is not None
    )

    # HTTPS on token endpoint
    token_ep = config.get("token_endpoint", "")
    checks["best_practices"]["token_endpoint_https"] = token_ep.startswith("https://")

    # Issuer is HTTPS
    issuer = config.get("issuer", "")
    checks["best_practices"]["issuer_https"] = issuer.startswith("https://")

    return checks


def print_oidc_endpoints(config: dict, timeout: int) -> None:
    """Enumerate and display all OIDC endpoints."""
    print_section("OIDC Endpoints", level=2)

    endpoints = {
        "authorization_endpoint": "Authorization",
        "token_endpoint": "Token",
        "userinfo_endpoint": "User Info",
        "jwks_uri": "JWKS (Public Keys)",
        "registration_endpoint": "Client Registration",
        "revocation_endpoint": "Token Revocation",
        "introspection_endpoint": "Token Introspection",
        "end_session_endpoint": "Logout / End Session",
        "device_authorization_endpoint": "Device Authorization",
        "pushed_authorization_request_endpoint": "Pushed Authorization Request",
        "backchannel_authentication_endpoint": "CIBA Authentication",
        "check_session_iframe": "Check Session IFrame",
    }

    for key, label in endpoints.items():
        url = config.get(key)
        if url:
            reachable = check_endpoint_reachable(url, timeout)
            status = "✓" if reachable else "✗"
            print(f"  {status} {label:30} {url}")
        else:
            print(f"    {label:30} [not exposed]")


def print_oidc_capabilities(config: dict) -> None:
    """Display OIDC capabilities and supported methods."""
    print_section("OIDC Capabilities", level=2)

    # Response types
    resp_types = config.get("response_types_supported", [])
    if resp_types:
        print(f"\n  Response Types Supported:")
        for rt in resp_types:
            print(f"    • {rt}")

    # Grant types
    grant_types = config.get("grant_types_supported", [])
    if grant_types:
        print(f"\n  Grant Types Supported:")
        for gt in grant_types:
            print(f"    • {gt}")

    # Token endpoint auth methods
    token_auth = config.get("token_endpoint_auth_methods_supported", [])
    if token_auth:
        print(f"\n  Token Endpoint Auth Methods:")
        for method in token_auth:
            print(f"    • {method}")

    # Code challenge methods (PKCE)
    code_challenge = config.get("code_challenge_methods_supported", [])
    if code_challenge:
        print(f"\n  Code Challenge Methods (PKCE):")
        for method in code_challenge:
            print(f"    • {method}")

    # Signing algorithms
    sig_algs = config.get("id_token_signing_alg_values_supported", [])
    if sig_algs:
        print(f"\n  ID Token Signing Algorithms:")
        for alg in sig_algs:
            print(f"    • {alg}")

    # Claim types
    claim_types = config.get("claim_types_supported", [])
    if claim_types:
        print(f"\n  Claim Types Supported:")
        for ct in claim_types:
            print(f"    • {ct}")

    # Response modes
    response_modes = config.get("response_modes_supported", [])
    if response_modes:
        print(f"\n  Response Modes:")
        for mode in response_modes:
            print(f"    • {mode}")


def print_best_practices_check(checks: dict) -> None:
    """Display best practices check results."""
    print_section("OIDC Best Practices", level=2)

    # Required endpoints
    required = checks["required_endpoints"]
    print("\n  Required Endpoints:")
    all_present = True
    for endpoint, present in required.items():
        status = "✓" if present else "✗"
        ep_name = endpoint.replace("_endpoint", "").replace("_", " ").title()
        print(f"    {status} {ep_name}")
        if not present:
            all_present = False

    if all_present:
        print(f"\n    ✓ All required OIDC endpoints are present")
    else:
        print(f"\n    ✗ Some required endpoints are missing")

    # Best practices
    practices = checks["best_practices"]
    print("\n  Best Practices:")
    for practice, supported in practices.items():
        status = "✓" if supported else "✗"
        practice_label = practice.replace("_", " ").title()
        print(f"    {status} {practice_label}")


def print_issuer_info(config: dict) -> None:
    """Display issuer information."""
    print_section("Server Information", level=2)

    issuer = config.get("issuer", "")
    if issuer:
        print(f"\n  Issuer: {issuer}")

    subject_types = config.get("subject_types_supported", [])
    if subject_types:
        print(f"  Subject Types: {', '.join(subject_types)}")

    userinfo_signing = config.get("userinfo_signing_alg_values_supported", [])
    if userinfo_signing:
        print(f"  UserInfo Signing Algorithms: {', '.join(userinfo_signing)}")

    # CIBA support
    if config.get("backchannel_authentication_endpoint"):
        print(f"  ✓ CIBA (Backchannel Authentication) supported")

    # Device flow support
    if config.get("device_authorization_endpoint"):
        print(f"  ✓ Device Authorization Flow supported")

    # PAR support
    if config.get("pushed_authorization_request_endpoint"):
        print(f"  ✓ Pushed Authorization Requests (PAR) supported")
        if config.get("require_pushed_authorization_requests"):
            print(f"  ✓ PAR is required")

    # Session management
    if config.get("check_session_iframe"):
        print(f"  ✓ Session Management (check_session_iframe) supported")

    if config.get("backchannel_logout_supported"):
        print(f"  ✓ Backchannel Logout supported")


def main():
    parser = argparse.ArgumentParser(
        description="Enumerate OIDC discovery information and check best practices."
    )
    parser.add_argument("base_url", help="Keycloak base URL (e.g. https://keycloak.example.com/auth)")
    parser.add_argument(
        "--realm", default="master", help="Realm to check (default: master)"
    )
    parser.add_argument(
        "--timeout", type=int, default=5, help="HTTP timeout in seconds (default: 5)"
    )

    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    realm = args.realm
    timeout = args.timeout

    # Construct URLs
    realm_url = urljoin(base + "/", f"realms/{realm}")
    well_known_url = urljoin(realm_url + "/", ".well-known/openid-configuration")

    # Print header
    print("\nKeycloak OIDC Configuration Checker")
    print("=" * 40)
    print(f"Base URL:  {base}")
    print(f"Realm:     {realm}")
    print(f"Realm URL: {realm_url}")

    # Fetch well-known configuration
    print("\nFetching OIDC discovery document...")
    config, err = fetch_well_known(well_known_url, timeout)
    if err:
        print(f"✗ {err}")
        sys.exit(1)

    print("✓ OIDC discovery document fetched successfully")

    # Display results and Check best practices
    if config is not None:
        print_issuer_info(config)
        print_oidc_endpoints(config, timeout)
        print_oidc_capabilities(config)
        checks = check_oidc_best_practices(config)
        print_best_practices_check(checks)

    print("\n" + "=" * 40)
    print("Check complete.\n")


if __name__ == "__main__":
    main()
