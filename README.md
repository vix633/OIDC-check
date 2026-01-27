# Keycloak OIDC Configuration Checker

Enumerate OIDC discovery information from a Keycloak realm and validate OIDC best practices.

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
python check_keycloak_config.py <base-url> [--realm <realm>] [--timeout <seconds>]
```

Examples:
```bash
# Check master realm
python check_keycloak_config.py https://keycloak.example.com/auth

# Check specific realm
python check_keycloak_config.py https://keycloak.example.com/auth --realm myapp
```

## Features

- OIDC endpoint discovery and reachability checks
- Supported capabilities (response types, grant types, algorithms)
- OIDC best practices validation
- Advanced features detection (CIBA, Device Flow, PAR, Backchannel Logout)

## Requirements

- Python 3.8+
- requests 2.28.0+
