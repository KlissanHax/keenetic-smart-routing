"""Domain exclusions for VPN proposals; does not modify network routes."""


def excluded_from_vpn(domain):
    if not isinstance(domain, str):
        return False
    name = domain.lower().rstrip(".")
    return name == "ru" or name.endswith(".ru")


def onion_name(domain):
    """Tor names require Tor-aware handling, not ordinary DNS probing."""
    if not isinstance(domain, str):
        return False
    name = domain.lower().rstrip('.')
    return name == 'onion' or name.endswith('.onion')


# Cautionary examples, not an exhaustive registry or a blocklist.
SHARED_PLATFORM_SUFFIXES = frozenset({
    'amazonaws.com', 'cloudfront.net', 'azureedge.net', 'azurefd.net',
    'googleapis.com', 'gstatic.com', 'akamaized.net', 'akamaihd.net',
    'fastly.net', 'cloudflare.net',
})

# These names indicate a need for manual review, not known authentication-only hosts.
GAMING_PLATFORM_SUFFIXES = frozenset({
    'bungie.net', 'marathonthegame.com', 'battleye.com', 'ea.com',
    'epicgames.com', 'xbox.com', 'xboxlive.com', 'embark.games',
    'embark-studios.com', 'reachthefinals.com',
})


def shared_platform_scope(domain):
    """Flag possible shared infrastructure; never determine a route."""
    if not isinstance(domain, str):
        return None
    name = domain.lower().rstrip('.')
    for suffix in sorted(SHARED_PLATFORM_SUFFIXES):
        if name == suffix:
            return {'platform': suffix, 'scope': 'whole_platform'}
        if name.endswith('.' + suffix):
            return {'platform': suffix, 'scope': 'specific_subdomain'}
    return None


def gaming_platform_scope(domain):
    """Flag possible game-service scope; never label a domain as login-only."""
    if not isinstance(domain, str):
        return None
    name = domain.lower().rstrip('.')
    for suffix in sorted(GAMING_PLATFORM_SUFFIXES):
        if name == suffix or name.endswith('.' + suffix):
            return {'platform': suffix, 'scope': 'root' if name == suffix else 'subdomain'}
    return None
