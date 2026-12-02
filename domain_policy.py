"""Domain exclusions for VPN proposals; does not modify network routes."""


def excluded_from_vpn(domain):
    if not isinstance(domain, str):
        return False
    name = domain.lower().rstrip(".")
    return name == "ru" or name.endswith(".ru")


# Cautionary examples, not an exhaustive registry or a blocklist.
SHARED_PLATFORM_SUFFIXES = frozenset({
    'amazonaws.com', 'cloudfront.net', 'azureedge.net', 'azurefd.net',
    'googleapis.com', 'gstatic.com', 'akamaized.net', 'akamaihd.net',
    'fastly.net', 'cloudflare.net',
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
