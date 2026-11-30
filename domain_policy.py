"""Domain exclusions for VPN proposals; does not modify network routes."""


def excluded_from_vpn(domain):
    if not isinstance(domain, str):
        return False
    name = domain.lower().rstrip(".")
    return name == "ru" or name.endswith(".ru")
