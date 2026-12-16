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


# User-facing checks for recovery only. No claim about the role of a specific host.
SERVICE_CHECKS = (
    (('googlevideo.com', 'youtube.com', 'youtu.be', 'ytimg.com', 'netflix.com', 'nflxvideo.net'),
     'Проверьте запуск и переключение видео, затем несколько минут воспроизведения в нужном качестве.'),
    (('discord.com', 'discord.gg', 'discord.media', 'discordapp.com', 'discordapp.net'),
     'Проверьте вход в голосовой канал и звук в обе стороны.'),
    (('whatsapp.com', 'whatsapp.net', 'telegram.org', 't.me'),
     'Проверьте отправку нового сообщения и загрузку медиа на телефоне.'),
    (('openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com'),
     'Проверьте вход, загрузку истории и получение нового ответа.'),
    (('login.live.com', 'login.microsoftonline.com'),
     'Проверьте вход в нужное приложение и обновление сеанса.'),
)


def service_check(domain):
    """Return a manual check for services whose root page is insufficient."""
    if gaming_platform_scope(domain):
        return 'Для игры проверьте вход, обновления и подключение к матчу отдельно.'
    if shared_platform_scope(domain):
        return 'Общая платформа. Изменение может затронуть другие сервисы.'
    if isinstance(domain, str):
        name = domain.lower().rstrip('.')
        for suffixes, instruction in SERVICE_CHECKS:
            if any(name == suffix or name.endswith('.' + suffix) for suffix in suffixes):
                return instruction
    return None


def read_protected(path):
    """Load an optional local cleanup policy. A broken or empty policy fails closed."""
    if path is None:
        return frozenset()
    from export_selection import domain_name
    from inventory_diff import read_bounded_file
    content = read_bounded_file(path, 256 * 1024, require_stable=True).decode('utf-8-sig')
    entries = [line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith('#')]
    if not 1 <= len(entries) <= 1000:
        raise ValueError('expected one to 1000 protected entries')
    return ProtectedDomains(domain_name(entry) for entry in entries)


class ProtectedDomains(frozenset):
    """Keep the original names for digests and a small index for parent checks."""
    def __init__(self, names):
        self.reversed_names = tuple(sorted(name[::-1] + '.' for name in self))


def protected_scope(name, protected):
    if not protected:
        return False
    if not isinstance(protected, ProtectedDomains):
        protected = ProtectedDomains(protected)
    from bisect import bisect_left
    suffix = name
    while suffix:
        if suffix in protected:
            return True
        suffix = suffix.partition('.')[2]
    prefix = name[::-1] + '.'
    keys = protected.reversed_names
    index = bisect_left(keys, prefix)
    return index < len(keys) and keys[index].startswith(prefix)
