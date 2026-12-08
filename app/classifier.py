"""Site, app, and service classifier for domains, IPs, and ports."""

from __future__ import annotations

import ipaddress

from .models import SiteIdentity

# Curated mapping from domain suffix -> (Friendly Name, Category, Accent Color)
DOMAIN_SERVICES: dict[str, tuple[str, str, str]] = {
    # Streaming & Media
    "youtube.com": ("YouTube", "Streaming", "#ef4444"),
    "googlevideo.com": ("YouTube", "Streaming", "#ef4444"),
    "ytimg.com": ("YouTube", "Streaming", "#ef4444"),
    "youtu.be": ("YouTube", "Streaming", "#ef4444"),
    "youtubei.googleapis.com": ("YouTube", "Streaming", "#ef4444"),
    "netflix.com": ("Netflix", "Streaming", "#dc2626"),
    "nflxvideo.net": ("Netflix", "Streaming", "#dc2626"),
    "nflximg.net": ("Netflix", "Streaming", "#dc2626"),
    "nflxext.com": ("Netflix", "Streaming", "#dc2626"),
    "nflxso.net": ("Netflix", "Streaming", "#dc2626"),
    "twitch.tv": ("Twitch", "Streaming", "#9333ea"),
    "ttvnw.net": ("Twitch", "Streaming", "#9333ea"),
    "jtvnw.net": ("Twitch", "Streaming", "#9333ea"),
    "spotify.com": ("Spotify", "Música", "#22c55e"),
    "scdn.co": ("Spotify", "Música", "#22c55e"),
    "spotifycdn.com": ("Spotify", "Música", "#22c55e"),
    "globo.com": ("Globo / Globoplay", "Streaming", "#f97316"),
    "glbimg.com": ("Globo / Globoplay", "Streaming", "#f97316"),
    "globoplay.com": ("Globo / Globoplay", "Streaming", "#f97316"),
    "primevideo.com": ("Prime Video", "Streaming", "#0ea5e9"),
    "disneyplus.com": ("Disney+", "Streaming", "#2563eb"),
    "bamgrid.com": ("Disney+", "Streaming", "#2563eb"),
    "hbomax.com": ("Max", "Streaming", "#6366f1"),
    "max.com": ("Max", "Streaming", "#6366f1"),
    "soundcloud.com": ("SoundCloud", "Música", "#f97316"),
    "deezer.com": ("Deezer", "Música", "#a855f7"),
    # Mensagens & Social
    "whatsapp.net": ("WhatsApp", "Mensagens", "#22c55e"),
    "whatsapp.com": ("WhatsApp", "Mensagens", "#22c55e"),
    "wa.me": ("WhatsApp", "Mensagens", "#22c55e"),
    "discord.com": ("Discord", "Mensagens", "#5865f2"),
    "discordapp.com": ("Discord", "Mensagens", "#5865f2"),
    "discordapp.net": ("Discord", "Mensagens", "#5865f2"),
    "discord.gg": ("Discord", "Mensagens", "#5865f2"),
    "discord.media": ("Discord", "Mensagens", "#5865f2"),
    "telegram.org": ("Telegram", "Mensagens", "#38bdf8"),
    "t.me": ("Telegram", "Mensagens", "#38bdf8"),
    "tdesktop.com": ("Telegram", "Mensagens", "#38bdf8"),
    "signal.org": ("Signal", "Mensagens", "#3b82f6"),
    "instagram.com": ("Instagram", "Social", "#ec4899"),
    "cdninstagram.com": ("Instagram", "Social", "#ec4899"),
    "facebook.com": ("Facebook / Meta", "Social", "#3b82f6"),
    "fbcdn.net": ("Facebook / Meta", "Social", "#3b82f6"),
    "fbsbx.com": ("Facebook / Meta", "Social", "#3b82f6"),
    "meta.com": ("Meta", "Social", "#3b82f6"),
    "threads.net": ("Threads", "Social", "#ec4899"),
    "tiktok.com": ("TikTok", "Social", "#f43f5e"),
    "tiktokcdn.com": ("TikTok", "Social", "#f43f5e"),
    "tiktokv.com": ("TikTok", "Social", "#f43f5e"),
    "byteoversea.com": ("TikTok", "Social", "#f43f5e"),
    "x.com": ("X / Twitter", "Social", "#94a3b8"),
    "twitter.com": ("X / Twitter", "Social", "#94a3b8"),
    "twimg.com": ("X / Twitter", "Social", "#94a3b8"),
    "reddit.com": ("Reddit", "Social", "#f97316"),
    "redd.it": ("Reddit", "Social", "#f97316"),
    "redditmedia.com": ("Reddit", "Social", "#f97316"),
    "redditstatic.com": ("Reddit", "Social", "#f97316"),
    "linkedin.com": ("LinkedIn", "Social", "#0284c7"),
    "licdn.com": ("LinkedIn", "Social", "#0284c7"),
    "pinterest.com": ("Pinterest", "Social", "#e11d48"),
    "pinimg.com": ("Pinterest", "Social", "#e11d48"),
    # IA & Dev
    "openai.com": ("ChatGPT / OpenAI", "IA", "#10b981"),
    "chatgpt.com": ("ChatGPT / OpenAI", "IA", "#10b981"),
    "oaistatic.com": ("ChatGPT / OpenAI", "IA", "#10b981"),
    "oaiusercontent.com": ("ChatGPT / OpenAI", "IA", "#10b981"),
    "anthropic.com": ("Claude / Anthropic", "IA", "#d97706"),
    "claude.ai": ("Claude / Anthropic", "IA", "#d97706"),
    "gemini.google.com": ("Google Gemini", "IA", "#3b82f6"),
    "generativelanguage.googleapis.com": ("Gemini API", "IA", "#3b82f6"),
    "perplexity.ai": ("Perplexity AI", "IA", "#14b8a6"),
    "huggingface.co": ("Hugging Face", "IA", "#eab308"),
    "github.com": ("GitHub", "Dev", "#8b5cf6"),
    "githubusercontent.com": ("GitHub", "Dev", "#8b5cf6"),
    "githubassets.com": ("GitHub", "Dev", "#8b5cf6"),
    "ghcr.io": ("GitHub Container Registry", "Dev", "#8b5cf6"),
    "gitlab.com": ("GitLab", "Dev", "#f97316"),
    "bitbucket.org": ("Bitbucket", "Dev", "#2563eb"),
    "docker.io": ("Docker Hub", "Dev", "#0ea5e9"),
    "docker.com": ("Docker", "Dev", "#0ea5e9"),
    "npmjs.org": ("npm", "Dev", "#ef4444"),
    "npmjs.com": ("npm", "Dev", "#ef4444"),
    "pypi.org": ("PyPI", "Dev", "#3b82f6"),
    "pythonhosted.org": ("PyPI", "Dev", "#3b82f6"),
    "stackoverflow.com": ("Stack Overflow", "Dev", "#f59e0b"),
    "sstatic.net": ("Stack Overflow", "Dev", "#f59e0b"),
    "visualstudio.com": ("VS Code / Visual Studio", "Dev", "#0284c7"),
    "vscode.dev": ("VS Code", "Dev", "#0284c7"),
    "vercel.com": ("Vercel", "Dev", "#a1a1aa"),
    "vercel.app": ("Vercel", "Dev", "#a1a1aa"),
    # Google / Microsoft / Apple
    "google.com": ("Google", "Busca & Web", "#3b82f6"),
    "google.com.br": ("Google Brasil", "Busca & Web", "#3b82f6"),
    "googleapis.com": ("Google APIs", "Cloud", "#3b82f6"),
    "gstatic.com": ("Google Static", "Cloud", "#3b82f6"),
    "googleusercontent.com": ("Google Cloud", "Cloud", "#3b82f6"),
    "1e100.net": ("Google", "Cloud", "#3b82f6"),
    "gmail.com": ("Gmail", "Trabalho", "#ef4444"),
    "teams.microsoft.com": ("Microsoft Teams", "Trabalho", "#6366f1"),
    "microsoft.com": ("Microsoft", "Tech", "#0ea5e9"),
    "msedge.net": ("Microsoft Edge / CDN", "Tech", "#0ea5e9"),
    "azure.com": ("Microsoft Azure", "Cloud", "#0284c7"),
    "office.com": ("Microsoft 365", "Trabalho", "#ea580c"),
    "office365.com": ("Microsoft 365", "Trabalho", "#ea580c"),
    "live.com": ("Microsoft Live", "Tech", "#0ea5e9"),
    "windowsupdate.com": ("Windows Update", "Sistema", "#0ea5e9"),
    "apple.com": ("Apple", "Tech", "#a1a1aa"),
    "icloud.com": ("iCloud", "Cloud", "#38bdf8"),
    "mzstatic.com": ("Apple Media", "Tech", "#a1a1aa"),
    "aaplimg.com": ("Apple CDN", "Tech", "#a1a1aa"),
    # Cloud & CDN
    "cloudflare.com": ("Cloudflare", "Cloud / CDN", "#f97316"),
    "cloudflare-dns.com": ("Cloudflare DNS", "DNS", "#f97316"),
    "cloudflareinsights.com": ("Cloudflare", "Cloud / CDN", "#f97316"),
    "workers.dev": ("Cloudflare Workers", "Cloud / CDN", "#f97316"),
    "amazonaws.com": ("AWS", "Cloud / CDN", "#f59e0b"),
    "cloudfront.net": ("AWS CloudFront", "Cloud / CDN", "#f59e0b"),
    "awsstatic.com": ("AWS", "Cloud / CDN", "#f59e0b"),
    "fastly.net": ("Fastly CDN", "Cloud / CDN", "#ef4444"),
    "fastlylb.net": ("Fastly CDN", "Cloud / CDN", "#ef4444"),
    "akamaitechnologies.com": ("Akamai CDN", "Cloud / CDN", "#0284c7"),
    "akamaihd.net": ("Akamai CDN", "Cloud / CDN", "#0284c7"),
    "edgesuite.net": ("Akamai CDN", "Cloud / CDN", "#0284c7"),
    "digitalocean.com": ("DigitalOcean", "Cloud / CDN", "#0080ff"),
    "tailscale.com": ("Tailscale", "VPN / Rede", "#64748b"),
    # Trabalho & Produtividade
    "slack.com": ("Slack", "Trabalho", "#a855f7"),
    "slack-edge.com": ("Slack", "Trabalho", "#a855f7"),
    "zoom.us": ("Zoom", "Trabalho", "#2563eb"),
    "notion.so": ("Notion", "Trabalho", "#a1a1aa"),
    "figma.com": ("Figma", "Trabalho", "#ec4899"),
    "atlassian.com": ("Atlassian / Jira", "Trabalho", "#2563eb"),
    "trello.com": ("Trello", "Trabalho", "#0284c7"),
    "dropbox.com": ("Dropbox", "Cloud", "#2563eb"),
    "canva.com": ("Canva", "Trabalho", "#06b6d4"),
    # Games
    "steampowered.com": ("Steam", "Games", "#1d4ed8"),
    "steamcontent.com": ("Steam", "Games", "#1d4ed8"),
    "steamstatic.com": ("Steam", "Games", "#1d4ed8"),
    "steamcommunity.com": ("Steam", "Games", "#1d4ed8"),
    "epicgames.com": ("Epic Games", "Games", "#64748b"),
    "unrealengine.com": ("Epic Games", "Games", "#64748b"),
    "riotgames.com": ("Riot Games", "Games", "#dc2626"),
    "leagueoflegends.com": ("League of Legends", "Games", "#dc2626"),
    "valorant.com": ("Valorant", "Games", "#dc2626"),
    "roblox.com": ("Roblox", "Games", "#ef4444"),
    "rbxcdn.com": ("Roblox", "Games", "#ef4444"),
    "minecraft.net": ("Minecraft", "Games", "#22c55e"),
    "xboxlive.com": ("Xbox Live", "Games", "#16a34a"),
    "playstation.net": ("PlayStation", "Games", "#2563eb"),
    # Brasil, Bancos & E-commerce
    "mercadolivre.com.br": ("Mercado Livre", "E-commerce", "#eab308"),
    "mercadolibre.com": ("Mercado Livre", "E-commerce", "#eab308"),
    "mlstatic.com": ("Mercado Livre", "E-commerce", "#eab308"),
    "nubank.com.br": ("Nubank", "Banco", "#9333ea"),
    "itau.com.br": ("Itaú", "Banco", "#ea580c"),
    "bradesco.com.br": ("Bradesco", "Banco", "#dc2626"),
    "bb.com.br": ("Banco do Brasil", "Banco", "#eab308"),
    "santander.com.br": ("Santander", "Banco", "#ef4444"),
    "caixa.gov.br": ("Caixa", "Banco", "#2563eb"),
    "inter.co": ("Banco Inter", "Banco", "#f97316"),
    "amazon.com.br": ("Amazon Brasil", "E-commerce", "#f59e0b"),
    "amazon.com": ("Amazon", "E-commerce", "#f59e0b"),
    "shopee.com.br": ("Shopee", "E-commerce", "#f97316"),
    "shopeemobile.com": ("Shopee", "E-commerce", "#f97316"),
    "aliexpress.com": ("AliExpress", "E-commerce", "#ef4444"),
    "magazineluiza.com.br": ("Magalu", "E-commerce", "#0284c7"),
    "magalu.com.br": ("Magalu", "E-commerce", "#0284c7"),
    "ifood.com.br": ("iFood", "Delivery", "#ef4444"),
    "uber.com": ("Uber", "Mobilidade", "#94a3b8"),
    "uol.com.br": ("UOL", "Portal", "#f59e0b"),
    "imguol.com": ("UOL", "Portal", "#f59e0b"),
    "terra.com.br": ("Terra", "Portal", "#f97316"),
    "gov.br": ("Gov.br", "Governo", "#22c55e"),
    "wikipedia.org": ("Wikipedia", "Referência", "#94a3b8"),
    "wikimedia.org": ("Wikipedia", "Referência", "#94a3b8"),
    # Linux / Distros
    "ubuntu.com": ("Ubuntu", "Sistema", "#f97316"),
    "debian.org": ("Debian", "Sistema", "#e11d48"),
    "fedoraproject.org": ("Fedora", "Sistema", "#3b82f6"),
    "archlinux.org": ("Arch Linux", "Sistema", "#0ea5e9"),
}

KNOWN_IPS: dict[str, tuple[str, str, str]] = {
    "1.1.1.1": ("Cloudflare DNS", "DNS", "#f97316"),
    "1.0.0.1": ("Cloudflare DNS", "DNS", "#f97316"),
    "2606:4700:4700::1111": ("Cloudflare DNS", "DNS", "#f97316"),
    "2606:4700:4700::1001": ("Cloudflare DNS", "DNS", "#f97316"),
    "8.8.8.8": ("Google DNS", "DNS", "#3b82f6"),
    "8.8.4.4": ("Google DNS", "DNS", "#3b82f6"),
    "2001:4860:4860::8888": ("Google DNS", "DNS", "#3b82f6"),
    "2001:4860:4860::8844": ("Google DNS", "DNS", "#3b82f6"),
    "9.9.9.9": ("Quad9 DNS", "DNS", "#06b6d4"),
    "149.112.112.112": ("Quad9 DNS", "DNS", "#06b6d4"),
    "208.67.222.222": ("OpenDNS", "DNS", "#f59e0b"),
    "208.67.220.220": ("OpenDNS", "DNS", "#f59e0b"),
    "224.0.0.251": ("mDNS (Multicast)", "Rede Local", "#64748b"),
    "ff02::fb": ("mDNS (Multicast)", "Rede Local", "#64748b"),
    "239.255.255.250": ("SSDP / UPnP", "Rede Local", "#64748b"),
    "ff02::c": ("SSDP / UPnP", "Rede Local", "#64748b"),
    "255.255.255.255": ("Broadcast LAN", "Rede Local", "#64748b"),
}

KNOWN_NETWORKS: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, str, str]] = [
    (ipaddress.ip_network("100.64.0.0/10"), "Tailscale / CGNAT", "VPN / Rede", "#64748b"),
    (ipaddress.ip_network("172.17.0.0/16"), "Rede Docker", "Rede Local", "#0ea5e9"),
    (ipaddress.ip_network("169.254.169.254/32"), "Cloud Metadata", "Cloud", "#f59e0b"),
]

WELL_KNOWN_PORTS: dict[int, tuple[str, str, str]] = {
    22: ("SSH", "Acesso Remoto", "#14b8a6"),
    53: ("Servidor DNS", "DNS", "#06b6d4"),
    67: ("DHCP", "Rede Local", "#64748b"),
    68: ("DHCP", "Rede Local", "#64748b"),
    80: ("Web HTTP", "Web", "#38bdf8"),
    123: ("NTP (Horário)", "Infra", "#64748b"),
    443: ("Web HTTPS", "Web", "#3b82f6"),
    445: ("SMB / Arquivos", "Rede Local", "#64748b"),
    1883: ("MQTT", "IoT", "#a855f7"),
    3306: ("MySQL", "Banco de Dados", "#0284c7"),
    3389: ("RDP", "Acesso Remoto", "#14b8a6"),
    5353: ("mDNS", "Rede Local", "#64748b"),
    5432: ("PostgreSQL", "Banco de Dados", "#0284c7"),
    6379: ("Redis", "Banco de Dados", "#ef4444"),
    8080: ("HTTP Alternativo", "Web", "#38bdf8"),
    8443: ("HTTPS Alternativo", "Web", "#3b82f6"),
    51820: ("WireGuard VPN", "VPN / Rede", "#64748b"),
}

TWO_LEVEL_PUBLIC_SUFFIXES = frozenset({
    "com.br", "org.br", "net.br", "gov.br", "edu.br", "mil.br", "art.br", "dev.br",
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp",
    "com.ar", "com.mx", "com.co", "com.pt", "co.in",
})


def normalize_hostname(hostname: str) -> str:
    return hostname.strip().rstrip(".").lower()


def extract_literal_ip(value: str) -> str | None:
    """Extract canonical IP string if value is a literal IPv4/IPv6 (with optional :port/brackets)."""
    raw = value.strip().rstrip(".")
    if not raw:
        return None

    if raw.startswith("["):
        end_idx = raw.find("]")
        if end_idx == -1:
            return None
        inside = raw[1:end_idx]
        rest = raw[end_idx + 1 :]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return None
        ip_candidate = inside.split("%", 1)[0]
        try:
            return str(ipaddress.ip_address(ip_candidate))
        except ValueError:
            return None

    ip_candidate = raw.split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(ip_candidate))
    except ValueError:
        pass

    if raw.count(":") == 1:
        host_part, _, port_part = raw.rpartition(":")
        if port_part.isdigit():
            try:
                return str(ipaddress.ip_address(host_part))
            except ValueError:
                return None

    return None


def extract_registrable_domain(hostname: str) -> str:
    """Return eTLD+1 for clean display of unknown domains."""
    literal_ip = extract_literal_ip(hostname)
    if literal_ip is not None:
        return literal_ip
    clean = normalize_hostname(hostname)
    if not clean:
        return ""
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    last_two = ".".join(parts[-2:])
    if last_two in TWO_LEVEL_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


class SiteClassifier:
    """Classifies hostnames, IPs, and ports into human-readable site/service identities."""

    def classify(
        self,
        hostname: str = "",
        ip: str = "",
        port: int | None = None,
        protocol: str = "",
        source: str = "",
    ) -> SiteIdentity:
        literal_host_ip = extract_literal_ip(hostname)
        if literal_host_ip is not None:
            clean_host = ""
            if not ip.strip():
                ip = literal_host_ip
            if source in {"SNI", "HTTP", "DNS", "Domínio"}:
                source = ""
        else:
            clean_host = normalize_hostname(hostname)

        if clean_host:
            matched = self._match_domain(clean_host)
            if matched:
                name, category, color = matched
                return SiteIdentity(
                    name=name,
                    hostname=clean_host,
                    category=category,
                    color=color,
                    source=source or "Domínio",
                )
            base_domain = extract_registrable_domain(clean_host)
            return SiteIdentity(
                name=base_domain or clean_host,
                hostname=clean_host,
                category="Web / Domínio",
                color="#38bdf8",
                source=source or "Domínio",
            )

        raw_ip = ip.strip()
        clean_ip = (extract_literal_ip(raw_ip) or raw_ip) if raw_ip else ""
        if clean_ip:
            known = KNOWN_IPS.get(clean_ip)
            if known:
                return SiteIdentity(
                    name=known[0],
                    hostname=clean_ip,
                    category=known[1],
                    color=known[2],
                    source=source or "IP Conhecido",
                )
            ip_obj = self._parse_ip(clean_ip)
            if ip_obj is not None:
                for net, name, cat, color in KNOWN_NETWORKS:
                    if ip_obj in net:
                        return SiteIdentity(
                            name=name,
                            hostname=clean_ip,
                            category=cat,
                            color=color,
                            source=source or "Rede",
                        )
                if ip_obj.is_loopback:
                    return SiteIdentity(
                        name="Localhost",
                        hostname=clean_ip,
                        category="Rede Local",
                        color="#64748b",
                        source=source or "IP Local",
                    )
                if ip_obj.is_multicast:
                    return SiteIdentity(
                        name="Multicast",
                        hostname=clean_ip,
                        category="Rede Local",
                        color="#64748b",
                        source=source or "IP Multicast",
                    )

        if port is not None and port in WELL_KNOWN_PORTS:
            name, category, color = WELL_KNOWN_PORTS[port]
            label = f"{name} ({clean_ip})" if clean_ip else name
            return SiteIdentity(
                name=label,
                hostname=clean_ip,
                category=category,
                color=color,
                source=source or f"Porta {port}",
            )

        if clean_ip:
            ip_obj = self._parse_ip(clean_ip)
            if ip_obj is not None and (ip_obj.is_private or ip_obj.is_link_local):
                return SiteIdentity(
                    name=f"Rede Local ({clean_ip})",
                    hostname=clean_ip,
                    category="Rede Local",
                    color="#64748b",
                    source=source or "IP Privado",
                )

        if clean_ip:
            return SiteIdentity(
                name=clean_ip,
                hostname=clean_ip,
                category=protocol or "IP Externo",
                color="#64748b",
                source=source or "IP",
            )

        return SiteIdentity(
            name=protocol or "Desconhecido",
            hostname="",
            category="Outro",
            color="#64748b",
            source=source or "Protocolo",
        )

    @staticmethod
    def _match_domain(hostname: str) -> tuple[str, str, str] | None:
        parts = hostname.split(".")
        for idx in range(len(parts)):
            candidate = ".".join(parts[idx:])
            if candidate in DOMAIN_SERVICES:
                return DOMAIN_SERVICES[candidate]
        return None

    @staticmethod
    def _parse_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        try:
            return ipaddress.ip_address(ip_str)
        except ValueError:
            return None
