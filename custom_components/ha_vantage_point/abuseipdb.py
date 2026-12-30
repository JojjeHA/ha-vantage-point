"""Read-only AbuseIPDB HTTPS adapter using Home Assistant's shared session."""

import json
from time import time

import aiohttp

from .ip_intelligence import (
    REPORT_AGE_DAYS,
    ProviderError,
    normalize_profile,
    provider_pause,
    public_ip,
    valid_key,
)

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_RESPONSE_BYTES = 64 * 1024


class AbuseIPDB:
    def __init__(self, session, api_key):
        if not valid_key(api_key):
            raise ValueError("Invalid API key format")
        self.session = session
        self.api_key = api_key

    async def async_check(self, address):
        ip = public_ip(address)
        if ip is None:
            raise ProviderError("unavailable")
        try:
            async with self.session.get(
                CHECK_URL,
                params={"ipAddress": ip, "maxAgeInDays": str(REPORT_AGE_DAYS)},
                headers={"Key": self.api_key, "Accept": "application/json"},
                timeout=aiohttp.ClientTimeout(total=10),
                allow_redirects=False,
            ) as response:
                if response.status in (401, 403):
                    raise ProviderError("auth_error")
                if response.status == 429:
                    raise ProviderError(
                        "provider_limit", provider_pause(response.headers, time(), True)
                    )
                if response.status != 200:
                    raise ProviderError("unavailable")
                raw = bytearray()
                async for chunk in response.content.iter_chunked(8192):
                    raw.extend(chunk)
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise ProviderError("unavailable")
                profile = normalize_profile(json.loads(raw), ip)
                return profile, provider_pause(response.headers, time())
        except (aiohttp.ClientError, TimeoutError, ValueError, UnicodeError):
            # Do not log exceptions or error bodies, which may contain secrets.
            raise ProviderError("unavailable") from None
