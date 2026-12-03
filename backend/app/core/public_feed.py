"""Carpathian public observations: CC BY 4.0, https://carpathian.ai/threat-intelligence."""
import json
import ipaddress
import requests
from backend.app.core.ingestors import BaseIngestor

class CarpathianIngestor(BaseIngestor):
    def __init__(self):
        super().__init__("Carpathian", "https://carpathian.ai/threat-intelligence")

    def fetch(self):
        with requests.get("https://api.carpathian.ai/public/threat-intel/blocklist.json",
                          timeout=(10, 60), stream=True, headers={"Accept":"application/json","User-Agent":"NullTrace/1.0"}, allow_redirects=False) as response:
            response.raise_for_status()
            if response.status_code != 200:
                raise ValueError("Unexpected feed response")
            data = bytearray()
            for chunk in response.iter_content(65536):
                data.extend(chunk)
                if len(data) > 20 * 1024 * 1024:
                    raise ValueError("Feed exceeds size limit")
        return json.loads(data)

    def parse(self, raw_data):
        entries = raw_data.get("entries") if isinstance(raw_data, dict) else None
        if not isinstance(entries, list):
            raise ValueError("Unexpected feed schema")
        rows = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            try:
                ip = ipaddress.ip_address(entry.get("ip_address", ""))
                if not ip.is_global:
                    continue
            except (ValueError, TypeError):
                continue
            country = entry.get("country_code") or entry.get("country")
            if isinstance(country, dict):
                country = country.get("code") or country.get("iso_code")
            rows.append({"indicator":str(ip),"type":"ip","source":self.feed_name,
                         "severity":"medium","country":country})
        if entries and not rows:
            raise ValueError("No valid IP records parsed")
        return rows
