
from abc import ABC, abstractmethod
import requests
import os
from urllib.parse import quote

class BaseIngestor(ABC):
    
    def __init__(self, feed_name, base_url, api_key = None):
        self.feed_name = feed_name
        self.base_url = base_url
        self.api_key = api_key

    @abstractmethod
    def fetch(self):
        pass

    @abstractmethod
    def parse(self, raw_data):
        pass

class AbuseIPIngestor(BaseIngestor):
    def __init__(self, api_key):
        super().__init__(feed_name = "AbuseIPDB", base_url="abuseipdb.com", api_key=api_key)


    def fetch(self):
        header = {
            "Accept": "application/json",
            "Key": self.api_key,
        }
        response = requests.get("https://api.abuseipdb.com/api/v2/blacklist", headers=header, timeout=(10, 45))

        response.raise_for_status()
        return response.json()

    def parse(self, raw_data):
        data = raw_data["data"]

        if not data:
            return []

        new_data = []

        for i in data:
            j = {
                "indicator": i.get("ipAddress"),
                "type":"ip",
                "source": self.feed_name,
                "severity": i.get("abuseConfidenceScore"),
                "country": i.get("countryCode")
            }
            new_data.append(j)
        return new_data


class AlienVaultIngestor(BaseIngestor):
    def __init__(self, api_key):
        super().__init__(feed_name = "AlienVault OTX", base_url="otx.alienvault.com", api_key=api_key)

    def fetch(self):
        header = {
            "X-OTX-API-KEY": self.api_key,
        }
        url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
        response = requests.get(url, headers=header, timeout=(10, 45))
        response.raise_for_status()
        payload = response.json()
        results = list(payload.get("results", []))
        # Never follow arbitrary URLs supplied by remote feed metadata.
        for page in range(2, 11):
            if not payload.get("next"):
                break
            response = requests.get(url, headers=header, params={"page": page}, timeout=(10, 45))
            response.raise_for_status()
            payload = response.json()
            results.extend(payload.get("results", []))
        return {"results": results}

    def parse(self, raw_data):
        results = raw_data["results"]

        if not results:
            return []

        type_map = {
            "IPv4": "ip",
            "IPv6": "ip",
            "URL": "url",
            "domain": "domain",
            "hostname": "domain",
            "FQDN": "domain",
        }

        new_data = []
        for pulse in results:
            for entry in pulse.get("indicators", []):
                entries = {
                    "indicator": entry.get("indicator"),
                    "type" : type_map.get(entry.get("type"), "unknown"),
                    "source" : self.feed_name,
                    "severity": entry.get("severity"),
                    "country": entry.get("country")
                }
                new_data.append(entries)
        return new_data

class URLhausIngestor(BaseIngestor):

    def __init__(self):
        super().__init__(feed_name = "URLhaus", base_url="urlhaus")

    def fetch(self):
        key = self.api_key or os.getenv("URLHAUS_AUTH_KEY")
        if not key:
            raise ValueError("URLhaus Auth-Key is required")
        response = requests.get("https://urlhaus-api.abuse.ch/v1/urls/recent/", headers={"Auth-Key": key}, timeout=(10, 45))

        response.raise_for_status()
        return response.json()

    def parse(self, raw_data):
        if not raw_data:
            return []

        new_data = []

        if isinstance(raw_data.get("urls"), list):
            entries = [[row] for row in raw_data["urls"]]
        else:
            entries = [v for v in raw_data.values() if isinstance(v, list)]
        for entry_list in entries:
            if not entry_list:
                continue
            url = entry_list[0]
            if url.get("url_status") == "online":
                url1 = {"indicator":url.get("url"),
                        "type" : "url",
                        "source" : self.feed_name,
                        "severity" : url.get("threat"),
                        "country" : url.get("country")}
            else:
                continue
            new_data.append(url1)
        return new_data

class PhishTankIngestor(BaseIngestor):
    def __init__(self):
        super().__init__(feed_name = "PhishTank", base_url="phishtank")

    def fetch(self):
        header = {
            "User-Agent" : "threatwatch/2.0 (cybersecurity research project)"
        }
        key = self.api_key or os.getenv("PHISHTANK_APP_KEY")
        url = "https://data.phishtank.com/data/" + (quote(key, safe="") + "/" if key else "") + "online-valid.json"
        response = requests.get(url, headers=header, timeout=(10, 45))

        response.raise_for_status()
        return response.json()

    def parse(self, raw_data):
        if not raw_data:
            return []

        new_data = []

        for data in raw_data:
            if data.get("verified") == "yes" and data.get("online", "yes") == "yes":
                datas = {
                    "indicator":data.get("url"),
                    "type" : "url",
                    "source" : self.feed_name,
                    "severity" : data.get("threat"),
                    "country" : data.get("country")
                }
            else:
                continue

            new_data.append(datas)

        return new_data

class BlocklistDeIngestor(BaseIngestor):

    def __init__(self):
        super().__init__(feed_name = "Blocklist.de", base_url="blocklist.de")

    def fetch(self):
        response = requests.get("https://lists.blocklist.de/lists/all.txt", timeout=(10, 45))
        response.raise_for_status()

        return response.text

    def parse(self, raw_data):
        if not raw_data:
            return []

        new_string = raw_data.splitlines()

        new_data = []

        for line in new_string:
            line = line.strip()
            if line == "": continue
            if line.startswith("#"): continue
            data = {
                "indicator":line,
                "type" : "ip",
                "source" : self.feed_name,
                "severity" : None,
                "country" : None
            }
            new_data.append(data)

        return new_data