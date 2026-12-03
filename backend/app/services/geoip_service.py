import logging
import gzip
from datetime import datetime, timedelta, timezone
from backend.app.public_mode import public_mode
import os
import time
import requests
import shutil
import tarfile
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from backend.app.config import MAXMIND_LICENSE_KEY


LOGGER = logging.getLogger(__name__)
PROJECT_ROOT = Path(__file__).resolve().parents[3]
GEOIP_DIR = PROJECT_ROOT / "data" / "geoip"
COUNTRY_DB_PATH = GEOIP_DIR / ("dbip-country.mmdb" if public_mode() else "GeoLite2-Country.mmdb")
ASN_DB_PATH = GEOIP_DIR / ("dbip-asn.mmdb" if public_mode() else "GeoLite2-ASN.mmdb")
MAXMIND_DOWNLOAD_URL = "https://download.maxmind.com/app/geoip_download"

GEOIP_EDITIONS = {
    "GeoLite2-Country": COUNTRY_DB_PATH,
    "GeoLite2-ASN": ASN_DB_PATH,
}


def ensure_geoip_databases() -> None:
    if public_mode():
        ensure_dbip()
        return
    license_key = (MAXMIND_LICENSE_KEY or "").strip()
    missing_editions = [edition for edition, path in GEOIP_EDITIONS.items() if not path.exists() or time.time() - path.stat().st_mtime > 7 * 86400]

    if not missing_editions or not license_key:
        return

    GEOIP_DIR.mkdir(parents=True, exist_ok=True)

    for edition in missing_editions:
        try:
            _download_geoip_edition(edition, GEOIP_EDITIONS[edition], license_key)
        except Exception as error:
            LOGGER.warning("Could not download %s database (%s)", edition, type(error).__name__)


def _download_geoip_edition(edition: str, target_path: Path, license_key: str) -> None:
    query = urllib.parse.urlencode({
        "edition_id": edition,
        "license_key": license_key,
        "suffix": "tar.gz",
    })
    url = f"{MAXMIND_DOWNLOAD_URL}?{query}"

    with tempfile.TemporaryDirectory() as temp_dir_name:
        temp_dir = Path(temp_dir_name)
        archive_path = temp_dir / f"{edition}.tar.gz"

        account = os.getenv("MAXMIND_ACCOUNT_ID")
        if account:
            url = f"https://download.maxmind.com/geoip/databases/{edition}/download?suffix=tar.gz"
            with requests.get(url, auth=(account, license_key), timeout=(10, 60), stream=True) as response:
                response.raise_for_status()
                with archive_path.open("wb") as archive_file:
                    for chunk in response.iter_content(65536):
                        archive_file.write(chunk)
        else:
            with urllib.request.urlopen(url, timeout=60) as response, archive_path.open("wb") as archive_file:
                shutil.copyfileobj(response, archive_file)

        extracted_mmdb = _extract_mmdb(archive_path, temp_dir)
        if extracted_mmdb is None:
            raise RuntimeError(f"No .mmdb file found in {edition} archive")

        temp_target = target_path.with_name(f"{target_path.name}.tmp")
        shutil.copyfile(extracted_mmdb, temp_target)
        temp_target.replace(target_path)


def _extract_mmdb(archive_path: Path, temp_dir: Path) -> Path | None:
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile() or not member.name.endswith(".mmdb"):
                continue

            source = archive.extractfile(member)
            if source is None:
                return None

            extracted_path = temp_dir / Path(member.name).name
            with source, extracted_path.open("wb") as output:
                shutil.copyfileobj(source, output)
            return extracted_path

    return None

def ensure_dbip():
    """DB-IP Lite (CC BY 4.0); monthly downloads, local lookups only."""
    GEOIP_DIR.mkdir(parents=True, exist_ok=True)
    today = datetime.now(timezone.utc).date()
    months = [today.strftime("%Y-%m"), (today.replace(day=1)-timedelta(days=1)).strftime("%Y-%m")]
    for kind, target in (("country", COUNTRY_DB_PATH), ("asn", ASN_DB_PATH)):
        if target.exists() and time.time() - target.stat().st_mtime < 7*86400:
            continue
        for month in months:
            tmp = target.with_suffix(".tmp")
            try:
                url = f"https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
                with requests.get(url, timeout=(10,90), stream=True) as response:
                    response.raise_for_status()
                    with gzip.GzipFile(fileobj=response.raw) as src, tmp.open("wb") as dest:
                        size = 0
                        while chunk := src.read(65536):
                            size += len(chunk)
                            if size > 200 * 1024 * 1024:
                                raise ValueError("Database exceeds size limit")
                            dest.write(chunk)
                import maxminddb
                with maxminddb.open_database(str(tmp)) as reader:
                    reader.metadata()
                tmp.replace(target)
                break
            except Exception as exc:
                tmp.unlink(missing_ok=True)
                LOGGER.warning("DB-IP %s download failed (%s)", kind, type(exc).__name__)
