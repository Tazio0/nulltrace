from datetime import datetime
from pydantic import BaseModel, ConfigDict

class ThreatOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id : int | None = None
    indicator : str
    type : str
    source : str
    severity : str
    country : str | None = None
    created_at : datetime | None = None
    last_seen: datetime | None = None
    isp: str | None = None

class ThreatStatsOut(BaseModel):
    by_type : dict[str, int]
    by_severity : dict[str, int]

class HeatmapCountryOut(BaseModel):
    country : str
    count : int

class CountryProfileOut(BaseModel):
    code : str
    name : str
    region : str | None = None
    severity : str
    score : int
    signals : int
    critical : int
    last_seen : str | None = None
    posture : str | None = None
    summary : str
    sources : list[str]
    indicators : list[str]
    tags : list[str]

class CountryRouteOut(BaseModel):
    id: str
    origin_code: str
    target_code: str
    source: str
    vector: str | None = None
    severity: str
    count: int | None = None

class SaStatsOut(BaseModel):
    top_countries : list[dict]
    top_ports : list[dict]