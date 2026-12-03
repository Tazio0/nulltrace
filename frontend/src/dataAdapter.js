import { useEffect, useState } from "react";

export const apiContract = {
  liveThreats: "/api/threats/live",
  threatStats: "/api/threats/stats",
  heatmap: "/api/map/heatmap-data",
  search: "/api/search",
  status: "/api/status"
};
export async function api(path, auth, options = {}) {
  const response = await fetch(path, { ...options, cache: "no-store", headers: { ...options.headers, ...(auth && auth !== 'public' ? {Authorization:auth} : {}) } });
  if (!response.ok) throw new Error(response.status === 401 ? "Invalid credentials" : response.status === 503 ? "Service is not configured" : response.status === 429 ? "Too many attempts; retry in one minute" : response.status === 404 ? "No matching observation in this dataset. This does not prove the indicator is safe." : "Request failed (" + response.status + ")");
  return response.json();
}
const empty = { metrics: [], feedItems: [], countries: [], routes: [], status: null };
const names = new Intl.DisplayNames(["en"], {type:"region"});
const locations = { ZA:{x:"56%",y:"58%"}, NG:{x:"48%",y:"50%"}, SG:{x:"67%",y:"50%"}, US:{x:"33%",y:"43%"}, GB:{x:"49%",y:"38%"}, AU:{x:"73%",y:"65%"} };
export function countryName(code) { try { return names.of(code); } catch { return code; } }
export function useDashboard(auth) {
  const [snapshot,setSnapshot] = useState(empty);
  const [error,setError] = useState("");
  const [loading,setLoading] = useState(false);
  useEffect(() => {
    setSnapshot(empty); setError("");
    if (!auth) return;
    let cancelled = false, busy = false;
    async function refresh() {
      if (busy || cancelled) return;
      busy = true; setLoading(true);
      try {
        const [threats, stats, heatmap, status] = await Promise.all([api(apiContract.liveThreats,auth),api(apiContract.threatStats,auth),api(apiContract.heatmap,auth),api(apiContract.status,auth)]);
        if (cancelled) return;
        const total = Object.values(stats.by_type).reduce((a,b)=>a+b,0);
        setSnapshot({
          metrics:[{label:"Recorded indicators",value:total,detail:"Unique stored IOCs"},{label:"Critical",value:stats.by_severity.critical||0,detail:"Source-normalized severity"},{label:"Countries",value:heatmap.length,detail:"Observed country associations"},{label:"Feeds online",value:status.feeds.filter(f=>f.state==="ok").length,detail:"Last fetch succeeded"}],
          feedItems:threats.map(t=>({...t,context:"Recorded "+(t.last_seen||t.created_at||"").slice(0,19).replace("T"," ")+" UTC",meta:[t.type,t.country||"Country unknown",...(t.isp?[t.isp]:[])]})),
          countries:heatmap.map(c=>({code:c.country,name:countryName(c.country),signals:c.count,marker:locations[c.country],severity:"medium"})),routes:[],status
        }); setError("");
      } catch(e) { if (!cancelled) { setError(e.message); } }
      finally { busy=false; if(!cancelled)setLoading(false); }
    }
    refresh(); const timer=setInterval(refresh,60000);
    return ()=>{cancelled=true;clearInterval(timer);};
  },[auth]);
  return { ...snapshot, error, loading };
}
