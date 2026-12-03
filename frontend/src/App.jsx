import { useEffect, useRef, useState } from "react";
import { gsap } from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import GlobeCanvas from "./GlobeCanvas.jsx";
import markUrl from "../assets/nulltrace-mark.svg";
import { navItems, pipeline } from "./data.js";
import { api, apiContract, countryName, useDashboard } from "./dataAdapter.js";

export default function App() {
  const rootRef = useRef(null);
  const [activeSection, setActiveSection] = useState("signal");
  const [globeReady, setGlobeReady] = useState(false);
  const [showBoot, setShowBoot] = useState(true);
  const [selectedCountryCode, setSelectedCountryCode] = useState("ZA");
  const [isInsightOpen, setIsInsightOpen] = useState(false);

  const [auth,setAuth] = useState("");
  const [publicMode,setPublicMode] = useState(false);
  useEffect(()=>{let active=true; api("/api/access","").then(info=>{if(active && info.public){setPublicMode(true);setAuth("public");}}).catch(()=>{});return ()=>{active=false;};},[]);
  const [credentials,setCredentials] = useState({username:"",password:""});
  const [selectedCountry,setSelectedCountry] = useState(null);
  const [profileError,setProfileError] = useState("");
  const dashboard = useDashboard(auth);
  const selectedRoutes = dashboard.routes;
  useEffect(()=>{
    let cancelled=false; setSelectedCountry(null); setProfileError("");
    if (auth && isInsightOpen) api("/api/countries/"+encodeURIComponent(selectedCountryCode)+"/profile",auth)
      .then(p=>{if(!cancelled)setSelectedCountry({...p,name:countryName(p.code),lastSeen:p.last_seen||"Unknown"});})
      .catch(e=>{if(!cancelled)setProfileError(e.message);});
    return ()=>{cancelled=true;};
  },[auth,selectedCountryCode,isInsightOpen]);
  function signIn(event) {
    event.preventDefault();
    try { setAuth("Basic "+btoa(credentials.username+":"+credentials.password)); setCredentials({username:"",password:""}); }
    catch { setProfileError("Use ASCII credentials."); }
  }

  useEffect(() => {
    const sections = Array.from(document.querySelectorAll("[data-section]"));
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0];

        if (visible) setActiveSection(visible.target.id);
      },
      { rootMargin: "-36% 0px -44% 0px", threshold: [0.01, 0.25, 0.6] }
    );

    sections.forEach((section) => observer.observe(section));

    const syncHash = () => {
      if (!window.location.hash) return;

      const target = document.getElementById(window.location.hash.slice(1));
      if (target) {
        window.setTimeout(() => target.scrollIntoView({ block: "start" }), 80);
      }
    };

    syncHash();
    window.addEventListener("hashchange", syncHash);

    return () => {
      observer.disconnect();
      window.removeEventListener("hashchange", syncHash);
    };
  }, []);

  useEffect(() => {
    const fallback = window.setTimeout(() => setGlobeReady(true), 2600);
    return () => window.clearTimeout(fallback);
  }, []);

  useEffect(() => {
    if (!globeReady) return undefined;

    const bootTimer = window.setTimeout(() => setShowBoot(false), 650);
    return () => window.clearTimeout(bootTimer);
  }, [globeReady]);

  useEffect(() => {
    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReducedMotion) return undefined;

    gsap.registerPlugin(ScrollTrigger);
    const ctx = gsap.context(() => {
      gsap.utils.toArray(".story-section").forEach((section) => {
        const card = section.querySelector(".section-card");
        const reveals = section.querySelectorAll("[data-reveal]");

        if (card) {
          gsap.fromTo(
            card,
            { autoAlpha: 0, y: 44 },
            {
              autoAlpha: 1,
              y: 0,
              duration: 0.75,
              ease: "power3.out",
              scrollTrigger: {
                trigger: section,
                start: "top 72%",
                toggleActions: "play none none reverse"
              }
            }
          );
        }

        if (reveals.length) {
          gsap.fromTo(
            reveals,
            { autoAlpha: 0, y: 34 },
            {
              autoAlpha: 1,
              y: 0,
              stagger: 0.08,
              duration: 0.75,
              ease: "power3.out",
              scrollTrigger: {
                trigger: section,
                start: "top 62%"
              }
            }
          );
        }
      });

      gsap.to(".globe-frame", {
        scale: 0.82,
        xPercent: -5,
        autoAlpha: 0.7,
        ease: "none",
        scrollTrigger: {
          trigger: "#feed",
          start: "top bottom",
          endTrigger: "#system",
          end: "bottom bottom",
          scrub: true
        }
      });

      gsap.to(".signal-stream", {
        yPercent: -18,
        autoAlpha: 0.22,
        ease: "none",
        scrollTrigger: {
          trigger: "#monitor",
          start: "top bottom",
          endTrigger: "#exports",
          end: "bottom center",
          scrub: true
        }
      });
    }, rootRef.current);

    return () => ctx.revert();
  }, []);

  const handleCountrySelect = (countryCode) => {
    if (!auth) return;
    setSelectedCountryCode(countryCode);
    setIsInsightOpen(true);
  };

  return (
    <div className={`app scene-${activeSection}`} ref={rootRef}>
      <a className="skip-link" href="#signal">Skip to content</a>

      <VisualBackplane activeSection={activeSection} routes={dashboard.routes} countries={dashboard.countries} onSelectCountry={handleCountrySelect} onGlobeReady={() => setGlobeReady(true)} />
      <Header activeSection={activeSection} />
      {selectedCountry && <CountryInsightDrawer
        country={selectedCountry}
        open={isInsightOpen}
        routes={selectedRoutes}
        onClose={() => setIsInsightOpen(false)}
      />}
      {profileError && <p className="live-status" role="alert">{profileError}</p>}
      <BootScreen active={showBoot} />

      <main>
        <HeroSection />
        <section className="live-auth" aria-label="Access and feed status">
          {publicMode ? <strong>PUBLIC ACCESS · v1.0.0</strong> : !auth || dashboard.error ? <form onSubmit={signIn}>
            <strong>Operator access</strong>
            <input aria-label="Username" autoComplete="username" required value={credentials.username} onChange={e=>setCredentials({...credentials,username:e.target.value})} placeholder="Username"/>
            <input aria-label="Password" autoComplete="current-password" type="password" required value={credentials.password} onChange={e=>setCredentials({...credentials,password:e.target.value})} placeholder="Password"/>
            <button className="button primary" type="submit">Connect</button>
          </form> : <button className="button" onClick={()=>{setAuth("");setSelectedCountry(null);setIsInsightOpen(false);}}>Sign out</button>}
          <p role="status">{dashboard.error || (!auth ? "Sign in to view recorded public-feed intelligence." : dashboard.loading ? "Refreshing intelligence…" : "Connected · refreshes every minute")}</p>
        </section>
        <MonitorSection metrics={dashboard.metrics} countries={dashboard.countries} onSelectCountry={handleCountrySelect}/>
        <FeedSection feedItems={dashboard.feedItems} auth={auth}/>
        <DiscordSection auth={auth} publicMode={publicMode}/>
        <ExportsSection feedItems={dashboard.feedItems}/>
        <SystemSection status={dashboard.status} publicMode={publicMode}/>
      </main>
    </div>
  );
}

function VisualBackplane({ activeSection, routes, countries, onGlobeReady, onSelectCountry }) {
  return (
    <div className="visual-backplane" aria-hidden="true">
      <div className="backplane-vignette" />
      <div className="backplane-grid" />
      <div className="globe-frame">
        <GlobeCanvas activeSection={activeSection} routes={routes} countries={countries} onReady={onGlobeReady} onSelectCountry={onSelectCountry} />
      </div>
      <div className="signal-stream">
        {routes.slice(0, 4).map((route) => (
          <span key={route.id} style={{ "--stream-color": route.color }}>
            {route.originCode} / {route.targetCode}
          </span>
        ))}
      </div>
      <div className="scanline" />
    </div>
  );
}

function BootScreen({ active }) {
  return (
    <div className={`boot-screen ${active ? "" : "loaded"}`} aria-hidden={!active}>
      <div className="boot-card">
        <img src={markUrl} alt="" />
        <div>
          <span>Booting interface</span>
          <strong>Nulltrace</strong>
          <small>Mapping country borders and loading recorded intelligence.</small>
        </div>
        <i />
      </div>
    </div>
  );
}

function GlobeHotspots({ countries, selectedCode, onSelectCountry }) {
  return (
    <div className="globe-hotspots" aria-label="Recorded country selectors">
      {countries.map((country) => (
        <button
          key={country.code}
          type="button"
          className={`globe-hotspot ${country.severity} ${selectedCode === country.code ? "active" : ""}`}
          style={{ "--x": country.marker.x, "--y": country.marker.y }}
          onClick={() => onSelectCountry(country.code)}
          aria-pressed={selectedCode === country.code}
          aria-label={`Open ${country.name} threat summary`}
        >
          <span>{country.code}</span>
        </button>
      ))}
    </div>
  );
}

function CountryInsightDrawer({ country, open, routes: countryRoutes, onClose }) {
  const visibleRoutes = countryRoutes;

  return (
    <aside className={`insight-drawer ${open ? "open" : ""}`} aria-hidden={!open} aria-label={`${country.name} threat summary`}>
      <button className="drawer-close" type="button" onClick={onClose} aria-label="Close country summary">Close</button>

      <div className="drawer-heading">
        <p className="eyebrow">Selected surface</p>
        <h2>{country.name}</h2>
        <span>{country.region}</span>
      </div>

      <div className="drawer-score-row">
        <div className={`risk-orb ${country.severity}`} style={{ "--score": `${country.score}%` }}>
          <strong>{country.score}</strong>
          <span>severity index</span>
        </div>
        <div>
          <small>{country.posture}</small>
          <p>{country.summary}</p>
        </div>
      </div>

      <div className="drawer-stat-grid">
        <span><strong>{country.signals}</strong> signals</span>
        <span><strong>{country.critical}</strong> critical</span>
        <span><strong>{country.lastSeen}</strong> last seen</span>
      </div>

      <div className="drawer-section">
        <small>Verified routes</small>
        {!visibleRoutes.length && <p>Not provided by public indicator feeds.</p>}
        {visibleRoutes.slice(0, 3).map((route) => (
          <article key={route.id} className="drawer-route">
            <b>{route.originCode}{" -> "}{route.targetCode}</b>
            <span>{route.source} / {route.vector}</span>
          </article>
        ))}
      </div>

      <div className="drawer-section">
        <small>Indicators</small>
        <div className="drawer-tags">
          {country.indicators.map((indicator) => <code key={indicator}>{indicator}</code>)}
        </div>
      </div>

      <div className="drawer-tags">
        {country.tags.map((tag) => <span key={tag}>{tag}</span>)}
      </div>
    </aside>
  );
}

function Header({ activeSection }) {
  return (
    <header className="site-header">
      <a className="brand" href="#signal" aria-label="Nulltrace home">
        <img src={markUrl} alt="" />
        <span>
          <strong>Nulltrace</strong>
          <small>Signal intelligence</small>
        </span>
      </a>

      <nav className="section-nav" aria-label="Page sections">
        {navItems.map((item) => (
          <a key={item.id} className={activeSection === item.id ? "active" : ""} href={`#${item.id}`}>
            {item.label}
          </a>
        ))}
      </nav>
    </header>
  );
}

function HeroSection() {
  return (
    <section id="signal" className="story-section hero-section" data-section>
      <div className="hero-minimal" aria-label="Nulltrace globe overview">
        <span>Nulltrace</span>
        <strong>Global signal map · select a highlighted country</strong>
      </div>

      <a className="scroll-cue" href="#monitor" aria-label="Scroll to monitor section">
        <span>Open console</span>
        <i aria-hidden="true" />
      </a>
    </section>
  );
}

function MonitorSection({metrics,countries,onSelectCountry}) {
  return <section id="monitor" className="story-section monitor-section" data-section>
    <div className="section-card wide-card dashboard-card">
      <SectionIntro kicker="Monitor" title="Recorded threat intelligence."/>
      <p className="section-note">Country associations identify reported infrastructure, not attackers or attack destinations.</p>
      <div className="metric-grid">{metrics.map(metric=><article key={metric.label} className="metric-tile"><span>{metric.label}</span><strong>{metric.value}</strong><small>{metric.detail}</small></article>)}</div>
      <div className="console-feed">{countries.length ? countries.map(c=><button key={c.code} className="console-row country-row" onClick={()=>onSelectCountry(c.code)}><strong>{c.name}</strong><small>{c.signals} indicators</small></button>) : <p>No country observations available.</p>}</div>
    </div>
  </section>;
}

function FeedSection({feedItems,auth}) {
  const [filter,setFilter]=useState("");
  const [severity,setSeverity]=useState("");
  const filtered=feedItems.filter(t=>(!severity||t.severity===severity)&&(!filter||[t.indicator,t.country,t.source].some(v=>String(v||"").toLowerCase().includes(filter.toLowerCase()))));
  const [query,setQuery]=useState("");
  const [result,setResult]=useState(null);
  const [message,setMessage]=useState("");
  useEffect(()=>{setResult(null);setMessage("");},[auth]);
  async function search(e){ e.preventDefault();setResult(null);setMessage("Searching…");try{setResult(await api("/api/search?q="+encodeURIComponent(query),auth));setMessage("");}catch(error){setMessage(error.message);} }
  return (
    <section id="feed" className="story-section feed-section" data-section>
      <div className="section-card split-card">
        <div>
          <SectionIntro kicker="Threat feed" title="Signals worth slowing down for." />
          <p className="section-note">Public-feed indicators, retained for review. Never open reported URLs.</p>
          <form className="webhook-form" onSubmit={search}><label htmlFor="ioc-search">Indicator lookup</label><input id="ioc-search" required maxLength={2000} value={query} onChange={e=>setQuery(e.target.value)} placeholder="IP, domain, or URL"/><button className="button primary" disabled={!auth}>Search</button></form><p role="status">{message}</p>{result && <p><strong>{result.indicator}</strong> · {result.source} · {result.severity}</p>}
        </div>

        <div className="feed-stack">
          <label>Filter recent results <input className="feed-filter" value={filter} onChange={e=>setFilter(e.target.value)} placeholder="IP, country code, or source"/></label>
          <label>Severity <select className="feed-filter" value={severity} onChange={e=>setSeverity(e.target.value)}><option value="">All</option>{["low","medium","high","critical"].map(v=><option key={v}>{v}</option>)}</select></label>
          {!filtered.length && <p>No recorded indicators available.</p>}
          {filtered.map((item) => (
            <article key={item.indicator} className={`feed-card ${item.severity}`} data-reveal>
              <div className="feed-card-top">
                <span>{item.source}</span>
                <b>{item.severity}</b>
              </div>
              <h3>{item.indicator}</h3>
              <p>{item.context}</p>
              <div className="tag-row">
                {item.meta.map((tag) => <small key={tag}>{tag}</small>)}
              </div>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}

function DiscordSection({auth,publicMode}) {
  const [message,setMessage]=useState("");
  const [busy,setBusy]=useState(false);
  async function test(){setBusy(true);setMessage("Sending…");try{await api("/api/discord/test",auth,{method:"POST"});setMessage("Test sent. Check your Discord channel.");}catch(e){setMessage(e.message);}finally{setBusy(false);}}
  if(publicMode) return <section id="discord" className="story-section discord-section" data-section><div className="section-card split-card"><SectionIntro kicker="Sources" title="Know where the data comes from."/><div><p>Public intelligence: <a href="https://carpathian.ai/threat-intelligence" target="_blank" rel="noreferrer">Carpathian</a> (CC BY 4.0). <a href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a> (CC BY 4.0). The public instance is read-only; self-host for Discord integration.</p></div></div></section>;
  return <section id="discord" className="story-section discord-section" data-section><div className="section-card split-card">
    <SectionIntro kicker="Discord" title="Operator-controlled relay."/>
    <div><p className="section-note">Configure the webhook on the server. The browser never receives the webhook secret.</p><button className="button primary" disabled={!auth||busy} onClick={test}>Send test alert</button><p role="status">{message}</p></div>
  </div></section>;
}

function ExportsSection({feedItems}) {
  function download(){const content=JSON.stringify({notice:"Recorded observations, not a safety verdict.",attribution:[{source:"Carpathian",url:"https://carpathian.ai/threat-intelligence",license:"CC BY 4.0"},{source:"DB-IP",url:"https://db-ip.com",license:"CC BY 4.0"}],indicators:feedItems.map(({indicator,type,source,severity,country,created_at,last_seen})=>({indicator,type,source,severity,country,created_at,last_seen}))},null,2);const url=URL.createObjectURL(new Blob([content],{type:"application/json"}));const link=document.createElement("a");link.href=url;link.download="nulltrace-indicators.json";link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
  return <section id="exports" className="story-section exports-section" data-section><div className="section-card split-card"><SectionIntro kicker="Exports" title="Review before action."/><div><p className="section-note">Download the currently displayed indicators for offline review. No firewall changes are applied automatically.</p><button className="button primary" disabled={!feedItems.length} onClick={download}>Export JSON</button></div></div></section>;
}

function SystemSection({status,publicMode}) {

  return (
    <section id="system" className="story-section system-section" data-section>
      <div className="section-card wide-card final-card">
        <SectionIntro kicker="System" title="Built around the pipeline underneath." />

        <div className="pipeline" data-reveal>
          {pipeline.map((step, index) => (
            <article key={step}>
              <span>{String(index + 1).padStart(2, "0")}</span>
              <strong>{step}</strong>
            </article>
          ))}
        </div>

        <div className="endpoint-panel" data-reveal>
          <p>Live API endpoints</p>
          <div>
            {Object.values(apiContract).map((endpoint) => <code key={endpoint}>{endpoint}</code>)}
          </div>
        </div>

        <div className="adapter-panel" data-reveal>
          <p>Feed health</p>
          {status?.feeds.length ? status.feeds.map(f=><span key={f.source}>{f.source}: {f.state} · {f.accepted} accepted · last success {f.last_success || "never"}</span>) : <span>No ingestion runs recorded.</span>}
          {status && <span>GeoIP country: {status.geoip.country?"available":"missing"} · ASN: {status.geoip.asn?"available":"missing"}</span>}
        </div>

        <footer>
          <span>Defensive intelligence · not a verdict</span>
          <span>{publicMode ? "Carpathian / DB-IP · CC BY 4.0" : "Private operator instance"}</span>
          <span>Live feed status shown above</span>
        </footer>
      </div>
    </section>
  );
}

function SectionIntro({ kicker, title }) {
  return (
    <div className="section-intro" data-reveal>
      <p className="eyebrow">{kicker}</p>
      <h2>{title}</h2>
    </div>
  );
}
