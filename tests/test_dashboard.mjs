/* Dependency-free rendering checks, run by test_project.py (no HA or browser). */
import assert from "node:assert/strict";
globalThis.HTMLElement = class { attachShadow() {} };
let Panel;
globalThis.customElements = {get: () => undefined, define: (_, ctor) => {Panel = ctor;}};
await import("../custom_components/ha_vantage_point/frontend/panel.js");
const panel = new Panel();
const source = {ip: "8.8.8.8", scope: "external", failures: 4, events: 4, probes: 1, bans: 0,
    intelligence: {status: "stale", profile: {country_code: "SE", isp: '<img src=x onerror=alert(1)>', abuse_confidence_score: 82}}};
const event = {ip:source.ip, scope:"external",kind:"auth_failure",path:"<script>alert(1)</script>",client:"Browser",
    time_utc:"2026-01-01T10:00:00+00:00",suspected_probe:true};
const overview = panel._overview({view:"overview",summary:{failures:4,external_sources:1,bans:0,probes:1},
    trend:{bucket_seconds:86400,buckets:[{time_utc:event.time_utc,failures:4,bans:0}]},
    events:[event],sources:[source],status:{logging_ok:true,history_ok:true,alerts:{risk_level:"medium",assessment:{reasons:[]}}}});
assert.match(overview, /Current risk level/);
assert.match(overview, /Security activity/);
assert.match(overview, /Most active IP sources/);
assert.match(overview, /Stale/);
assert.ok(!overview.includes("<img src=x onerror="));
assert.match(overview, /&lt;img/);
assert.match(panel._eventTable([event]), /&lt;script&gt;/);
assert.ok(!panel._eventTable([event]).includes("<script>"));
assert.match(panel._sourceTable([source]), /Sweden/);
assert.match(panel._profile({source,events:[event],paths:[],clients:[]}), /Observed request paths/);
assert.match(panel._pagination({total:26,page:1,page_size:25}), /data-action="next" disabled/);
assert.match(panel._alertList([{severity:"medium",outcome:"dispatched",channels:{event:true},reasons:[]}]), /Dispatched/);
panel._lang = "sv";
assert.match(panel._sourceTable([source]), /Sverige/);
assert.match(panel._eventTable([event]), /Misstänkt sondering/);
assert.match(panel._chart({buckets:[]}), /Inga observerade säkerhetshändelser/);
console.log("Dashboard view and escaping checks passed.");
