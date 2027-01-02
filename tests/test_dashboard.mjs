/* Dependency-free rendering checks, run by test_project.py (no HA or browser). */
import assert from "node:assert/strict";
globalThis.HTMLElement = class { attachShadow() { return new EventTarget(); } };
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

// Model the persistent ShadowRoot as an EventTarget, without HTML on* handlers.
const root = new EventTarget();
const nodes = new Map();
root.querySelector = selector => {
    if (!nodes.has(selector)) nodes.set(selector, Object.assign(new EventTarget(), {
        replaceChildren() { this.innerHTML = ""; },
    }));
    return nodes.get(selector);
};
const tabs = ["overview", "events", "sources", "alerts"].map(tab => ({
    dataset: {tab}, classList: {toggle() {}},
    setAttribute(name, value) { this[name] = value; },
}));
root.querySelectorAll = () => tabs;
globalThis.HTMLElement.prototype.attachShadow = function () { this.shadowRoot = root; return root; };
const ui = new Panel();
const loads = [];
ui._load = () => loads.push(ui._tab);
let builds=0;
Object.defineProperty(root,"innerHTML",{set(value){builds++;this.markup=value;},get(){return this.markup;}});
ui._build();
ui._build(); // Language changes rebuild the markup. Each event must run once.
function dispatch(type, target) {
    const event = new Event(type);
    Object.defineProperty(event, "target", {value: target});
    root.dispatchEvent(event);
}
function click(button) {
    dispatch("click", {closest: selector => selector === "button" ? button : null});
}
for (const index of [1, 2, 3, 0]) {
    click(tabs[index]);
    assert.equal(ui._tab, tabs[index].dataset.tab);
    assert.deepEqual(tabs.filter(b => b["aria-pressed"] === "true"), [tabs[index]]);
}
assert.deepEqual(loads, ["events", "sources", "alerts", "overview"]);
click({dataset: {action: "refresh"}});
assert.equal(loads.length, 5);
dispatch("change", {id: "days", value: "30"});
assert.equal(ui._days, 30);
assert.equal(loads.length, 6);
click({dataset: {action: "all-events"}});
assert.equal(ui._tab, "events");
assert.match(root.querySelector("#filters").innerHTML, /id="search"/);
dispatch("input", {id: "search", value: "example"});
assert.equal(ui._query, "example");
clearTimeout(ui._debounce);
console.log("Dashboard navigation and input checks passed.");

click({dataset: {tab: "alerts"}});
assert.match(root.querySelector("#filters").innerHTML, /data-action="send-test"/);
const sentTests = [];
ui._hass = {user:{is_admin:true},callWS:async q=>{sentTests.push(q);return {result:"accepted"};}};
root.querySelector("#test-level").value="high";
const testButton={dataset:{action:"send-test"},disabled:false};
let question;
globalThis.window={confirm:q=>{question=q;return false;}};
click(testButton);
assert.doesNotMatch(question,/Focus/);
root.querySelector("#test-level").value="critical";
click(testButton);
assert.match(question,/Focus/);
root.querySelector("#test-level").value="high";
assert.equal(sentTests.length,0);
window.confirm=()=>true;
click(testButton);
click(testButton);
await Promise.resolve();
assert.deepEqual(sentTests,[{type:"ha_vantage_point/test_notification",severity:"high"}]);
assert.equal(testButton.disabled,false);
assert.match(root.querySelector("#test-result").textContent,/accepted/);

click({dataset:{module:"auto"}});
assert.match(root.querySelector("#panel-view").innerHTML,/365 UTC days/);
assert.equal(ui._tab,"activity");
assert.match(root.querySelector("#panel-view").innerHTML,/Automation Monitor/);
assert.match(root.querySelector("#panel-view").innerHTML,/class="brand-icon" width="39" height="39"/);
assert.equal(builds,1);
const auto={view:"activity",summary:{enabled:10,total:12,starts:5,errors:1,idle30:0,idle90:0,conflicts:1,bursts:0},items:[{name:"<script>",entity:"automation.demo",state:"on",starts:5}],trend:{bucket_seconds:86400,buckets:[{time_utc:event.time_utc,starts:5,errors:1}]}};
const markup=ui._automation(auto);
assert.doesNotMatch(markup,/undefined automations/);
const overviewCounts={...auto,summary:{...auto.summary,bursts:7,conflicts:1,errors:0,
    unique_automations:{starts:3,errors:0,bursts:1,conflicts:2}}};
const countsHtml=ui._automation(overviewCounts);
assert.match(countsHtml,/3 automations</);
assert.match(countsHtml,/0 automations</);
assert.match(countsHtml,/>7<\/strong><span[^>]*>1 automation</);
assert.match(countsHtml,/2 automations</);
ui._lang="sv";
assert.match(ui._automation(overviewCounts),/2 automationer</);
assert.match(ui._automation(overviewCounts),/1 automation</);
ui._lang="en";
assert.match(markup,/Automation activity/);
assert.match(markup,/&lt;script&gt;/);
assert.ok(!markup.includes("Authentication failures"));
click({dataset:{go:"findings",finding:"conflict"}});
assert.equal(ui._finding,"conflict");
assert.equal(ui._tab,"findings");
assert.match(ui._autoTable([{kind:"conflict",entity_name:"Two",other_name:"One",target:"light.hall",detail:"on → off"}],"findings"),/light.hall/);
click({dataset:{tab:"inactivity"}});
assert.equal(root.querySelector("#days").hidden,true);
dispatch("change",{id:"idle",value:"90"});
assert.equal(ui._idle,90);
ui._lang="sv";
assert.match(ui._automation(auto),/Automationsaktivitet/);
ui._days=365;
click({dataset:{module:"security"}});
assert.equal(ui._days,90);
assert.equal(ui._tab,"overview");
assert.equal(ui._auto,false);

ui._auto=true;
ui._lang="en";
ui._hass.states={"automation.demo":{attributes:{id:"abc /1"}},"automation.second":{attributes:{}}};
for(const view of ["activity","inventory","inactivity"]){
  const output=ui._autoTable(auto.items,view);
  assert.match(output,/href="\/config\/automation\/edit\/abc%20%2F1"/);
  assert.equal(output.includes("Clear history"),view==="inventory");
}
const issue={id:"a".repeat(32),entity:"automation.demo",entity_name:"Test",time:"2026-01-02T10:00:23Z",kind:"error"};
const findings=ui._autoTable([issue],"findings");
assert.match(findings,/\/config\/automation\/trace\/abc%20%2F1/);
assert.match(findings,/:00:23/);
assert.match(findings,/data-action="ack"/);
const pair=ui._autoTable([{...issue,kind:"conflict",other:"automation.second",other_name:"Other",handled:1}],"findings");
assert.match(pair,/data-action="reopen"/);
assert.match(pair,/\/config\/automation\/show\/automation.second/);
assert.equal(pair.match(/class="auto-name"/g).length,2);
assert.ok(!pair.includes("View trace"));
assert.ok(!ui._autoTable([{...issue,entity:"automation.gone"}],"findings").includes("href="));
const changes=[];
ui._hass.callWS=async m=>changes.push(m);
ui._load=async()=>{};
ui._tab="inventory";
const clear={dataset:{action:"clear",key:"automation.demo"}};
ui._data={items:auto.items,threshold:10,window:30};
const dialog=ui._dialog();
dialog.showModal=()=>{dialog.open=true;};
dialog.close=()=>{dialog.open=false;};
click(clear);
assert.match(root.querySelector("#profile-content").innerHTML,/DELETE/);
assert.match(root.querySelector("#profile-content").innerHTML,/automation.demo/);
assert.equal(root.querySelector("#profile-title").textContent,"<script>");
const confirmClear={dataset:{action:"confirm-clear",key:"automation.demo"}};
root.querySelector("#clear-word").value="wrong";
await ui._manage(confirmClear);
assert.equal(changes.length,0);
root.querySelector("#clear-word").value="DELETE";
await ui._manage(confirmClear);
assert.equal(changes[0].confirm,"automation.demo");
ui._tab="findings";
await ui._manage({dataset:{action:"ack",key:issue.id}});
assert.deepEqual(changes[1],{type:"ha_vantage_point/automation_review",key:issue.id,action:"ack"});
console.log("Automation links, review and confirmation checks passed.");
assert.match(ui._autoFilters(),/Grouped/);
assert.match(ui._autoTable([{...issue,occurrences:12,first:issue.time}],"findings"),/× 12/);
assert.match(ui._ruleEditor("automation.demo","burst",true),/Ignore this check/);
assert.match(ui._ruleEditor("automation.demo","conflict"),/1–300/);
assert.match(ui._autoTable([{...auto.items[0],feature:"burst",value:0}],"exceptions"),/Restore default/);
click({dataset:{action:"ignore",key:"automation.demo",feature:"burst"}});
assert.match(root.querySelector("#profile-content").innerHTML,/24 hours/);
root.querySelector("#rule-feature").value="burst";
root.querySelector("#rule-mode").value="mute";
root.querySelector("#rule-duration").value="7";
await ui._manage({dataset:{action:"save-rule",key:"automation.demo"}});
assert.deepEqual(changes[2],{type:"ha_vantage_point/automation_rule",entity:"automation.demo",feature:"burst",duration:7,value:0});
click({dataset:{tab:"exceptions"}});
assert.equal(root.querySelector("#days").hidden,true);
ui._lang="sv";
assert.match(ui._ruleEditor("automation.demo","inactivity"),/30 dagar/);
console.log("Exception editor and group rendering checks passed.");
ui._lang="en";
ui._hass.locale={time_format:"24",language:"en"};
ui._hass.config={time_zone:"UTC"};
assert.match(ui.date("2026-01-01T00:01:02Z"),/00:01:02/);
ui._hass.locale.time_format="12";
assert.match(ui.date("2026-01-01T13:02:03Z"),/01:02:03.*PM/);
assert.match(ui._pagination({total:1,page:0,page_size:25}),/1 Match</);
assert.match(ui._pagination({total:2,page:0,page_size:25}),/2 Matches</);
ui._lang="sv";
assert.match(ui._pagination({total:1,page:0,page_size:25}),/1 Träff</);
ui._lang="en";
click({dataset:{tab:"activity"}});
assert.match(root.querySelector("#filters").innerHTML,/Automation notifications/);
assert.ok(!root.querySelector("#filters").innerHTML.includes("critical"));
root.querySelector("#test-level").value="medium";
window.confirm=()=>true;
ui._hass.callWS=async q=>{changes.push(q);return {result:"accepted"};};
await ui._testNotification({disabled:false});
assert.deepEqual(changes.at(-1),{type:"ha_vantage_point/test_notification",severity:"medium",automation:true});
console.log("Time formats, result labels and automation notification test passed.");

click({dataset:{tab:"findings"}});
assert.equal(ui._review,"open");
ui._data={items:[issue],rules:{"automation.demo":{error:{value:0,expires:null}}}};
const muted=ui._autoTable([issue],"findings");
assert.match(muted,/Active exception/);
assert.match(muted,/Permanent/);
assert.doesNotMatch(muted,/Ignore similar findings/);
assert.match(muted,/Delete finding/);
assert.doesNotMatch(ui._autoTable([{...issue,occurrences:2}],"findings"),/Delete finding/);
const beforeDelete=changes.length;
click({dataset:{action:"delete-one",key:issue.id}});
assert.match(root.querySelector("#profile-content").innerHTML,/Permanently delete this occurrence/);
root.querySelector("#clear-word").value="";
await ui._manage({dataset:{action:"confirm-delete",key:issue.id}});
assert.equal(changes.length,beforeDelete);
root.querySelector("#clear-word").value="DELETE";
await ui._manage({dataset:{action:"confirm-delete",key:issue.id}});
assert.deepEqual(changes.at(-1),{type:"ha_vantage_point/automation_review",action:"delete",key:issue.id,confirm:issue.id});
console.log("Finding filters, exception badge and single deletion checks passed.");
click({dataset:{module:"system"}});
assert.match(root.querySelector("#panel-view").innerHTML,/System Monitor/);
const sysData={view:"overview",summary:{error:4,critical:1,groups:2,attention:1},trend:{bucket_seconds:86400,buckets:[{time_utc:event.time_utc,failures:4,bans:1}]},items:[{source:"<script>",kind:"error",detail:"timeout",count:4,key:"k"}],live:true};
assert.match(ui._systemView(sysData),/Errors over time/);
assert.match(ui._systemView(sysData),/&lt;script&gt;/);
click({dataset:{system:"incidents",filter:"error"}});
assert.equal(ui._sysFilter,"error");
assert.match(ui._systemView({...sysData,view:"incidents"}),/Mark as known/);
click({dataset:{tab:"integrations"}});
assert.equal(root.querySelector("#days").hidden,false);
ui._lang="sv";
assert.match(ui._systemView({...sysData,view:"integrations",items:[{source:"demo",detail:"reauth"}]}),/Ny inloggning krävs/);
click({dataset:{tab:"timeline"}});
assert.equal(root.querySelector("#days").hidden,false);
click({dataset:{module:"security"}});
assert.equal(ui._system,false);
ui._lang="en";
const logEntry={id:"a".repeat(32),source:"custom.demo",kind:"error",detail:"rateLimit",time:event.time_utc,handled:false};
const rendered=ui._systemView({...sysData,view:"records",items:[logEntry]});
assert.match(rendered,/API rate limit/);
assert.match(rendered,/data-operation="ack"/);
assert.match(rendered,/data-operation="delete"/);
const rulesHtml=ui._systemView({...sysData,view:"sysMuted",items:[{source:"demo",expires:null}]});
assert.match(rulesHtml,/Permanent/);
assert.match(rulesHtml,/Resume notifications/);
const statsHtml=ui._systemView({...sysData,view:"integrations",items:[{source:"demo",detail:"setup_retry",seconds:3660,recoveries:2}]});
assert.match(statsHtml,/1 h 1 min/);
assert.match(statsHtml,/Mute notifications/);
console.log("System occurrence review, counters and exceptions passed.");

assert.equal(builds,1,"Module changes must preserve the stylesheet");
ui._lang="en";
click({dataset:{module:"wd"}});
assert.equal(ui._wd,true);
const wd={status:{health:"healthy",healthy:4},last_check:event.time_utc,generated_at:event.time_utc,modules:{security:"healthy"},beats:{},checks:{"security.<script>":"warning"},items:[],step:86400,queues:{},databases:{automation:{daily_rows:136,findings:{limit:50000}}}};
for(const [tab,phrase] of Object.entries({overview:"Healthy modules",modules:"History writes",incidents:"Recorded incidents",storage:"Automation findings",timeline:"Peak severity",diagnostics:"IP Intelligence"})){
  click({dataset:{tab}});
  assert.equal(ui._tab,tab);
  const html=ui._watchdog({...wd,view:tab});
  assert.ok(html.includes(phrase));
  assert.doesNotMatch(html,/<script>|undefined/);
}
ui._lang="sv";
assert.match(ui._watchdog({...wd,view:"storage"}),/Databasfiler/);
click({dataset:{module:"auto"}});
assert.equal(ui._wd,false);
ui._days=365;
const annual=ui._chart({bucket_seconds:604800,buckets:["2026","2027"].map(y=>({time_utc:y+"-01-01T00:00:00Z",starts:5,errors:0}))},true);
assert.match(annual,/2026/);
assert.match(annual,/2027/);
assert.equal(builds,1);
ui._lang="en";
click({dataset:{module:"wd"}});
for(const tab of ["modules","incidents","storage","timeline","diagnostics","overview"]){
  click({dataset:{tab}});
  assert.equal(root.querySelector("#days").hidden,["overview","modules","storage","diagnostics"].includes(tab));
  const items=tab==="timeline"?[{time:"2026-01-01T00:00:00Z",peak:"warning",samples:3,gaps:1,dropped:2,failed:1,starts:0}]:
    [{check:"system.logging",first:event.time_utc,last:event.time_utc,peak:"critical",cleared:null}];
  ui._render({...wd,view:tab,items,writers:{automation:false},total:1});
  const html=root.querySelector("#content").innerHTML;
  assert.doesNotMatch(html,/<script>|NaN|undefined/);
  if(tab==="incidents")assert.match(html,/No recorded recovery/);
  if(tab==="modules")assert.match(html,/Write failure/);
  if(tab==="timeline")assert.match(html,/wd-block warning/);
  if(tab==="storage")assert.match(html,/Database files/);
}
assert.match(ui._watchdog({...wd,view:"timeline",history_unavailable:true}),/History unavailable/);
click({dataset:{module:"security"}});
assert.equal(ui._wd,false);
assert.equal(builds,1);
console.log("Cerberus navigation, six views, unavailable history and annual chart years passed.");
click({dataset:{module:"wd"}});
assert.match(root.querySelector("#filters").innerHTML,/Cerberus notifications/);
assert.doesNotMatch(root.querySelector("#filters").innerHTML,/critical/);
window.confirm=()=>true;
root.querySelector("#test-level").value="high";
await ui._testNotification({disabled:false});
assert.equal(changes.at(-1).cerberus,true);
click({dataset:{tab:"incidents"}});
const reviewed=ui._watchdog({...wd,view:"incidents",checks:{"system.write":"critical"},reviews:{"system.write":{token:"abc",ack:true}},muted:{"system.logging":{token:"def",until:event.time_utc}}});
assert.match(reviewed,/data-wd="reopen"/);
assert.match(reviewed,/data-wd="mute"/);
assert.match(reviewed,/data-wd="resume"/);
const mesh=ui._automation({...overviewCounts,summary:{...overviewCounts.summary,review_counts:{bursts:{open:{count:0,automations:0},ignored:{count:7,automations:1}}}}});
assert.match(mesh,/Possible loops<\/span><strong>0<\/strong>/);
assert.match(mesh,/7 ignored · 1 automation/);
click({dataset:{tab:"diagnostics"}});
assert.match(ui._tools(),/Download diagnostics/);
ui._hass.callWS=async m=>{assert.equal(m.type,"ha_vantage_point/cerberus_tools");return m.tool==="test"?{security:true}:[{action:"warning",health:"warning",notice:"warning"}];};
await ui._runTool("test");
await ui._runTool("warning");
assert.match(ui._tools(),/Passed/);
assert.match(ui._tools(),/data-tool="ack"/);
await ui._runTool("reset");
assert.doesNotMatch(ui._tools(),/data-tool="ack"/);
