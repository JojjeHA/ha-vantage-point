/* HA Vantage Point — local, dependency-free administrator panel. */
const COMMAND = "ha_vantage_point/security_dashboard";
const ASSETS = new URL(".", import.meta.url);
const TABS = ["overview", "events", "sources", "alerts"];
const AUTO_TABS=["activity","inventory","findings","inactivity","exceptions"];
const WD_LABELS={
      ignoredCount:["ignored","ignorerade"],handledCount:["acknowledged","kvitterade"],
      tools:["Self-tests and diagnostics","Självtester och diagnostik"],runChecks:["Run self-tests","Kör självtester"],
      download:["Download diagnostics (.json)","Hämta diagnostik (.json)"],sandbox:["Simulate incident","Simulera incident"],
      privacyNote:["Tests read local databases and simulate alerts without sending notifications. The JSON file contains aggregate health and storage data.","Testerna läser lokala databaser och simulerar larm utan att skicka notiser. JSON-filen innehåller sammanställda hälso- och lagringsuppgifter."],
      simTitle:["Simulation · isolated from live incidents","Simulering · separat från riktiga incidenter"],
      simNote:["Try acknowledging, reopening, muting or escalating the warning. No alerts are sent. Reset after 24 steps.","Prova att kvittera, öppna igen, tysta eller höja varningsnivån. Inga notiser skickas. Återställ efter 24 steg."],
      expire:["Advance 1 hour","Gå fram 1 timme"],recover:["Recover","Återställ fel"],reset:["End simulation","Avsluta simulering"],
      simulated:["Simulated notification","Simulerad notis"],recovered:["Recovered","Återställd"],none:["None","Ingen"],
      passed:["Passed","Godkänt"],testFail:["Failed","Misslyckades"],testError:["Could not complete the request. Try again.","Begäran misslyckades. Försök igen."],
      routing:["Alert and recovery logic","Larm och återställning"],probeReview:["Incident review","Incidenthantering"],
      probeBeat:["Heartbeat thresholds","Tidsgränser för kontroller"],probeCapacity:["Capacity thresholds","Kapacitetsgränser"],
      readStore:["Database read","Databasläsning"],result:["Result","Resultat"],toolAction:["Action","Åtgärd"],busy:["Running…","Pågår…"],
      notice:["Cerberus notifications","Cerberus-notiser"],confirm:["Send a Cerberus test to all saved destinations?","Skicka en testnotis från Cerberus till alla sparade mottagare?"],
      off:["Enable Cerberus notifications under Configure first.","Aktivera Cerberus-notiser under Konfigurera först."],
      muted:["Muted checks","Tystade kontroller"],mute:["Mute","Tysta"],resume:["Resume notifications","Återuppta notiser"],
      until:["Muted until","Tystad till"],duration:["Mute duration","Tystnadens längd"],
      changed:["Could not save this change. Refresh the incident list and try again.","Kunde inte spara ändringen. Uppdatera incidentlistan och försök igen."],
      hour1:["1 hour","1 timme"],hour24:["24 hours","24 timmar"],hour168:["7 days","7 dagar"],
      explain:["Acknowledge this incident or mute future notifications for this check. Health and history stay visible.","Kvittera incidenten eller tysta kommande notiser för kontrollen. Hälsa och historik visas fortfarande."],
      status:["Status","Status"],
      writers:["History writes","Historikskrivning"],writeOk:["No reported error","Inget rapporterat fel"],
      window:["Losses, failed channels and gaps cover the last 24 hours. Queue depths reflect the latest check.","Förluster, misslyckade kanaler och avbrott gäller de senaste 24 timmarna. Köerna visar senaste kontrollen."],
      files:["Database files","Databasfiler"],allocated:["File size (MB)","Filstorlek (MB)"],usedSpace:["Allocated in use (MB)","Allokerat i bruk (MB)"],reusableSpace:["Reusable (MB)","Återanvändbart (MB)"],fileNote:["Freed SQLite pages can be reused; the file need not shrink after pruning.","Frigjorda SQLite-sidor kan återanvändas; filen behöver inte krympa efter rensning."],minDays:["Minimum days","Minsta antal dagar"],
      module:["Cerberus","Cerberus"],subtitle:["Monitoring health and local storage","Övervakningens hälsa och lokal lagring"],
      modules:["Modules","Moduler"],storage:["Storage","Lagring"],diagnostics:["Diagnostics","Diagnostik"],
      incidents:["Incidents","Incidenter"],timeline:["Timeline","Tidslinje"],overview:["Overview","Översikt"],
      loading:["Loading Cerberus…","Hämtar Cerberus…"],failedLoad:["Could not load Cerberus.","Kunde inte läsa in Cerberus."],
      healthy:["Healthy","Frisk"],degraded:["Degraded","Nedsatt"],warning:["Warning","Varning"],critical:["Critical","Kritisk"],
      unknown:["Unknown","Okänd"],ok:["On target","Uppnått mål"],learning:["Learning","Samlar underlag"],info:["Below target","Under målet"],
      security:["Checkpoint Charlie","Checkpoint Charlie"],automation:["Automation Monitor","Automation Monitor"],system:["System Monitor","System Monitor"],cerberus:["Cerberus","Cerberus"],
      good:["Healthy modules","Friska moduler"],activeNow:["Active incidents","Aktiva incidenter"],uptime:["Monitoring uptime · 24 h","Övervakningstid · 24 h"],
      gaps:["Monitoring gaps","Avbrott"],last:["Last successful check","Senaste lyckade kontroll"],health:["Health","Hälsa"],
      clear:["No active incidents","Inga aktiva incidenter"],check:["Check","Kontroll"],level:["Severity","Allvarlighetsgrad"],
      history:["Recorded incidents","Registrerade incidenter"],first:["First observed","Först observerad"],latest:["Last observed","Senast observerad"],
      cleared:["Cleared at","Återställd"],peak:["Peak severity","Högsta nivå"],unresolved:["No recorded recovery","Ingen registrerad återställning"],
      note:["Consecutive checks are grouped within the selected period. Times reflect retained samples.","Kontroller i följd grupperas inom vald period. Tiderna bygger på sparade mätningar."],
      empty:["No observations in this period","Inga observationer under perioden"],missing:["History unavailable. Live status is shown separately.","Historiken är otillgänglig. Aktuell status visas separat."],
      size:["Database size","Databasstorlek"],free:["Free disk space","Ledigt diskutrymme"],growth:["Growth · 24 h","Tillväxt · 24 h"],growth_week:["Growth · 7 days","Tillväxt · 7 dagar"],
      store:["History","Historik"],rows:["Records / limit","Poster / gräns"],rate:["Records per day","Poster per dag"],forecast:["Forecast","Prognos"],
      target:["Estimated / target days","Prognos / mål i dagar"],suggested:["Suggested capacity","Föreslagen kapacitet"],evidence:["Evidence (days)","Underlag (dagar)"],
      removed:["Removed by age / limit","Rensade efter ålder / gräns"],starts:["Automation starts","Automationsstarter"],findings:["Automation findings","Automationsfynd"],
      capacityNote:["Updated about every 15 minutes. Forecasts need seven days of evidence before they affect health.","Uppdateras ungefär var 15:e minut. Prognoser påverkar hälsan först efter sju dagars underlag."],
      daily:["Daily summary rows · 365 UTC days","Dagssummor i antal rader · 365 UTC-dagar"],samples:["Checks","Kontroller"],sessions:["Session starts","Sessionsstarter"],
      dropped:["Dropped records","Förlorade poster"],failed:["Failed channels","Misslyckade kanaler"],pending:["Pending records","Väntande poster"],recoveries:["Cleared checks","Återställda kontroller"],
      queues:["Queues","Köer"],automation_errors:["Automation errors","Automationsfel"],source:["Module","Modul"],hour:["Hour (UTC)","Timme (UTC)"],day:["Day (UTC)","Dygn (UTC)"],
      trend:["Peak severity per interval. Grey marks intervals with no samples.","Högsta nivå per intervall. Grått markerar intervall utan mätningar."],
      waiting:["Waiting for the first successful check","Väntar på första lyckade kontrollen"],unavailable:["Unavailable","Otillgänglig"],
      queue:["Queue pressure","Köbelastning"],heartbeat:["Delayed check","Försenad kontroll"],write:["Write failure","Skrivfel"],read:["Read failure","Läsfel"],capacity:["History capacity","Historikkapacitet"],
      retention:["Overdue cleanup","Försenad rensning"],logging:["Logging","Loggning"],listeners:["Event listeners","Händelselyssnare"],delivery:["Notification delivery","Notisleverans"],
      gap:["Monitoring gap","Övervakningsavbrott"],loss:["Lost records","Förlorade poster"],disk:["Disk space","Diskutrymme"],notification:["Notification channel","Notiskanal"],
      no_target:["Missing destination","Mottagare saknas"],notify_action:["Notification action","Notisåtgärd"],notify_entity:["Notification entity","Notisentitet"],
      persistent:["Persistent notifications","Beständiga notiser"],alert_task:["Notification task","Notisprocess"],lookup_task:["IP lookup task","IP-uppslag"],intelligence:["IP Intelligence","IP Intelligence"]
    };
const WD_TABS=["overview","modules","incidents","storage","timeline","diagnostics"];
const WD_PERIOD=["incidents","timeline"];
const SYSTEM_TABS=["overview","incidents","records","integrations","timeline","sysMuted"];
const TEXT = {
  en: {
    sysNotice: "System notifications",
    sysConfirm: "Send a System Monitor test to the saved destinations?",
    sysOff: "Enable System notifications in Configure first.",
    sysDelay: "Automatic notices paused until",
    records: "Occurrences",
    sysMuted: "Exceptions",
    sysPause: "Mute notifications",
    sysRestore: "Resume notifications",
    sysDelete: "Delete occurrence",
    sysPrompt: "Permanently remove this occurrence from System Monitor? Type DELETE to confirm.",
    sysRecordHelp: "Review individual log entries. Deleting one updates the chart. The original HA log remains.",
    sysMuteHelp: "Notification exceptions only. Logging and status checks continue.",
    sysDuration: "Current issue duration",
    sysRecovered: "Recoveries in period",
    sysMuteLabel: "Mute for",
    rateLimit: "API rate limit",
    authentication: "Authentication or access",
    apiFailure: "API or server error",
    sysLiveHelp: "Current status per domain. Duration runs from first observation. Recovery counts follow the selected period.",

    sysTitle: "System Monitor",
    sysSub: "System errors and integration health",
    incidents: "Incidents",
    integrations: "Integrations",
    timeline: "Timeline",
    sysWarnings: "Warnings",
    sysWarning: "Warning",
    sysWarningsOff: "Warning capture off",
    sysActivity: "System log activity",
    errorGroups: "Errors and critical",
    sysKnownSaved: "Known label saved.",
    sysKnownRemoved: "Known label removed.",
    sysKnownFailed: "Could not verify the saved label. Refresh and retry.",
    sysKnownSaving: "Saving label…",
    sysUnreviewed: "Unreviewed",
    sysUnreviewedCount: "unreviewed",
    sysAcknowledgedCount: "acknowledged",
    sysKnownCount: "known",
    sysUnmarkedCount: "unmarked",
    sysAckGroup: "Acknowledge all in period",
    sysAckGroupConfirm: "Acknowledge all occurrences of this exact group in the selected period? They will be removed from pending error threshold calculations, but history stays intact. Future occurrences must be reviewed separately.",
    sysAckGroupSaving: "Acknowledging occurrences…",
    sysAckGroupSaved: "{count} occurrences acknowledged.",
    sysAckGroupFailed: "Could not verify the group acknowledgement. Refresh and retry.",
    sysReviewHelp: "Known labels a recurring group; Acknowledge reviews existing occurrences, not future ones. Neither deletes history or mutes future notifications. Use Mute notifications under Integrations to silence a domain.",
    sysTotalHelp: "Totals cover the selected period, including acknowledged occurrences. Select a severity to review its unreviewed entries; choose All under Review for history.",
    sysAckHelp: "Acknowledgement removes a pending occurrence from error notification calculations. Reopen restores the review state without replaying notifications.",
    deprecation: "Deprecation",
    compatibility: "Compatibility error",
    dnsFailure: "DNS resolution failure",
    tlsFailure: "SSL/TLS certificate or handshake error",
    deviceUnavailable: "Device unavailable",
    dataUnavailable: "Data unavailable",
    configuration: "Configuration error",
    dependency: "Dependency error",
    setupFailure: "Integration setup failure",
    updateFailure: "Data update failure",
    serviceFailure: "Service call failure",
    databaseFailure: "Database error",
    blockingCall: "Blocking I/O",
    sysError: "Errors", sysLevel: "Log level", sysOne: "Error",
    sysGroups: "Error groups",
    sysTrend: "Errors over time",
    sysTop: "Most frequent errors",
    attentionNow: "Needs attention now",
    attention: "Needs attention",
    sysLogs: "Open system logs",
    sysSearch: "Search source",
    sysFilter: "Filter",
    sysState: "Current state",
    sysCategory: "Category",
    sysCount: "Occurrences",
    sysSource: "Source",
    sysOrigin: "Integration / Core version",
    sysEmpty: "No matching observations.",
    sysHint: "Grouped by source, level and category. Use the timestamps to find details in system logs.",
    sysLive: "Current status by domain. A loaded integration may still report errors.",
    sysTimeline: "Observed integration changes and Core versions. Monitoring can start during a reload.",
    sysDropped: "Dropped since load",
    sysLoading: "Loading system data…",
    sysFailed: "System data unavailable. Refresh to check the result.",
    known: "Known",
    unknownGroup: "Unmarked",
    newGroup: "First seen in period",
    repeatGroup: "Repeated",
    markKnown: "Mark as known",
    unmark: "Remove known label",
    setup_error: "Setup failed",
    setup_retry: "Retrying setup",
    migration_error: "Migration failed",
    failed_unload: "Unload failed",
    reauth: "Reauthentication required",
    loaded: "Loaded",
    pending: "Not fully loaded",
    recovered: "Loaded again",
    untracked: "No longer tracked",
    attached: "Monitor started",
    startup: "Core startup observed",
    versionChanged: "Core version changed",
    timeout: "Timeout",
    connection: "Connection",
    permission: "Permission",
    invalidData: "Data or type",
    osError: "Operating system",
    other: "Unclassified",

    ignored:"Ignored", activeRule:"Active exception", viewRules:"View exceptions", deleteOne:"Delete finding",
    deleteOneNote:"Permanently delete this occurrence and update the finding count? Starts, monitoring rules and other findings stay intact. This cannot be undone.",
    exceptions:"Exceptions",exceptionsHelp:"Active rules by automation. Restore a rule to resume the default. Full exclusions are managed in integration settings.",
    configureRule:"Configure monitoring", ignore:"Ignore similar findings", restoreRule:"Restore default",applyRule:"Apply",cancelRule:"Cancel",
    ruleType:"Check",ruleMode:"Setting",durationRule:"Duration from now",period1:"24 hours",period7:"7 days",period30:"30 days",forever:"Permanent",
    limit:"Custom threshold",mute:"Ignore this check",mutedRule:"Ignored",defaultRule:"Default",burstLimit:"Starts in 60 seconds",conflictLimit:"Conflict window in seconds",
    ruleNote:"Applies to this check for this automation only. Starts and existing findings remain. Saving replaces the current rule for this check.",
    conflictNote:"Ignoring conflicts covers either role. A custom window applies when this automation sends the second command.",
    typeWord:"To confirm, type",deleteWord:"DELETE",expiresRule:"Expires",groupMode:"Show",grouped:"Grouped",individual:"Individual",firstSeenRule:"First",reviewEach:"Review individually",
    historyAction:"History", review:"Review", open:"Open", handled:"Acknowledged", ack:"Acknowledge", reopen:"Reopen",
    trace:"View trace", clear:"Clear history", failedReview:"Could not update history. Refresh and check the result.",
    clearConfirm:"Permanently clear all Automation Monitor history for this entity across all dates? This also removes shared conflicts and resets inactivity tracking. The automation and Home Assistant traces stay intact. This cannot be undone.",
    autoLoading:"Loading automations…",

    "autoTitle": "Automation Monitor",
    "autoSub": "Runs and diagnostics",
    "inventory": "Automations",
    "findings": "Findings",
    "inactivity": "Inactivity",
    "starts": "Starts",
    "errors": "Execution errors",
    "bursts": "Possible loops",
    "conflicts": "Possible conflicts",
    "executionError": "Execution error",
    "burst": "Possible loop",
    "conflict": "Possible conflict",
    "name": "Name",
    "minimumIdle": "Minimum days",
    "autoSearch": "Search name or entity ID",
    "noIdle": "No enabled automation has reached this observation threshold.",
    "noStarts": "No starts or errors observed in this period.",
    "autoEmpty": "No matching observations.",
    "automation": "Automation",
    "evidence": "Details",
    "perMinute": "starts in 60 seconds",
    "errorHint": "Check the automation trace at this time.",
    "observedDays": "Observed days without starts",
    "lastStart": "Last observed start",
    "state": "State",
    "on": "Enabled",
    "off": "Disabled",
    "excluded": "Excluded",
    "autoGap": "Some details may be missing. Daily totals can outlast details.",
    "idleHelp": "Counts enabled observation time since the last start or reset. This view is independent of the chart range.",
    "findingHelp": "Open hides acknowledged findings and checks currently ignored. Select All for history. Conflicting commands appear in time order.",
    "inventoryHelp": "Current automations, sorted by selected period. Last start includes earlier retained observations.",
    "enabledNow": "enabled now",
    "runTrend": "Automation activity",
    "topRuns": "Most frequent starts",
    "autoNote": "Includes manual starts. Only recognized execution error logs are counted. A start does not confirm success.",
    "autoLoadError": "Could not load automation history. Check the integration.",
    "modules": "Modules",
    "30": "30 days",
    "90": "90 days"
,
    autoFailed:"Last delivery failed", autoPartial:"Partial delivery",autoPersistent:"Persistent notification only",autoTarget:"No destination",
    autoNotice:"Automation notifications",autoLevel:"Test sound",autoNoticeOff:"Enable Automation notifications under Configure first.",autoNoticeConfirm:"Send an Automation Monitor test to the saved destinations? A notify group reaches all members.",
    testButton:"Send test notification", testLevel:"Simulated risk level", testConfirm:"Send a test to your saved destinations? Listen on the receiving phone, not in this browser.", criticalWarning:"A critical iOS sound may override mute and Focus.",
    test_pending:"Sending test…", test_accepted:"Home Assistant accepted the test. Check your device.", test_persistent_only:"Only the persistent Home Assistant notification was sent.",
    test_disabled:"Enable alert delivery first.", test_quiet:"Quiet hours. Test skipped. Nothing queued.", test_no_target:"Configure a notification destination first.",
    test_failed:"Test failed. Check your notification settings.", test_partial:"One destination failed. Check the phone and Home Assistant notifications.", test_wait:"Wait a few seconds before testing again.",

    overview: "Overview", events: "Events", sources: "IP sources", alerts: "Alerts",
    module: "Checkpoint Charlie", subtitle: "Security monitoring", refresh: "Refresh",
    settings: "Integration settings", updated: "Updated", period: "Time range",
    d1: "Last 24 hours", d7: "Last 7 days", d30: "Last 30 days", d90: "Last 90 days", d365: "365 UTC days",
    risk: "Current risk level", current: "Latest assessment", noIndicators: "No active risk indicators in the latest assessment.",
    monitorWarning: "Monitoring gaps or dropped records detected. The assessment may be incomplete.", chartData: "View exact values", riskNote: "Observed indicators, not a confirmed intrusion.", riskUnknown: "Risk assessment unavailable",
    failures: "Authentication failures", external: "Unique external IPs", bans: "Observed IP bans", probes: "Suspected probes",
    activity: "Security activity", utcBuckets: "UTC time buckets", hourly: "Hourly activity", daily: "Daily activity", weekly: "7-day buckets",
    topSources: "Most active IP sources", recentEvents: "Recent events", allSources: "All sources", allEvents: "All events",
    monitoring: "Monitoring status", logging: "Log monitoring", storage: "History storage", intelligence: "IP Intelligence",
    notifications: "Alert delivery", dropped: "Dropped records since start", budget: "Requests today", cached: "Cached profiles",
    active: "Active", inactive: "Check status", unknown: "Unknown", normal: "Normal", low: "Low", medium: "Medium", high: "High", critical: "Critical",
    ready: "Ready", checking: "Checking", disabled: "Disabled", local_limit: "Local limit reached", provider_limit: "Provider limit reached",
    auth_error: "Invalid API key", unavailable: "Unavailable", storage_error: "Storage error", quiet_hours: "Quiet hours",
    cooldown: "Cooldown", dispatching: "Dispatching", delivery_error: "Delivery error", dispatched: "Dispatched", partial: "Partial", failed: "Failed", reserved: "Reserved / unknown",
    search: "Search IP, path, client, ISP or country code", scope: "Source scope", kind: "Event type", sort: "Sort by", severity: "Risk level",
    all: "All", scope_external: "External", local: "Local", auth_failure: "Rejected authentication", ban: "Observed ban", probe: "Suspected probe",
    recent: "Most recent", failuresSort: "Most failures", date: "Time", ip: "IP address", event: "Event", path: "Request path", client: "Client",
    country: "Country / network", score: "Abuse score", last: "Last seen", first: "First seen", singleMatch:"Match", total: "Matches",
    noEvents: "No matching security events.", noSources: "No matching IP sources.", noAlerts: "No alert attempts in this period.",
    emptyTrend: "No observed security events in this period.", access: "Administrator access is required.",
    error: "Security data could not be loaded. Check the integration and try again.", loading: "Loading security data…", retry: "Try again",
    previous: "Previous", next: "Next", page: "Page", of: "of", close: "Close", profile: "IP profile", timeRange: "Selected period",
    fresh: "Fresh", stale: "Stale", not_checked: "Not checked", not_eligible: "Not eligible", provider: "Reputation provider",
    network: "Network information", isp: "ISP", usage: "Usage type", domain: "Domain", hostnames: "Hostnames", tor: "Tor indicator",
    whitelisted: "Provider whitelist", reports: "Reports", reporters: "Distinct reporters", lastReport: "Last report", checked: "Checked",
    yes: "Yes", no: "No", paths: "Observed request paths", clients: "Observed client families", profileMissing: "No observations for this IP in the selected period.",
    profileNote: "Location and reputation describe an IP address, not the identity or location of an attacker. Client hints can be spoofed.",
    observed: "Observed events", deferred: "Deferred summary", outcome: "Dispatch outcome", channels: "Channels", eventChannel: "Automation event",
    persistentChannel: "Persistent notification", notifyChannel: "Notifier", deliveryChannel: "Delivery", sent: "Action accepted", notSent: "Failed",
    alertNote: "A dispatched action does not guarantee delivery to a device.", alertAttempts: "Alert attempts",
    authentication_failures: "Authentication failures in 15 min",
    repeated_sources: "Sources exceeding the per-IP threshold in 10 min", suspected_probes: "Suspected probes in 15 min",
    reputation_sources: "Sources with elevated fresh reputation", repeated_reputation: "Repeated sources with elevated reputation",
    observed_bans: "Observed bans in 15 min", distributed_attempts: "Distinct external sources in 15 min",
    authentication_burst: "Failures in 5 min", combined_burst_distribution: "Combined burst and distributed activity",
    dataNote: "Recorded observations only. Gaps in monitoring may affect counts.", scoreNote: "Provider score, not a probability of intrusion.",
  },
  sv: {
    sysNotice: "Systemnotiser",
    sysConfirm: "Skicka en testnotis från System Monitor till sparade mottagare?",
    sysOff: "Aktivera Systemnotiser under Konfigurera först.",
    sysDelay: "Automatiska notiser pausade till",
    records: "Förekomster",
    sysMuted: "Undantag",
    sysPause: "Tysta notiser",
    sysRestore: "Återuppta notiser",
    sysDelete: "Radera förekomst",
    sysPrompt: "Radera denna förekomst permanent från System Monitor? Skriv RADERA för att bekräfta.",
    sysRecordHelp: "Granska enskilda loggposter. Radering uppdaterar diagrammet. Originalloggen finns kvar i HA.",
    sysMuteHelp: "Undantag för notiser. Loggning och statuskontroller fortsätter.",
    sysDuration: "Pågående problem",
    sysRecovered: "Återhämtningar under perioden",
    sysMuteLabel: "Tysta i",
    rateLimit: "API-begränsning",
    authentication: "Inloggning eller behörighet",
    apiFailure: "API- eller serverfel",
    sysLiveHelp: "Aktuell status per domän. Tid räknas från första observationen. Återhämtningar gäller vald period.",

    sysTitle: "System Monitor",
    sysSub: "Systemfel och integrationsstatus",
    incidents: "Incidenter",
    integrations: "Integrationer",
    timeline: "Tidslinje",
    sysWarnings: "Varningar",
    sysWarning: "Varning",
    sysWarningsOff: "Varningsloggning av",
    sysActivity: "Systemloggens aktivitet",
    errorGroups: "Fel och kritiska fel",
    sysKnownSaved: "Kändmarkeringen sparades.",
    sysKnownRemoved: "Kändmarkeringen togs bort.",
    sysKnownFailed: "Kunde inte verifiera markeringen. Uppdatera och försök igen.",
    sysKnownSaving: "Sparar markering…",
    sysUnreviewed: "Ogranskade",
    sysUnreviewedCount: "ogranskade",
    sysAcknowledgedCount: "kvitterade",
    sysKnownCount: "kända",
    sysUnmarkedCount: "omarkerade",
    sysAckGroup: "Kvittera alla i perioden",
    sysAckGroupConfirm: "Kvittera alla förekomster i exakt denna grupp under vald period? De tas bort från väntande felberäkningar för notiser, men historiken finns kvar. Nya förekomster behöver granskas separat.",
    sysAckGroupSaving: "Kvitterar förekomster…",
    sysAckGroupSaved: "{count} förekomster kvitterade.",
    sysAckGroupFailed: "Kunde inte verifiera gruppkvitteringen. Uppdatera och försök igen.",
    sysReviewHelp: "Kändmarkeringen gäller en återkommande grupp. Kvittering granskar befintliga förekomster, inte framtida. Ingen av dem raderar historiken eller tystar framtida notiser. Tysta notiser under Integrationer för att tysta en domän.",
    sysTotalHelp: "Antalen gäller vald period, inklusive kvitterade förekomster. Välj en nivå för att granska dess ogranskade poster; välj Alla under Hantering för historiken.",
    sysAckHelp: "Kvittering tar bort en väntande förekomst från felberäkningar för notiser. Öppna igen återställer granskningsstatus utan att skicka gamla notiser på nytt.",
    deprecation: "Föråldrad funktion",
    compatibility: "Kompatibilitetsfel",
    dnsFailure: "DNS-uppslagsfel",
    tlsFailure: "SSL/TLS-certifikat- eller handskakningsfel",
    deviceUnavailable: "Enheten är otillgänglig",
    dataUnavailable: "Data saknas",
    configuration: "Konfigurationsfel",
    dependency: "Beroendefel",
    setupFailure: "Integrationen kunde inte starta",
    updateFailure: "Datauppdateringsfel",
    serviceFailure: "Fel vid tjänsteanrop",
    databaseFailure: "Databasfel",
    blockingCall: "Blockerande I/O",
    sysError: "Fel", sysLevel: "Loggnivå", sysOne: "Fel",
    sysGroups: "Felgrupper",
    sysTrend: "Fel över tid",
    sysTop: "Vanligaste felen",
    attentionNow: "Kräver åtgärd nu",
    attention: "Kräver åtgärd",
    sysLogs: "Öppna systemloggar",
    sysSearch: "Sök efter källa",
    sysFilter: "Filter",
    sysState: "Aktuell status",
    sysCategory: "Kategori",
    sysCount: "Antal",
    sysSource: "Källa",
    sysOrigin: "Integration / Core-version",
    sysEmpty: "Inga matchande observationer.",
    sysHint: "Grupperat efter källa, nivå och kategori. Sök på tidpunkten i systemloggen för detaljer.",
    sysLive: "Aktuell status per domän. En inläst integration kan fortfarande rapportera fel.",
    sysTimeline: "Observerade statusändringar och Core-versioner. Övervakningen kan starta vid en omladdning.",
    sysDropped: "Tappade sedan start",
    sysLoading: "Hämtar systemdata…",
    sysFailed: "Systemdata saknas. Uppdatera för att kontrollera resultatet.",
    known: "Kända",
    unknownGroup: "Omarkerade",
    newGroup: "Först observerad i perioden",
    repeatGroup: "Återkommande",
    markKnown: "Markera som känt",
    unmark: "Ta bort kändmarkering",
    setup_error: "Konfiguration misslyckades",
    setup_retry: "Nytt startförsök",
    migration_error: "Migrering misslyckades",
    failed_unload: "Avlastning misslyckades",
    reauth: "Ny inloggning krävs",
    loaded: "Inläst",
    pending: "Inte helt inläst",
    recovered: "Inläst igen",
    untracked: "Övervakas inte längre",
    attached: "Övervakningen startade",
    startup: "Core-uppstart observerad",
    versionChanged: "Core-version ändrad",
    timeout: "Tidsgräns överskriden",
    connection: "Anslutning",
    permission: "Behörighet",
    invalidData: "Data eller typ",
    osError: "Operativsystem",
    other: "Oklassificerat",

    ignored:"Ignorerade", activeRule:"Aktivt undantag", viewRules:"Visa undantag", deleteOne:"Radera avvikelse",
    deleteOneNote:"Radera denna förekomst permanent och uppdatera antalet avvikelser? Starter, regler och övriga avvikelser finns kvar. Åtgärden går inte att ångra.",
    exceptions:"Undantag",exceptionsHelp:"Aktiva regler per automation. Återställ en regel för att använda standardvärdet igen. Helt undantagna automationer hanteras i integrationsinställningarna.",
    configureRule:"Anpassa övervakning",ignore:"Ignorera liknande avvikelser",restoreRule:"Återställ standard",applyRule:"Tillämpa",cancelRule:"Avbryt",
    ruleType:"Kontroll",ruleMode:"Inställning",durationRule:"Giltighet från nu",period1:"24 timmar",period7:"7 dagar",period30:"30 dagar",forever:"Permanent",
    limit:"Eget gränsvärde",mute:"Ignorera denna kontroll",mutedRule:"Ignorerad",defaultRule:"Standard",burstLimit:"Starter på 60 sekunder",conflictLimit:"Tidsfönster för konflikt i sekunder",
    ruleNote:"Gäller bara vald kontroll för denna automation. Starter och tidigare avvikelser finns kvar. Den nya regeln ersätter befintlig regel för denna kontroll.",
    conflictNote:"Ett undantag gäller båda rollerna. Ett eget tidsfönster används när automationen ger det andra kommandot.",
    typeWord:"Bekräfta genom att skriva",deleteWord:"RADERA",expiresRule:"Gäller till",groupMode:"Visa",grouped:"Grupperade",individual:"Enskilda",firstSeenRule:"Första",reviewEach:"Granska enskilt",
    historyAction:"Historik", review:"Hantering", open:"Öppna", handled:"Kvitterad", ack:"Kvittera", reopen:"Öppna igen",
    trace:"Visa spårning", clear:"Rensa historik", failedReview:"Kunde inte uppdatera historiken. Uppdatera sidan och kontrollera resultatet.",
    clearConfirm:"Rensa all historik för denna entitet i Automation Monitor för alla datum? Även gemensamma konflikter tas bort och inaktivitetstiden nollställs. Automationen och Home Assistants spårningar finns kvar. Åtgärden går inte att ångra.",
    autoLoading:"Hämtar automationer…",

    "autoTitle": "Automation Monitor",
    "autoSub": "Körningar och diagnostik",
    "inventory": "Automationer",
    "findings": "Avvikelser",
    "inactivity": "Inaktivitet",
    "starts": "Starter",
    "errors": "Körfel",
    "bursts": "Möjliga loopar",
    "conflicts": "Möjliga konflikter",
    "executionError": "Körfel",
    "burst": "Möjlig loop",
    "conflict": "Möjlig konflikt",
    "name": "Namn",
    "minimumIdle": "Minsta antal dagar",
    "autoSearch": "Sök namn eller entitets-ID",
    "noIdle": "Ingen aktiverad automation har uppnått gränsen för observationstid.",
    "noStarts": "Inga starter eller körfel har observerats under perioden.",
    "autoEmpty": "Inga matchande observationer.",
    "automation": "Automation",
    "evidence": "Detaljer",
    "perMinute": "starter på 60 sekunder",
    "errorHint": "Kontrollera automationens spårning vid denna tidpunkt.",
    "observedDays": "Observerade dagar utan start",
    "lastStart": "Senast observerade start",
    "state": "Status",
    "on": "Aktiverad",
    "off": "Avstängd",
    "excluded": "Undantagna",
    "autoGap": "Vissa detaljer kan saknas. Dagssummor kan finnas kvar längre.",
    "idleHelp": "Räknar aktiverad observationstid sedan senaste start eller nollställning, oberoende av diagrammets tidsperiod.",
    "findingHelp": "Öppna döljer kvitterade avvikelser och kontroller som ignoreras just nu. Välj Alla för historik. Motstridiga kommandon visas i tidsordning.",
    "inventoryHelp": "Nuvarande automationer sorterade för vald period. Senaste start kan ligga före perioden.",
    "enabledNow": "aktiverade nu",
    "runTrend": "Automationsaktivitet",
    "topRuns": "Flest starter",
    "autoNote": "Manuella starter ingår. Endast identifierade loggade körfel räknas. En start bekräftar inte att körningen lyckades.",
    "autoLoadError": "Kunde inte läsa automationshistoriken. Kontrollera integrationen.",
    "modules": "Moduler",
    "30": "30 dagar",
    "90": "90 dagar"
,
    autoFailed:"Senaste leverans misslyckades",autoPartial:"Delvis levererad",autoPersistent:"Endast beständig notis",autoTarget:"Mottagare saknas",
    autoNotice:"Automationsnotiser",autoLevel:"Testljud",autoNoticeOff:"Aktivera automationsnotiser under Konfigurera först.",autoNoticeConfirm:"Skicka en testnotis från Automation Monitor till sparade mottagare? Alla i en notisgrupp får testet.",
    testButton:"Skicka testnotis", testLevel:"Simulerad risknivå", testConfirm:"Skicka en testnotis till dina sparade mottagare? Ljudet hörs på mottagarens telefon, inte i webbläsaren.", criticalWarning:"Kritiskt iOS-ljud kan åsidosätta tyst läge och Fokus.",
    test_pending:"Skickar test…", test_accepted:"Home Assistant tog emot testet. Kontrollera din enhet.", test_persistent_only:"Endast den beständiga Home Assistant-notisen skickades.",
    test_disabled:"Aktivera notifieringar först.", test_quiet:"Tysta timmar. Testet avbröts och sparas inte till senare.", test_no_target:"Ange först en mottagare för notifieringar.",
    test_failed:"Testet misslyckades. Kontrollera notifieringsinställningarna.", test_partial:"En leverans misslyckades. Kontrollera telefonen och Home Assistant.", test_wait:"Vänta några sekunder innan du testar igen.",

    overview: "Översikt", events: "Händelser", sources: "IP-källor", alerts: "Notifieringar",
    module: "Checkpoint Charlie", subtitle: "Säkerhetsövervakning", refresh: "Uppdatera",
    settings: "Integrationsinställningar", updated: "Uppdaterad", period: "Tidsperiod",
    d1: "Senaste 24 timmarna", d7: "Senaste 7 dagarna", d30: "Senaste 30 dagarna", d90: "Senaste 90 dagarna", d365: "365 UTC-dagar",
    risk: "Aktuell risknivå", current: "Senaste bedömning", noIndicators: "Inga aktiva riskindikatorer vid senaste bedömningen.",
    monitorWarning: "Övervakningsavbrott eller tappade poster har upptäckts. Bedömningen kan vara ofullständig.", chartData: "Visa exakta värden", riskNote: "Observerade indikatorer, inte bekräftat intrång.", riskUnknown: "Riskbedömning saknas",
    failures: "Autentiseringsfel", external: "Unika externa IP-adresser", bans: "Observerade IP-blockeringar", probes: "Misstänkta sonderingar",
    activity: "Säkerhetsaktivitet", utcBuckets: "Tidsintervall i UTC", hourly: "Aktivitet per timme", daily: "Aktivitet per dag", weekly: "7-dagarsintervall",
    topSources: "Mest aktiva IP-källor", recentEvents: "Senaste händelser", allSources: "Alla källor", allEvents: "Alla händelser",
    monitoring: "Övervakningsstatus", logging: "Loggövervakning", storage: "Historiklagring", intelligence: "IP Intelligence",
    notifications: "Notifieringsstatus", dropped: "Tappade poster sedan start", budget: "Uppslag idag", cached: "Cachade profiler",
    active: "Aktiv", inactive: "Kontrollera status", unknown: "Okänd", normal: "Normal", low: "Låg", medium: "Måttlig", high: "Hög", critical: "Kritisk",
    ready: "Redo", checking: "Kontrollerar", disabled: "Inaktiverad", local_limit: "Lokal gräns nådd", provider_limit: "Leverantörens gräns nådd",
    auth_error: "Ogiltig API-nyckel", unavailable: "Otillgänglig", storage_error: "Lagringsfel", quiet_hours: "Tysta timmar",
    cooldown: "Paus mellan notiser", dispatching: "Skickar", delivery_error: "Leveransfel", dispatched: "Skickad", partial: "Delvis", failed: "Misslyckad", reserved: "Reserverad / okänd",
    search: "Sök IP, sökväg, klient, operatör eller landskod", scope: "Källtyp", kind: "Händelsetyp", sort: "Sortera efter", severity: "Risknivå",
    all: "Alla", scope_external: "Extern", local: "Lokal", auth_failure: "Avvisad autentisering", ban: "Observerad blockering", probe: "Misstänkt sondering",
    recent: "Senast observerad", failuresSort: "Flest fel", date: "Tid", ip: "IP-adress", event: "Händelse", path: "Sökväg", client: "Klient",
    country: "Land / nätverk", score: "Missbrukspoäng", last: "Senast sedd", first: "Först sedd", singleMatch:"Träff", total: "Träffar",
    noEvents: "Inga matchande säkerhetshändelser.", noSources: "Inga matchande IP-källor.", noAlerts: "Inga notifieringsförsök under perioden.",
    emptyTrend: "Inga observerade säkerhetshändelser under perioden.", access: "Administratörsbehörighet krävs.",
    error: "Säkerhetsdata kunde inte hämtas. Kontrollera integrationen och försök igen.", loading: "Hämtar säkerhetsdata…", retry: "Försök igen",
    previous: "Föregående", next: "Nästa", page: "Sida", of: "av", close: "Stäng", profile: "IP-profil", timeRange: "Vald period",
    fresh: "Aktuell", stale: "Inaktuell", not_checked: "Ej kontrollerad", not_eligible: "Ej uppslagsbar", provider: "Säkerhetsleverantör",
    network: "Nätverksinformation", isp: "Operatör", usage: "Nätverkstyp", domain: "Domän", hostnames: "Värdnamn", tor: "Tor-indikator",
    whitelisted: "Leverantörens vitlista", reports: "Rapporter", reporters: "Unika rapportörer", lastReport: "Senaste rapport", checked: "Kontrollerad",
    yes: "Ja", no: "Nej", paths: "Observerade sökvägar", clients: "Observerade klientfamiljer", profileMissing: "Inga observationer för denna IP under vald period.",
    profileNote: "Land och säkerhetsprofil beskriver en IP-adress, inte angriparens identitet eller plats. Klientuppgifter kan förfalskas.",
    observed: "Observerade händelser", deferred: "Uppskjuten sammanfattning", outcome: "Skickningsresultat", channels: "Kanaler", eventChannel: "Automationshändelse",
    persistentChannel: "Beständig notifiering", notifyChannel: "Notifierare", deliveryChannel: "Leverans", sent: "Åtgärd accepterad", notSent: "Misslyckad",
    alertNote: "En skickad åtgärd garanterar inte att enheten mottagit notisen.", alertAttempts: "Notifieringsförsök",
    authentication_failures: "Autentiseringsfel på 15 min",
    repeated_sources: "Källor över IP-gränsen på 10 min", suspected_probes: "Misstänkta sonderingar på 15 min",
    reputation_sources: "Källor med färsk förhöjd missbrukspoäng", repeated_reputation: "Upprepade källor med förhöjd missbrukspoäng",
    observed_bans: "Observerade blockeringar på 15 min", distributed_attempts: "Unika externa källor på 15 min",
    authentication_burst: "Fel på 5 min", combined_burst_distribution: "Kombinerad anhopning och spridda försök",
    dataNote: "Endast observerade händelser. Avbrott i övervakningen kan påverka antalen.", scoreNote: "Leverantörens poäng, inte sannolikheten för intrång.",
  },
};
// Provider, event, and user-supplied values must never become markup.
const esc = v => String(v ?? "—").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const number = v => typeof v === "number" && Number.isFinite(v) ? v : null;
const safeClass = v => ["normal","low","medium","high","critical","active","inactive","ready","checking","disabled","unavailable","storage_error","auth_error","delivery_error","local_limit","provider_limit","quiet_hours","cooldown","dispatching","dispatched","partial","failed","reserved","fresh","stale","external","local","unknown","not_checked","not_eligible"].includes(v) ? v : "unknown";
const icon = name => `<ha-icon icon="mdi:${esc(name)}" aria-hidden="true"></ha-icon>`;
const tabIcon = {modules:"puzzle-outline",storage:"database-outline",diagnostics:"stethoscope",records:"format-list-bulleted",sysMuted:"bell-off-outline",incidents:"alert-circle-outline",integrations:"puzzle-outline",timeline:"timeline-clock-outline",exceptions:"tune-variant",activity:"chart-bar",inventory:"robot-outline",findings:"alert-circle-outline",inactivity:"timer-outline",overview:"view-dashboard-outline",events:"format-list-bulleted",sources:"ip-network-outline",alerts:"bell-outline"};

class VantagePointPanel extends HTMLElement {
  constructor() {
    super();
    const root = this.attachShadow({mode:"open"});
    // The ShadowRoot persists across language changes and reconnects.
    root.addEventListener("click", event => this._click(event));
    root.addEventListener("change", event => this._change(event));
    root.addEventListener("input", event => {
      if(event.target.id==="clear-word"){
        this.shadowRoot.querySelector(".danger-delete").disabled=event.target.value!==this.t("deleteWord");
        return;
      }
      if (event.target.id !== "search") return;
      this._query = event.target.value.slice(0, 128);
      this._page = 0;
      this._request++;
      this._loading = false;
      clearTimeout(this._debounce);
      this._debounce = setTimeout(() => this._load(), 300);
    });
    this._wd=false;this._grouping="grouped";this._system=false;this._sysFilter="all";this._sysRecordReview="all";this._auto=false;this._order="starts";this._idle=30;this._finding="all";this._review="open";
    this._tab="overview"; this._days=7; this._page=0; this._query=""; this._scope="all";
    this._kind="all"; this._sort="failures"; this._severity="all";
    this._request=0; this._profileRequest=0; this._loading=false; this._data=null; this._lang="en";
  }
  set hass(value) {
    const before=this._hass?.user?.id, wasAdmin=this._hass?.user?.is_admin;
    const clockChanged=this._hass?.locale?.time_format!==value?.locale?.time_format;
    this._hass=value;
    const language=(value?.locale?.language || value?.language || "en").toLowerCase().split("-")[0];
    const changed=this._lang!==(language==="sv"?"sv":"en");
    this._lang=language==="sv"?"sv":"en";
    this.toggleAttribute("data-dark", Boolean(value?.themes?.darkMode));
    if (!this.isConnected || !this._built) return;
    this._setMenu();
    if (before!==value?.user?.id || wasAdmin!==value?.user?.is_admin) {
      this._lab=null;this._request++; this._profileRequest++; this._data=null; this._closeProfile();
      this._content().replaceChildren(); this._load();
    } else if (changed||clockChanged) {
      this._build(); this._load();
    }
  }
  set narrow(value) { this._narrow=value; this._setMenu(); }
  set panel(value) { this._panel=value; }
  connectedCallback() {
    if (!this._built) this._build();
    this._load();
    this._timer=setInterval(()=>{if(document.visibilityState==="visible"&&!this._loading&&!this._dialog()?.open)this._load(true);},60000);
  }
  disconnectedCallback() {
    clearInterval(this._timer); clearTimeout(this._debounce); this._request++; this._profileRequest++;
    this._data=null; this._loading=false; this._closeProfile();
    if(this._built)this._content().replaceChildren();
  }
  t(key) {return TEXT[this._lang][key] || TEXT.en[key] || key || "—";}
  n(v) {return number(v)===null?"—":new Intl.NumberFormat(this._lang).format(v);}
  _clock(){
    const locale=this._hass?.locale,format=locale?.time_format;
    if(format==="24")return {hourCycle:"h23"};
    if(format==="12")return {hourCycle:"h12"};
    const lang=format==="system"?undefined:(locale?.language||this._lang);
    try{return {hourCycle:new Intl.DateTimeFormat(lang,{hour:"numeric"}).resolvedOptions().hour12?"h12":"h23"};}
    catch{return {};}
  }
  date(v, timeOnly=false, utc=false) {
    if(!v)return "—"; const d=new Date(v); if(!Number.isFinite(d.getTime()))return "—";
    const options=timeOnly?{hour:"2-digit",minute:"2-digit"}:{month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"};
    Object.assign(options,this._clock());
    if(((this._auto&&this._days===365)||this._wd)&&!timeOnly)options.year="numeric";
    if((this._auto||this._system||this._wd)&&!timeOnly)options.second="2-digit";
    try{return new Intl.DateTimeFormat(this._lang,{...options,timeZone:utc?"UTC":this._hass?.config?.time_zone}).format(d);}
    catch{return new Intl.DateTimeFormat(this._lang,options).format(d);}
  }
  _content(){return this.shadowRoot.querySelector("#content");}
  _dialog(){return this.shadowRoot.querySelector("dialog");}
  _setMenu(){const m=this.shadowRoot?.querySelector("ha-menu-button");if(m){m.hass=this._hass;m.narrow=Boolean(this._narrow);}}
  _pill(key,label){return `<span class="pill ${safeClass(key)}"><span class="dot"></span>${esc(label??this.t(key))}</span>`;}
  _ip(ip){return `<button class="ip-link" data-action="profile" data-ip="${esc(ip)}">${esc(ip)} ${icon("chevron-right")}</button>`;}
  _option(value,label,selected){return `<option value="${esc(value)}" ${value===selected?"selected":""}>${esc(label)}</option>`;}
  _sysFilters(){
    if(this._tab==="overview")return "";
    const keys=this._tab==="records"?["all","warning","error","critical"]:this._tab==="incidents"?["all","newGroup","unknownGroup","known","repeatGroup","warning","errorGroups","error","critical"]:
      this._tab==="integrations"?["all","attention","reauth","setup_retry","setup_error","migration_error","failed_unload","loaded","pending"]:[];
    const label=esc(this.t("sysSearch"));
    return `<div class="filters"><label class="search">${icon("magnify")}<input id="search" type="search" maxlength="128" value="${esc(this._query)}" placeholder="${label}" aria-label="${label}"></label>
      ${keys.length?`<label><span>${esc(this.t("sysFilter"))}</span><select id="sysFilter">${keys.map(k=>this._option(k,this.t(k==="error"?"sysError":k==="warning"?"sysWarnings":k),this._sysFilter)).join("")}</select></label>`:""}${this._tab==="records"?`<label><span>${esc(this.t("review"))}</span><select id="sysRecordReview">${["all","open","handled"].map(k=>this._option(k,this.t(k==="open"?"sysUnreviewed":k),this._sysRecordReview)).join("")}</select></label>`:""}</div>${this._tab==="incidents"?`<div id="sys-review-status" class="muted sys-review-status" role="status" aria-live="polite"></div>`:""}`;
  }
  _systemView(d){
    const t=k=>esc(this.t(k)),s=d.summary,overview=d.view==="overview";
    const source=r=>`<strong class="mono wrap">${esc(r.source)}</strong>`;
    const state=r=>this._pill(["loaded","recovered"].includes(r.detail)?"active":["pending","untracked","startup","attached","versionChanged"].includes(r.detail)?"unknown":"medium",this.t(r.detail));
    const date=v=>esc(this.date(v));
    const level=r=>this._pill(r.kind==="critical"?"critical":r.kind==="warning"?"medium":"high",this.t(r.kind==="critical"?"critical":r.kind==="warning"?"sysWarning":"sysOne"));
    const knownBadge=r=>r.known?this._pill("active",this.t("known")):"";
    const reviewCounts=(r,metric=false)=>{
      if(!Number.isInteger(r?.unreviewed)||!Number.isInteger(r?.acknowledged))return "";
      return `<span class="sys-counts ${metric?"sys-metric-counts":""}"><small class="${r.unreviewed?"sys-review-open":"sys-review-clear"}">${this.n(r.unreviewed)} ${t("sysUnreviewedCount")}</small><small class="muted">${this.n(r.acknowledged)} ${t("sysAcknowledgedCount")}</small></span>`;
    };
    const operation=(op,key,label,extra="")=>`<button class="text-button ${extra}" data-operation="${op}" data-key="${esc(key)}">${t(label)}</button>`;
    let headers=["sysSource","sysLevel","sysCategory","sysCount","first","last","review"];
    let cells=r=>[source(r),level(r),t(r.detail),`<strong>${this.n(r.count)}</strong>${reviewCounts(r)}`,date(r.first),date(r.last),
        overview?(knownBadge(r)||t(r.fresh?"newGroup":"unknownGroup")):
        `<div class="sys-actions sys-review-actions">${knownBadge(r)}${r.count?`<button class="text-button" data-system="records" data-search="${esc(r.key)}">${t("records")}</button>`:""}<button class="text-button" data-mark="${esc(r.key)}" data-known="${!r.known}">${t(r.known?"unmark":"markKnown")}</button>${r.unreviewed>0?operation("ack_group",r.key,"sysAckGroup"):""}</div>`];
    const duration=v=>v==null?"—":`${Math.floor(v/86400)} d ${Math.floor(v%86400/3600)} h ${Math.floor(v%3600/60)} min`;
    if(d.view==="records"){
      headers=["date","sysSource","sysLevel","sysCategory","review"];
      cells=r=>[date(r.time),source(r),level(r),t(r.detail),
        `<div class="sys-actions">${knownBadge(r)}${this._pill(r.handled?"active":"medium",this.t(r.handled?"handled":"sysUnreviewed"))}${operation(r.handled?"reopen":"ack",r.id,r.handled?"reopen":"ack")}${operation("delete",r.id,"sysDelete","clear-history")}</div>`];
    }else if(d.view==="sysMuted"){
      headers=["sysSource","expiresRule","review"];
      cells=r=>[source(r),r.expires?date(r.expires):t("forever"),operation("restore",r.source,"sysRestore")];
    }else if(d.view==="integrations"){
      headers=["sysSource","sysState","sysDuration","sysRecovered","sysNotice"];
      cells=r=>[source(r),state(r),`<span title="${date(r.since)}">${duration(r.seconds)}</span>`,this.n(r.recoveries),r.muted?
        operation("restore",r.source,"sysRestore"):`<div class="sys-actions"><select aria-label="${t("sysMuteLabel")} ${esc(r.source)}">${[1,7,30,0].map(v=>this._option(String(v),this.t(v?"period"+v:"forever"),"1")).join("")}</select>${operation("mute",r.source,"sysPause")}</div>`];
    }else if(d.view==="timeline"){
      headers=["date","sysOrigin","event"];cells=r=>[date(r.time),source(r),state(r)];
    }
    const table=d.items.length?`<div class="table-scroll"><table><thead><tr>${headers.map(k=>`<th>${t(k)}</th>`).join("")}</tr></thead>
      <tbody>${d.items.map(r=>`<tr>${cells(r).map(v=>`<td>${v}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`:`<div class="empty">${t("sysEmpty")}</div>`;
    const metrics=[["warning","sysWarnings","alert-outline"],["error","sysError","alert-circle-outline"],["critical","critical","alert-octagon-outline"],["groups","sysGroups","layers-outline"],["attention","attentionNow","puzzle-outline"]];
    const banner=`<section class="card auto-banner"><div>${icon("server-outline")}<strong>Home Assistant Core ${esc(this._hass?.config?.version)}</strong></div>
      <a class="text-button" href="/config/${d.view==="integrations"?"integrations":"logs"}">${t(d.view==="integrations"?"integrations":"sysLogs")} ${icon("chevron-right")}</a></section>`;
    const summary=`<div class="metrics sys-metrics">${metrics.map(([k,label,i])=>{
      const severity=["warning","error","critical"].includes(k), groupCounts=d.review_counts?.groups;
      const counts=severity?reviewCounts(d.review_counts?.[k],true):
        k==="groups"&&Number.isInteger(groupCounts?.known)?`<span class="sys-counts sys-metric-counts"><small class="muted">${this.n(groupCounts.known)} ${t("sysKnownCount")} · ${this.n(groupCounts.unknown)} ${t("sysUnmarkedCount")}</small></span>`:"";
      return `<button class="card metric auto-metric" data-system="${k==="attention"?"integrations":severity?"records":"incidents"}" data-filter="${k==="groups"?"errorGroups":k}"${severity?' data-record-review="open"':""}><div class="metric-icon">${icon(i)}</div><span class="metric-label">${t(label)}</span><strong>${this.n(s[k]??0)}</strong>${counts}${k==="warning"&&!d.warnings_enabled?`<small class="muted sys-warning-note">${t("sysWarningsOff")}</small>`:""}</button>`;
    }).join("")}</div><p class="footnote sys-overview-help">${t("sysTotalHelp")}</p>`;
    const showWarnings=Boolean(d.warnings_enabled||s.warning);
    const chart=overview?`<section class="card chart-card"><div class="section-heading"><div><h2>${t(showWarnings?"sysActivity":"sysTrend")}</h2><p>${t("utcBuckets")}</p></div><div class="legend">${showWarnings?`<span><i class="swatch warnings"></i>${t("sysWarnings")}</span>`:""}<span><i class="swatch failures"></i>${t("sysError")}</span><span><i class="swatch bans"></i>${t("critical")}</span></div></div>${this._chart(d.trend,false,showWarnings)}</section>`:"";
    return (d.dropped||!d.live?`<div class="error card">${t("monitorWarning")} · ${t("sysDropped")} ${this.n(d.dropped)}</div>`:"")+banner+(overview?summary+chart:"")+
      `<section class="card table-card"><div class="section-heading"><div><h2>${t(overview?"sysTop":d.view)}</h2><p>${t(({integrations:"sysLiveHelp",records:"sysRecordHelp",timeline:"sysTimeline",sysMuted:"sysMuteHelp"})[d.view]||"sysHint")}</p>${d.view==="incidents"||d.view==="records"?`<p>${t("sysReviewHelp")}</p><p>${t("sysAckHelp")}</p>`:""}</div>
      ${overview?`<button class="text-button" data-system="incidents">${t("incidents")} ${icon("chevron-right")}</button>`:""}</div>${table}${overview?"":this._pagination(d)}</section>`;
  }
  _autoFilters(){
    const t=k=>esc(this.t(k));
    if(this._tab==="activity")return "";
    const select=(id,label,keys,selected)=>`<label><span>${t(label)}</span><select id="${id}">${keys.map(k=>this._option(k,this.t(k==="error"?"executionError":k),selected)).join("")}</select></label>`;
    let field="";
    if(this._tab==="inventory")field=select("order","sort",["starts","errors","bursts","conflicts","name"],this._order);
    if(this._tab==="findings")field=select("finding","event",["all","error","burst","conflict"],this._finding)+select("review","review",["open","handled","ignored","all"],this._review)+select("grouping","groupMode",["grouped","individual"],this._grouping);
    if(this._tab==="inactivity")field=select("idle","minimumIdle",["30","90"],String(this._idle));
    return `<div class="filters"><label class="search">${icon("magnify")}<input id="search" type="search" maxlength="128" value="${esc(this._query)}" placeholder="${t("autoSearch")}" aria-label="${t("autoSearch")}"></label>${field}</div>`;
  }
  _autoTable(rows,view){
    const t=k=>esc(this.t(k)), n=v=>esc(this.n(v));
    if(!rows.length)return `<div class="empty">${t(view==="inactivity"?"noIdle":view==="activity"?"noStarts":"autoEmpty")}</div>`;
    const head=keys=>`<thead><tr>${keys.map(k=>`<th>${t(k)}</th>`).join("")}</tr></thead>`;
    const route=(key,trace=false)=>{
      const state=this._hass?.states?.[key];
      if(!state||!/^automation\.[a-z0-9_]+$/.test(key))return "";
      const id=String(state.attributes?.id??"");
      if(!id||id==="."||id==="..")return trace?"":"/config/automation/show/"+encodeURIComponent(key);
      return "/config/automation/"+(trace?"trace/":"edit/")+encodeURIComponent(id);
    };
    const identity=(name,key)=>{
      const href=route(key);
      const label=href?`<a class="auto-name" href="${esc(href)}" target="_blank" rel="noopener">${esc(name)}</a>`:`<strong>${esc(name)}</strong>`;
      return label+`<small class="block mono muted">${esc(key)}</small>`;
    };
    const wrap=(keys,body)=>`<div class="table-scroll"><table class="auto-table">${head(keys)}<tbody>${body}</tbody></table></div>`;
    const control=(r,action,label,feature="burst")=>`<button class="text-button rule-control" data-action="${action}" data-feature="${esc(feature)}" data-key="${esc(r.entity)}">${t(label)}</button>`;
    if(view==="exceptions")return wrap(["automation","ruleType","ruleMode","expiresRule","review"],rows.map(r=>
      `<tr><td>${identity(r.name,r.entity)}</td><td>${t(r.feature==="error"?"executionError":r.feature)}</td><td>${esc(this._ruleLabel(r.feature,r.value))}</td><td>${r.expires?esc(this.date(r.expires)):t("forever")}</td><td>${control(r,"configure","configureRule",r.feature)}${control(r,"restore-rule","restoreRule",r.feature)}</td></tr>`).join(""));
    if(view==="findings")return wrap(["date","event","automation","evidence","review"],rows.map(r=>{
      const href=r.kind==="error"?route(r.entity,true):"";
      const trace=href?`<div><a class="trace-link" href="${esc(href)}" target="_blank" rel="noopener">${t("trace")} ${icon("open-in-new")}</a></div>`:"";
      const op=r.handled?"reopen":"ack";
      const many=r.occurrences>1;
      const manage=many?`<button class="text-button" data-action="individual">${t("reviewEach")}</button>`:`<button class="text-button" data-action="${op}" data-key="${esc(r.id)}">${t(op)}</button>`;
      const active=[r.entity,...(r.kind==="conflict"?[r.other]:[])].flatMap(key=>{
        const rule=this._data?.rules?.[key]?.[r.kind];
        return rule&&(key===r.entity||rule.value===0)?[{key,...rule}]:[];
      });
      const muted=active.some(rule=>rule.value===0);
      const badges=active.map(rule=>`<div class="rule-state"><strong>${t("activeRule")} · ${esc(this._ruleLabel(r.kind,rule.value))}</strong>
        ${r.kind==="conflict"?`<small class="block">${esc(rule.key===r.entity?r.entity_name:r.other_name)}</small>`:""}
        <small class="block">${rule.expires?t("expiresRule")+" "+esc(this.date(rule.expires)):t("forever")}</small></div>`).join("");
      const actions=muted?`<button class="text-button" data-go="exceptions">${t("viewRules")}</button>`:control(r,"ignore","ignore",r.kind)+control(r,"configure","configureRule",r.kind);
      const remove=!many&&r.id?`<button class="text-button clear-history" data-action="delete-one" data-key="${esc(r.id)}">${t("deleteOne")}</button>`:"";
      const review=`<td class="review-cell">${r.handled?this._pill("active",this.t("handled")):""}${badges}${manage}${actions}${remove}</td>`;
      const count=many?`<small class="block muted">${t("firstSeenRule")} · ${esc(this.date(r.first))}</small><strong class="repeat-count">× ${n(r.occurrences)}</strong>`:"";
      const conflict=r.kind==="conflict";
      const what=conflict?`${identity(r.other_name,r.other)}<span class="block">↓</span>`:"";
      const detail=conflict?`<strong class="mono">${esc(r.target)}</strong><small class="block">${esc(r.detail)}</small>`:r.kind==="burst"?`${esc(r.detail)} ${t("perMinute")}`:t("errorHint");
      return `<tr><td class="nowrap">${esc(this.date(r.time))}${count}</td><td>${this._pill(r.kind==="error"?"high":"medium",this.t(r.kind==="error"?"executionError":r.kind))}</td><td>${what}${identity(r.entity_name,r.entity)}</td><td>${detail}${trace}</td>${review}</tr>`;
    }).join(""));
    const idle=view==="inactivity", canClear=view==="inventory";
    return wrap(idle?["automation","observedDays","lastStart"]:["automation","state","starts","errors","bursts","conflicts","lastStart",...(canClear?["historyAction"]:[])],rows.map(r=>{
      const fields=idle?`<td class="numeric">${n(r.observed)}</td>`:`<td>${this._pill(r.state==="on"?"active":"unknown",this.t(r.state))}</td>
      ${["starts","errors","bursts","conflicts"].map(k=>`<td class="numeric ${r[k]&&k!=="starts"?"flagged":""}">${n(r[k])}</td>`).join("")}`;
      const clear=canClear?`<td><button class="text-button clear-history" data-action="clear" data-key="${esc(r.entity)}">${t("clear")}</button></td>`:"";
      return `<tr><td>${identity(r.name,r.entity)}${canClear||idle?control(r,"configure","configureRule",idle?"inactivity":"burst"):""}</td>${fields}<td class="nowrap">${esc(this.date(r.last))}</td>${clear}</tr>`;
    }).join(""));
  }
  _automation(d){
    const t=k=>esc(this.t(k)),n=v=>esc(this.n(v)),s=d.summary;
    const hint=`<p class="footnote">${t("autoNote")} · ${t("excluded")}: ${n(d.excluded)}</p>`;
    const warning=d.trimmed||d.dropped?`<div class="monitor-warning">${t("autoGap")} ${t("dropped")}: ${n(d.dropped)}</div>`:"";
    if(d.view!=="activity"){
      const help=d.view==="exceptions"?"exceptionsHelp":d.view==="inactivity"?"idleHelp":d.view==="findings"?"findingHelp":"inventoryHelp";
      return warning+`<section class="card table-card"><div class="section-heading"><div><h2>${t(d.view)}</h2><p>${t(help)}</p></div></div>${this._autoTable(d.items,d.view)}${this._pagination(d)}</section>`+hint;
    }
    const subtitle=k=>{
      const groups=s.review_counts?.[k];
      const count=groups?.open.automations??s.unique_automations?.[k];
      if(!Number.isInteger(count))return "";
      const label=this.t(count===1?"automation":"inventory").toLowerCase();
      const extra=["ignored","handled"].map(state=>{
        const part=groups?.[state];
        if(!part?.count)return "";
        const word=this._wdLabel(state==="ignored"?"ignoredCount":"handledCount");
        const entities=this.t(part.automations===1?"automation":"inventory").toLowerCase();
        return `<span class="metric-label vp-review-total">${n(part.count)} ${esc(word)} · ${n(part.automations)} ${esc(entities)}</span>`;
      }).join("");
      return `<span class="metric-label" style="grid-column:1/-1">${n(count)} ${esc(label)}${groups?" · "+t("open"):""}</span>`+extra;
    };
    const cells=[["starts","play-circle-outline","inventory"],["errors","alert-circle-outline","findings"],["bursts","repeat","findings"],["conflicts","swap-horizontal","findings"]];
    return warning+`<section class="card auto-banner"><div>${icon("robot-outline")}<strong>${n(s.enabled)} / ${n(s.total)} ${t("enabledNow")}</strong></div>
    <button class="text-button" data-go="inactivity">${t("inactivity")} · 30 d: ${n(s.idle30)} · 90 d: ${n(s.idle90)} ${icon("chevron-right")}</button></section>
    <div class="metrics">${cells.map(([k,i,tab])=>`<button class="card metric auto-metric" data-go="${tab}" data-finding="${k.slice(0,-1)}"><div class="metric-icon">${icon(i)}</div><span class="metric-label">${t(k)}</span><strong>${n(s.review_counts?.[k]?.open.count??s[k])}</strong>${subtitle(k)}</button>`).join("")}</div>
    <section class="card chart-card"><div class="section-heading"><div><h2>${t("runTrend")}</h2><p>${t("utcBuckets")}</p></div><div class="legend"><span><i class="swatch failures"></i>${t("starts")}</span><span><i class="swatch bans"></i>${t("errors")}</span></div></div>${this._chart(d.trend,true)}</section>
    <section class="card table-card"><div class="section-heading"><h2>${t("topRuns")}</h2><button class="text-button" data-go="inventory">${t("inventory")} ${icon("chevron-right")}</button></div>${this._autoTable(d.items,d.view)}</section>
    <p class="footnote">${t("bursts")}: ≥ ${n(d.threshold)} ${t("perMinute")} · ${t("conflicts")}: ≤ ${n(d.window)} s</p>`+hint;
  }
  _wdLabel(key){
    return WD_LABELS[key]?.[this._lang==="sv"?1:0]??this.t(key);
  }
  _wdPill(level){
    const tone=({healthy:"active",ok:"active",learning:"low",info:"low",degraded:"medium",warning:"high",critical:"critical"})[level]||"unknown";
    return `<span class="wd-state">${this._pill(tone,this._wdLabel(level||"unknown"))}</span>`;
  }
  _watchdog(d){
    const t=k=>esc(this._wdLabel(k)),n=v=>esc(this.n(v)),date=v=>esc(this.date(v)),pill=v=>this._wdPill(v);
    const s=d.status, items=d.items||[], checks=Object.entries(d.checks||{});
    const check=k=>k.split(".").map(t).join(" · ");
    const empty=k=>`<div class="empty">${t(k)}</div>`;
    const card=(title,body,note="")=>`<section class="card table-card wd-card"><div class="section-heading"><div><h2>${t(title)}</h2>${note?`<p>${t(note)}</p>`:""}</div></div>${body}</section>`;
    const table=(headers,rows)=>rows.length?`<div class="table-scroll"><table><thead><tr>${headers.map(h=>`<th>${t(h)}</th>`).join("")}</tr></thead><tbody>${rows.map(row=>`<tr>${row.map(c=>`<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`:empty("empty");
    const metrics=rows=>`<div class="metrics">${rows.map(([key,val,i,tab])=>`<${tab?'button data-tab="'+tab+'"':'div'} class="card metric wd-metric"><span class="metric-label">${t(key)}</span><strong>${val}</strong><span class="metric-icon">${icon(i)}</span></${tab?"button":"div"}>`).join("")}</div>`;
    const unit=(k,u)=>s[k]==null?"—":n(s[k])+` <small>${u}</small>`;
    const review=d.view==="incidents", muted=Object.entries(d.muted||{});
    const control=(k,token,op)=>`<button class="text-button" data-wd="${op}" data-code="${esc(k)}" data-token="${esc(token)}">${t(op)}</button>`;
    const actions=k=>{
      const r=d.reviews?.[k];
      if(!r)return "—";
      const ack=r.ack?this._pill("active",this.t("handled"))+control(k,r.token,"reopen"):control(k,r.token,"ack");
      if(d.muted?.[k])return ack+" · "+t("until")+" "+date(d.muted[k].until);
      return `<div class="wd-actions">${ack}<select aria-label="${t("duration")} · ${esc(k)}">${[1,24,168].map(h=>this._option(String(h),this._wdLabel("hour"+h),"24")).join("")}</select>${control(k,r.token,"mute")}</div>`;
    };
    const live=card("activeNow",checks.length?table(review?["check","level","first","review"]:["check","level"],checks.map(([k,v])=>[check(k),pill(v),...(review?[date(d.reviews?.[k]?.since),actions(k)]:[])])):empty(d.last_check?"clear":"waiting"),review?"explain":"");
    const silenced=muted.length?card("muted",table(["check","until","review"],muted.map(([k,v])=>[check(k),date(v.until),control(k,v.token,"resume")]))):"";
    const banner=`<section class="card auto-banner"><div>${icon("dog-side")} Cerberus ${pill(s.health)}</div><span>${d.last_check?t("last")+" · "+date(d.last_check):t("waiting")}</span></section>`;
    const modules=card("modules",table(["source","health","last","activeNow"],Object.entries(d.modules).map(([k,v])=>[t(k),pill(v),date(d.beats[k]),n(checks.filter(([name])=>name.startsWith(k+".")).length)])));
    const writes=()=>card("writers",table(["source","status"],Object.entries(d.writers||{}).map(([k,v])=>[t(k),this._pill(v==null?"unknown":v?"active":"critical",this._wdLabel(v==null?"unknown":v?"writeOk":"write"))])));
    if(d.view==="overview")return banner+metrics([
      ["good",(s.health==="unknown"?"—":n(s.healthy))+" / 4","puzzle-outline","modules"],["activeNow",n(s.incidents),"alert-circle-outline","incidents"],
      ["uptime",unit("uptime","%"),"pulse","timeline"],["size",unit("size","MB"),"database-outline","storage"]
    ])+modules+live;
    if(d.view==="modules")return modules+writes()+live;
    if(d.view==="incidents")return live+silenced+card("history",d.history_unavailable?empty("missing"):table(["check","peak","first","latest","cleared"],items.map(r=>[check(r.check),pill(r.peak),date(r.first),date(r.last),r.cleared?date(r.cleared):t("unresolved")]))+this._pagination(d),"note");
    if(d.view==="storage"){
      const rows=[];
      const add=(name,r)=>rows.push([t(name),r.unavailable?t("unavailable"):`${n(r.records)} / ${n(r.limit)}<progress max="${number(r.limit)||1}" value="${number(r.records)||0}"></progress>`,n(r.per_day),n(r.estimated_days)+" / "+n(r.retention_days),pill(r.forecast),n(r.evidence_days),n(r.suggested_capacity),n(r.removed_age)+" / "+n(r.removed_capacity),n(r.minimum_days)]);
      for(const [k,r] of Object.entries(d.databases)){
        add(k==="automation"?"starts":k,r);
        if(r.findings)add("findings",r.findings);
      }
      return metrics([["size",unit("size","MB"),"database-outline"],["free",unit("free","GB"),"harddisk"],["growth",unit("growth","MB"),"trending-up"],["growth_week",unit("growth_week","MB"),"chart-line"]])+
        card("storage",table(["store","rows","rate","target","forecast","evidence","suggested","removed","minDays"],rows)+`<p class="footnote">${t("daily")} · ${n(d.databases.automation?.daily_rows)}</p>`,"capacityNote")+card("files",table(["source","allocated","usedSpace","reusableSpace"],Object.entries(d.databases).map(([k,r])=>[t(k),...["bytes","used_bytes","reusable_bytes"].map(f=>r[f]==null?"—":n(r[f]/1e6))])),"fileNote");
    }
    if(d.view==="timeline"){
      if(d.history_unavailable)return banner+empty("missing");
      const hourly=d.step===3600, fmt=new Intl.DateTimeFormat(this._lang,{month:"short",day:"numeric",year:"numeric",...(hourly?{hour:"2-digit",hourCycle:"h23"}:{}),timeZone:"UTC"});
      const label=ts=>esc(fmt.format(new Date(ts)));
      const end=Math.floor(Date.parse(d.generated_at)/1000/d.step), map=new Map(items.map(r=>[Date.parse(r.time)/1000/d.step,r]));
      const cells=Array.from({length:this._days*86400/d.step+1},(_,i)=>{
        const id=end-i,r=map.get(id);
        return `<span class="wd-block ${esc(r?.peak||"unknown")}" title="${label(id*d.step*1000)} · ${t(r?.peak||"unknown")}"></span>`;
      }).reverse().join("");
      return card("timeline",`<div class="wd-band" aria-hidden="true">${cells}</div>`+table([hourly?"hour":"day","peak","samples","gaps","dropped","failed","sessions"],items.map(r=>[label(r.time),pill(r.peak),n(r.samples),n(r.gaps),n(r.dropped),n(r.failed),n(r.starts)])),"trend");
    }
    return banner+this._tools()+`<p class="footnote">${t("window")}</p>`+metrics([["pending",n(s.pending),"tray-full"],["dropped",n(s.dropped),"database-alert-outline"],["failed",n(s.failed),"bell-alert-outline"],["gaps",n(s.gaps),"timer-alert-outline"]])+
      card("queues",table(["source","pending"],Object.entries(d.queues).map(([k,v])=>[t(k),n(v)])))+
      writes()+card("diagnostics",table(["check","status"],[["IP Intelligence",t(d.ip_intelligence)],[t("recoveries")+" · 24 h",n(s.recoveries)]]))+live;
  }
  _tools(){
    const t=k=>esc(this._wdLabel(k)),lab=this._lab||{},log=lab.log||[],last=log.at(-1);
    const button=(key,label=key)=>`<button class="button" data-tool="${esc(key)}" ${lab.busy?"disabled":""}>${t(label)}</button>`;
    const table=(headers,rows)=>`<div class="table-scroll"><table><thead><tr>${headers.map(h=>`<th>${t(h)}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
    const results=lab.results?table(["check","result"],Object.entries(lab.results).map(([k,ok])=>{
      const name=({review:"probeReview",heartbeat:"probeBeat",capacity:"probeCapacity"})[k]||k;
      return `<tr><td>${t(name)}${["security","automation","system","cerberus"].includes(k)?" · "+t("readStore"):""}</td><td>${this._pill(ok?"active":"critical",this._wdLabel(ok?"passed":"testFail"))}</td></tr>`;
    })):"";
    let simulation="";
    if(last){
      const actions=last.health==="healthy"?[]:[last.ack?"reopen":"ack",...(last.muted?["resume","expire"]:["mute"]),...(last.health==="warning"?["critical"]:[]),"recover"];
      simulation=`<div class="vp-tools"><h3>${t("simTitle")}</h3><p class="footnote">${t("simNote")}</p>
        <div class="wd-actions">${log.length<24?actions.map(k=>button(k)).join(""):""}${button("reset")}</div></div>`+
        table(["toolAction","health","review","simulated"],[...log].reverse().map(r=>`<tr><td>${t(r.action)}</td><td>${this._wdPill(r.health)}</td><td>${[r.ack?t("handled"):"",r.muted?t("mute"):""].filter(Boolean).join(" · ")||"—"}</td><td>${t(r.notice||"none")}</td></tr>`));
    }
    return `<section class="card table-card wd-card"><div class="vp-tools"><h2>${t("tools")}</h2><p class="footnote">${t("privacyNote")}</p><div class="wd-actions">${button("test","runChecks")}${last?"":button("warning","sandbox")}${button("export","download")}</div><span role="status">${lab.busy?t("busy"):lab.error?t("testError"):""}</span></div>${simulation}${results}</section>`;
  }
  async _runTool(action){
    if(!this._hass?.user?.is_admin||this._tab!=="diagnostics"||this._lab?.busy)return;
    const lab=this._lab??={};
    const redraw=()=>{if(this._lab===lab&&this._wd&&this._tab==="diagnostics"&&this._data?.view==="diagnostics")this._render(this._data);};
    if(action==="reset"){lab.log=[];lab.error=false;redraw();return;}
    const tool=["export","test"].includes(action)?action:"simulate";
    const steps=tool==="simulate"?[...(lab.log||[]).map(r=>r.action),action]:[];
    lab.busy=true;lab.error=false;redraw();
    try{
      const data=await this._hass.callWS({type:"ha_vantage_point/cerberus_tools",tool,steps});
      if(this._lab!==lab||!this._hass?.user?.is_admin)return;
      if(tool==="test")lab.results=data;
      else if(tool==="simulate")lab.log=data;
      else {
        const a=document.createElement("a");
        const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
        a.href=url;a.download="ha-vantage-point-diagnostics.json";
        this.shadowRoot.appendChild(a);a.click();a.remove();
        setTimeout(()=>URL.revokeObjectURL(url),30000);
      }
    }catch{lab.error=true;}
    finally{lab.busy=false;redraw();}
  }
  _build(){
    if(this._dialog()?.open)this._closeProfile();
    const t=k=>this._wd?this._wdLabel(k):this.t(this._system?({module:"sysTitle",subtitle:"sysSub"}[k]||k):this._auto?({module:"autoTitle",subtitle:"autoSub",activity:"overview"}[k]||k):k);
    // Keep the loaded stylesheet attached while rebuilding module content.
    if(!this._built){
      this.shadowRoot.innerHTML=`<link rel="stylesheet" href="${esc(new URL("panel.css?v=system-review1",ASSETS).href)}"><div id="panel-view"></div>`;
    }
    this.shadowRoot.querySelector("#panel-view").innerHTML=`
      <div class="shell">
        <header class="topbar"><div class="brand"><ha-menu-button></ha-menu-button><img class="brand-icon" width="39" height="39" src="${esc(new URL("icon.png",ASSETS).href)}" alt="">
          <div><div class="brand-name">HA Vantage Point</div><div class="brand-sub">${esc(t("module"))}</div></div></div>
          <div class="header-actions"><span id="header-status"></span><a class="icon-button settings" href="/config/integrations" title="${esc(t("settings"))}" aria-label="${esc(t("settings"))}">${icon("cog-outline")}</a>
          <button class="icon-button" data-action="refresh" title="${esc(t("refresh"))}" aria-label="${esc(t("refresh"))}">${icon("refresh")}</button></div></header>
        <main class="main">
          <nav class="modules" aria-label="${esc(t("modules"))}">${[["security","module","shield-outline"],["auto","autoTitle","robot-outline"],["system","sysTitle","server-outline"],["wd","Cerberus","dog-side"]].map(([key,title,i])=>`<button data-module="${key}" aria-pressed="${key===(this._wd?"wd":this._system?"system":this._auto?"auto":"security")}">${icon(i)}${esc(this.t(title))}</button>`).join("")}</nav>
          <div class="heading"><div><h1>${esc(t("module"))}</h1><p>${esc(t("subtitle"))}</p></div>
            <div class="range-wrap"><label class="sr-only" for="days">${esc(t("period"))}</label><select id="days" ${(this._wd?!WD_PERIOD.includes(this._tab):["sysMuted","inactivity","exceptions"].includes(this._tab))?"hidden":""}>${(this._auto?[1,7,30,90,365]:[1,7,30,90]).map(d=>this._option(String(d),t("d"+d),String(this._days))).join("")}</select><span id="updated" class="muted" aria-live="polite"></span></div></div>
          <nav class="tabs" aria-label="${esc(t("module"))}">${(this._wd?WD_TABS:this._system?SYSTEM_TABS:this._auto?AUTO_TABS:TABS).map(k=>`<button data-tab="${k}" class="tab ${k===this._tab?"selected":""}" aria-pressed="${k===this._tab}">${icon(tabIcon[k])}<span>${esc(t(k))}</span></button>`).join("")}</nav>
          <div id="filters"></div><div id="message" aria-live="polite"></div><div id="content" aria-busy="false"></div>
        </main>
      </div>
      <dialog aria-labelledby="profile-title"><div class="dialog-header"><div><div class="small-label">${esc(t("profile"))}</div><h2 id="profile-title"></h2></div><button class="icon-button" data-action="close" aria-label="${esc(t("close"))}">${icon("close")}</button></div><div id="profile-content" class="dialog-content"></div></dialog>`;
    this._built=true;this._setMenu();this._filters();
    this._onDialogClose??=()=>{this._profileRequest++;this.shadowRoot.querySelector("#profile-content").replaceChildren();};
    this._dialog().addEventListener("close",this._onDialogClose);
  }
  _filters(){
    const t=k=>this.t(k), tab=this._tab;
    let html=this._system?this._sysFilters():this._auto?this._autoFilters():"";
    if(tab==="events"||tab==="sources"){
      html=`<div class="filters"><label class="search">${icon("magnify")}<input id="search" type="search" maxlength="128" value="${esc(this._query)}" placeholder="${esc(t("search"))}" aria-label="${esc(t("search"))}"></label>
        <label><span>${esc(t("scope"))}</span><select id="scope">${["all","external","local","unknown"].map(k=>this._option(k,k==="external"?t("scope_external"):t(k),this._scope)).join("")}</select></label>
        <label><span>${esc(t("kind"))}</span><select id="kind">${["all","auth_failure","ban","probe"].map(k=>this._option(k,t(k),this._kind)).join("")}</select></label>
        ${tab==="sources"?`<label><span>${esc(t("sort"))}</span><select id="sort">${this._option("failures",t("failuresSort"),this._sort)}${this._option("recent",t("recent"),this._sort)}</select></label>`:""}</div>`;
    }else if(tab==="alerts"){
      html=`<div class="filters"><label><span>${esc(t("severity"))}</span><select id="severity">${["all","medium","high","critical"].map(k=>this._option(k,t(k),this._severity)).join("")}</select></label></div>`;
    }
    if(tab==="alerts"||tab==="activity"||((this._system||this._wd)&&tab==="overview")){
      html+=`<section class="card test-controls">${(this._auto||this._system||this._wd)?`<strong>${esc(this._wd?this._wdLabel("notice"):t(this._system?"sysNotice":"autoNotice"))}</strong><span id="auto-delivery"></span>`:""}<label>${esc(t(this._auto||this._system||this._wd?"autoLevel":"testLevel"))}
        <select id="test-level">${(this._auto||this._system||this._wd?["medium","high"]:["medium","high","critical"]).map(k=>this._option(k,t(k),"medium")).join("")}</select></label>
        <button type="button" class="button" data-action="send-test">${icon("bell-outline")}${esc(t("testButton"))}</button>
        <span id="test-result" class="muted" role="status" aria-live="polite"></span></section>`;
    }
    this.shadowRoot.querySelector("#filters").innerHTML=html;
  }
  async _testNotification(button){
    if (!this._hass?.user?.is_admin || button.disabled || (!((this._system||this._wd)&&this._tab==="overview")&&!["alerts","activity"].includes(this._tab))) return;
    const severity = this.shadowRoot.querySelector("#test-level").value;
    const prompt=this._wd?this._wdLabel("confirm"):this.t(this._system?"sysConfirm":this._auto?"autoNoticeConfirm":"testConfirm");
    const warn=!(this._system||this._wd)&&!this._auto&&severity==="critical";
    if (!window.confirm(warn?prompt+" "+this.t("criticalWarning"):prompt)) return;
    const output = this.shadowRoot.querySelector("#test-result");
    button.disabled = true;
    output.textContent = this.t("test_pending");
    try {
      const response = await this._hass.callWS({type:"ha_vantage_point/test_notification",severity,...(this._wd?{cerberus:true}:this._system?{system:true}:this._auto?{automation:true}:{})});
      if(this._wd&&response.result==="disabled"){output.textContent=this._wdLabel("off");return;}
      const key = this._system&&response.result==="disabled"?"sysOff":this._auto&&response.result==="disabled"?"autoNoticeOff":"test_" + response.result;
      output.textContent = this.t(Object.hasOwn(TEXT.en,key) ? key : "test_failed");
    } catch {
      output.textContent = this.t("test_failed");
    } finally {
      button.disabled = false;
    }
  }
  _ruleLabel(feature,value){
    if(value===0)return this.t("mutedRule");
    if(feature==="burst")return value+" "+this.t("perMinute");
    return value+" s";
  }
  _ruleEditor(key,feature,ignore=false){
    const t=k=>esc(this.t(k)), rules=this._data?.rules?.[key]||{},rule=rules[feature];
    const limits=feature==="burst"?[3,100,this._data?.threshold??10]:feature==="conflict"?[1,300,this._data?.window??30]:null;
    const mode=ignore||rule?.value===0||!limits?"mute":"limit";
    const choices=(keys,current)=>keys.map(k=>this._option(k,this.t(k==="error"?"executionError":k),current)).join("");
    return `<div class="rule-form">
      <label>${t("ruleType")}<select id="rule-feature" ${ignore?"disabled":""}>${choices(["burst","conflict","error","inactivity"],feature)}</select></label>
      <p class="muted">${rule?esc(this._ruleLabel(feature,rule.value))+" · "+esc(rule.expires?this.date(rule.expires):this.t("forever")):t("defaultRule")+(limits?" · "+esc(this._ruleLabel(feature,limits[2])):"")}</p>
      <label>${t("ruleMode")}<select id="rule-mode" ${ignore?"disabled":""}>${choices(limits&&!ignore?["limit","mute"]:["mute"],mode)}</select></label>
      ${limits?`<label id="limit-wrap" ${mode==="mute"?"hidden":""}>${t(feature==="burst"?"burstLimit":"conflictLimit")} (${limits[0]}–${limits[1]})<input type="number" id="rule-limit" min="${limits[0]}" max="${limits[1]}" required value="${rule?.value||limits[2]}"></label>`:""}
      <label>${t("durationRule")}<select id="rule-duration">${[1,7,30,0].map(d=>this._option(String(d),this.t(d?"period"+d:"forever"),"1")).join("")}</select></label>
      <p class="muted">${t("ruleNote")} ${feature==="conflict"?t("conflictNote"):""}</p>
      <div class="rule-actions">${rule?`<button class="text-button" data-action="restore-rule" data-key="${esc(key)}" data-feature="${feature}">${t("restoreRule")}</button>`:""}
      <button class="text-button" data-action="close">${t("cancelRule")}</button><button class="button apply-rule" data-action="save-rule" data-key="${esc(key)}">${t("applyRule")}</button></div></div>`;
  }
  _openRule({key,action,feature="burst"}){
    const dialog=this._dialog(),root=this.shadowRoot,t=k=>esc(this.t(k));
    const single=action==="delete-one";
    const row=this._data?.items?.find(r=>single?r.id===key:r.entity===key);
    if(single&&(this._tab!=="findings"||row?.occurrences>1))return;
    if(!row||!this._auto||!this._hass?.user?.is_admin)return;
    const clear=action==="clear"||single;
    const label=single?"deleteOne":"clear";
    const info=single?[this.date(row.time),this.t(row.kind==="error"?"executionError":row.kind),row.other_name,row.entity,row.target].filter(Boolean).join(" · "):key;
    root.querySelector("#profile-title").textContent=row.name||row.entity_name||key;
    root.querySelector(".dialog-header .small-label").textContent=this.t(clear?label:action==="ignore"?"ignore":"configureRule");
    root.querySelector("#profile-content").innerHTML=`<div class="mono rule-key">${esc(info)}</div>`+(clear?
      `<div class="rule-form"><p class="danger-note">${t(single?"deleteOneNote":"clearConfirm")}</p>
      <label>${t("typeWord")} <strong>${t("deleteWord")}</strong><input id="clear-word" autocomplete="off" spellcheck="false"></label>
      <div class="rule-actions"><button class="text-button" data-action="close">${t("cancelRule")}</button><button class="button danger-delete" disabled data-action="${single?"confirm-delete":"confirm-clear"}" data-key="${esc(key)}">${t(label)}</button></div></div>`:
      `<div id="rule-fields" data-key="${esc(key)}">${this._ruleEditor(key,feature,action==="ignore")}</div>`);
    dialog.showModal();
  }
  async _manage(button){
    if(!this._auto||!this._hass?.user?.is_admin||this._saving||button.disabled)return;
    const {action,key,feature}=button.dataset,root=this.shadowRoot;
    let request={type:"ha_vantage_point/automation_review",action,key};
    if(action==="confirm-clear"||action==="confirm-delete"){
      const single=action==="confirm-delete";
      if(this._tab!==(single?"findings":"inventory")||!this._dialog().open||root.querySelector("#clear-word")?.value!==this.t("deleteWord"))return;
      request.action=single?"delete":"clear";request.confirm=key;
    }else if(action==="save-rule"||action==="restore-rule"){
      const restore=action==="restore-rule";
      const field=restore?feature:root.querySelector("#rule-feature").value;
      let value=restore?-1:0;
      if(!restore&&root.querySelector("#rule-mode").value==="limit"){
        const input=root.querySelector("#rule-limit");
        if(!input.reportValidity())return;
        value=Number(input.value);
      }
      request={type:"ha_vantage_point/automation_rule",entity:key,feature:field,value,duration:restore?0:Number(root.querySelector("#rule-duration").value)};
    }else if(this._tab!=="findings"||!["ack","reopen"].includes(action))return;
    this._saving=true;
    button.disabled=true;
    try{
      await this._hass.callWS(request);
      if(this._dialog()?.open)this._closeProfile();
      if(this._auto)await this._load();
    }catch{
      window.alert(this.t("failedReview"));
    }finally{
      this._saving=false;
      button.disabled=false;
    }
  }
  async _ackSystemGroup(button){
    if(!this._system||this._tab!=="incidents"||!this._hass?.user?.is_admin||button.disabled||this._systemReviewBusy)return;
    const key=button.dataset.key,days=this._days,user=this._hass.user.id;
    if(!window.confirm(this.t("sysAckGroupConfirm")+"\n"+key+" · "+this.t("d"+days)))return;
    this._systemReviewBusy=true;button.disabled=true;
    const current=()=>this._system&&this._tab==="incidents"&&this._hass?.user?.id===user;
    const status=(message,error=false)=>{
      if(!current())return;
      const node=this.shadowRoot.querySelector("#sys-review-status");
      if(node){node.textContent=message;node.className=error?"sys-review-status sys-review-error":"sys-review-status muted";}
    };
    status(this.t("sysAckGroupSaving"));
    try{
      const data=await this._hass.callWS({type:"ha_vantage_point/system_dashboard",view:"incidents",days,compact:true,operation:"ack_group",key,confirm:key});
      const result=data?.group_review;
      if(result?.key!==key||result.saved!==true||!Number.isInteger(result.acknowledged)||result.acknowledged<0)throw new Error("Unconfirmed review");
      if(current()){await this._load();status(this.t("sysAckGroupSaved").replace("{count}",this.n(result.acknowledged)));}
    }catch{status(this.t("sysAckGroupFailed"),true);}
    finally{this._systemReviewBusy=false;button.disabled=false;}
  }
  async _markSystemKnown(button){
    if(!this._system||this._tab!=="incidents"||!this._hass?.user?.is_admin||button.disabled||this._systemReviewBusy)return;
    const key=button.dataset.mark,known=button.dataset.known==="true",user=this._hass.user.id;
    this._systemReviewBusy=true;button.disabled=true;
    const current=()=>this._system&&this._tab==="incidents"&&this._hass?.user?.id===user;
    const status=(message,error=false)=>{
      if(!current())return;
      const node=this.shadowRoot.querySelector("#sys-review-status");
      if(node){node.textContent=this.t(message);node.className=error?"sys-review-status sys-review-error":"sys-review-status muted";}
    };
    status("sysKnownSaving");
    try{
      const data=await this._hass.callWS({type:"ha_vantage_point/system_dashboard",view:"incidents",days:this._days===365?90:this._days,compact:true,filter:"known",mark:key,known});
      if(data?.review?.key!==key||data.review.known!==known||data.review.saved!==true)throw new Error("Unconfirmed review");
      if(current()){await this._load();status(known?"sysKnownSaved":"sysKnownRemoved");}
    }catch{status("sysKnownFailed",true);}
    finally{this._systemReviewBusy=false;button.disabled=false;}
  }
  _click(e){
    const button=e.target.closest("button");if(!button)return;
    const tab=button.dataset.tab, action=button.dataset.action;
    if(["clear","delete-one","configure","ignore"].includes(action))return this._openRule(button.dataset);
    if(action==="individual"){this._grouping="individual";this._page=0;this._filters();this._load();return;}
    if(["ack","reopen","confirm-delete","confirm-clear","save-rule","restore-rule"].includes(action)){this._manage(button);return;}
    if(this._wd&&button.dataset.tool)return this._runTool(button.dataset.tool);
    if(this._wd&&button.dataset.wd){
      if(button.disabled||!this._hass?.user?.is_admin)return;
      const {wd:action,code,token}=button.dataset;
      const hours=action==="mute"?Number(button.parentNode.querySelector("select").value):undefined;
      button.disabled=true;
      return this._hass.callWS({type:"ha_vantage_point/cerberus_review",action,code,token,...(hours?{hours}:{})})
        .then(()=>{if(this._wd&&this._tab==="incidents")this._load();})
        .catch(()=>{button.disabled=false;if(this._wd)window.alert(this._wdLabel("changed"));});
    }
    if(button.dataset.module){
      const mode=button.dataset.module==="auto";
      const system=button.dataset.module==="system";
      const wd=button.dataset.module==="wd";
      if(this._auto===mode&&this._system===system&&this._wd===wd)return;
      this._lab=null;this._wd=wd;
      this._system=system;this._sysFilter="all";this._sysRecordReview="all";
      clearTimeout(this._debounce);this._request++;this._data=null;this._auto=mode;
      if(!mode&&this._days===365)this._days=90;this._tab=mode?"activity":"overview";this._page=0;this._query="";this._finding="all";this._review="open";this._scope=this._kind=this._severity="all";
      this._build();this._load();return;
    }
    if(this._system&&button.dataset.operation){
      const {operation,key}=button.dataset, change={operation,key};
      if(operation==="ack_group")return this._ackSystemGroup(button);
      if(operation==="delete"){
        if(window.prompt(this.t("sysPrompt")+"\n"+button.closest("tr").innerText)!==this.t("deleteWord"))return;
        change.confirm=key;
      }
      if(operation==="mute")change.duration=Number(button.parentNode.querySelector("select").value);
      button.disabled=true;
      return this._load(false,change);
    }
    if(this._system&&button.dataset.system)return this._selectTab(button.dataset.system,null,button.dataset.filter,button.dataset.search,button.dataset.recordReview);
    if(this._system&&button.dataset.mark)return this._markSystemKnown(button);
    if(this._auto&&AUTO_TABS.includes(button.dataset.go)){
      this._selectTab(button.dataset.go,button.dataset.finding);return;
    }
    if(tab&&(this._wd?WD_TABS:this._system?SYSTEM_TABS:this._auto?AUTO_TABS:TABS).includes(tab)){this._selectTab(tab);return;}
    if(action==="send-test")return this._testNotification(button);
    if(action==="refresh"||action==="retry")this._load();
    else if(action==="profile")this._openProfile(button.dataset.ip);
    else if(action==="close")this._closeProfile();
    else if(action==="previous"||action==="next"){this._page=Math.max(0,this._page+(action==="next"?1:-1));this._load();}
    else if(action==="all-sources")this._selectTab("sources");
    else if(action==="all-events")this._selectTab("events");
  }
  _selectTab(tab,finding,filter="all",search="",recordReview="all"){if(this._tab===tab)return;this._sysFilter=filter;this._sysRecordReview=recordReview;
    this._review="open";this._finding=["error","burst","conflict"].includes(finding)?finding:"all";
    if(this._wd)this.shadowRoot.querySelector("#days").hidden=!WD_PERIOD.includes(tab);
    if(this._auto||this._system){this.shadowRoot.querySelector("#days").hidden=["sysMuted","inactivity","exceptions"].includes(tab);this._order="starts";}clearTimeout(this._debounce);this._tab=tab;this._page=0;this._query=search;this._scope="all";this._kind="all";this._severity="all";
    for(const b of this.shadowRoot.querySelectorAll("[data-tab]")){b.classList.toggle("selected",b.dataset.tab===tab);b.setAttribute("aria-pressed",String(b.dataset.tab===tab));}
    this._filters();this._data=null;this._content().replaceChildren();this._load();
  }
  _change(e){const id=e.target.id;
    if(id==="rule-feature"){
      const holder=this.shadowRoot.querySelector("#rule-fields");
      holder.innerHTML=this._ruleEditor(holder.dataset.key,e.target.value);
      return;
    }
    if(id==="rule-mode"){
      const wrap=this.shadowRoot.querySelector("#limit-wrap");
      if(wrap)wrap.hidden=e.target.value!=="limit";
      return;
    }
    if(!["sysFilter","sysRecordReview","grouping","days","scope","kind","sort","severity","order","finding","review","idle"].includes(id))return;clearTimeout(this._debounce);this["_"+id]=(["days","idle"].includes(id))?Number(e.target.value):e.target.value;this._page=0;this._load();}
  async _load(background=false,review={}){
    if(!this.isConnected||!this._built)return;
    const content=this._content(),message=this.shadowRoot.querySelector("#message"),token=++this._request;
    if(!this._hass?.user?.is_admin){this._loading=false;content.setAttribute("aria-busy","false");this._data=null;content.innerHTML=`<div class="empty card">${esc(this.t("access"))}</div>`;this.shadowRoot.querySelector("#header-status").replaceChildren();this.shadowRoot.querySelector("#updated").replaceChildren();message.replaceChildren();return;}
    this._loading=true;content.setAttribute("aria-busy","true");
    if(!background)message.innerHTML=`<div class="loading">${esc(this._wd?this._wdLabel("loading"):this.t(this._system?"sysLoading":this._auto?"autoLoading":"loading"))}</div>`;
    try{
      const data=await this._hass.callWS(this._wd?{type:"ha_vantage_point/cerberus_dashboard",view:this._tab,days:this._days,page:this._page}:this._system?{type:"ha_vantage_point/system_dashboard",compact:this._tab!=="overview",view:this._tab,days:this._days,page:this._page,search:this._query,filter:this._sysFilter,...(this._tab==="records"?{record_review:this._sysRecordReview}:{}),...review}:this._auto?{type:"ha_vantage_point/automation_dashboard",compact:!["activity","inventory"].includes(this._tab),view:this._tab,days:this._days,page:this._page,search:this._query,order:this._order,kind:this._finding,review:this._review,grouped:this._grouping==="grouped",idle:this._idle}:{type:COMMAND,view:this._tab,days:this._days,page:this._page,scope:this._scope,kind:this._kind,search:this._query,sort:this._sort,severity:this._severity});
      if(token!==this._request||!this.isConnected)return;
      this._data=data;this._page=data.page??this._page;this._render(data);
      message.replaceChildren();
    }catch(error){
      if(token!==this._request||!this.isConnected)return;
      this._data=null;content.replaceChildren();this.shadowRoot.querySelector("#header-status").replaceChildren();this.shadowRoot.querySelector("#updated").replaceChildren();
      message.innerHTML=`<div class="error card">${esc(this._wd&&error?.code!=="unauthorized"?this._wdLabel("failedLoad"):this.t(error?.code==="unauthorized"?"access":this._system?"sysFailed":this._auto?"autoLoadError":"error"))}<button class="button" data-action="retry">${esc(this.t("retry"))}</button></div>`;
    }finally{if(token===this._request){this._loading=false;content.setAttribute("aria-busy","false");}}
  }
  _render(data){
    const s=data.status||{};
    this.shadowRoot.querySelector("#header-status").innerHTML=this._pill((this._auto?!data.dropped:s.logging_ok&&s.history_ok)?"active":"inactive");
    this.shadowRoot.querySelector("#updated").textContent=`${this.t("updated")} ${this.date(data.generated_at,true)}`;
    let html="";
    if((this._auto&&data.view==="activity")||((this._system||this._wd)&&data.view==="overview")){
      const status=data.notification_status||"disabled";
      const code=({quiet:"quiet_hours",accepted:"ready",persistent_only:"autoPersistent",no_target:"autoTarget",failed:"autoFailed",partial:"autoPartial"})[status]||status;
      this.shadowRoot.querySelector("#auto-delivery").innerHTML=this._pill(["failed","partial","no_target"].includes(status)?"delivery_error":code,this.t(code))+(data.ready_at&&status!=="disabled"?` <small>${esc(this.t("sysDelay"))} ${esc(this.date(data.ready_at,true))}</small>`:"");
    }
    if(this._wd){
      this.shadowRoot.querySelector("#header-status").innerHTML=this._wdPill(s.health);
      html=this._watchdog(data);
    }else if(this._system)html=this._systemView(data);
    else if(this._auto)html=this._automation(data);
    else if(data.view==="overview")html=this._overview(data);
    else if(data.view==="events")html=`<section class="card table-card">${this._eventTable(data.items)}${this._pagination(data)}</section>`;
    else if(data.view==="sources")html=`<section class="card table-card">${this._sourceTable(data.items)}${this._pagination(data)}</section>`;
    else if(data.view==="alerts")html=`<section class="card table-card">${this._alertList(data.items)}${this._pagination(data)}<p class="footnote">${esc(this.t("alertNote"))}</p></section>`;
    this._content().innerHTML=html;
  }
  _reasons(items){return (items||[]).map(r=>`<li><span>${esc(this.t(r.code))}</span>${r.code==="combined_burst_distribution"?"":`<strong>${esc(this.n(r.value))}</strong>`}</li>`).join("");}
  _overview(d){
    const t=k=>this.t(k),s=d.status||{},a=s.alerts||{},assessment=a.assessment||{},summary=d.summary||{};
    const risk=a.risk_level||"unknown",reasons=assessment.reasons||[];
    return `${!s.logging_ok||!s.history_ok||s.dropped>0?`<div class="monitor-warning" role="status">${icon("alert-circle-outline")}${esc(t("monitorWarning"))}</div>`:""}<section class="risk-card ${safeClass(risk)}">
      <div class="risk-main"><div class="risk-symbol">${icon(risk==="normal"?"shield-check-outline":risk==="unknown"?"shield-question-outline":"shield-alert-outline")}</div><div><div class="small-label">${esc(t("risk"))}</div><h2>${esc(risk==="unknown"?t("riskUnknown"):t(risk))}</h2><p>${esc(t("current"))}: ${esc(this.date(assessment.observed_at))}</p></div></div>
      <div class="risk-detail">${reasons.length?`<ul class="reasons">${this._reasons(reasons)}</ul>`:`<p>${esc(risk==="unknown"?t("riskUnknown"):t("noIndicators"))}</p>`}<p class="risk-note">${esc(t("riskNote"))}</p></div>
    </section>
    <div class="metrics">${[["failures","shield-alert-outline"],["external_sources","ip-network-outline","external"],["bans","shield-lock-outline"],["probes","radar"]].map(([key,i,label])=>`<section class="card metric"><div class="metric-icon">${icon(i)}</div><span class="metric-label">${esc(t(label||key))}</span><strong>${esc(this.n(summary[key]))}</strong></section>`).join("")}</div>
    <section class="card chart-card"><div class="section-heading"><div><h2>${esc(t("activity"))}</h2><p>${esc(t(d.trend?.bucket_seconds===3600?"hourly":d.trend?.bucket_seconds===86400?"daily":"weekly"))} · ${esc(t("utcBuckets"))}</p></div><div class="legend"><span><i class="swatch failures"></i>${esc(t("failures"))}</span><span><i class="swatch bans"></i>${esc(t("bans"))}</span></div></div>${this._chart(d.trend)}</section>
    <div class="split"><section class="card table-card"><div class="section-heading"><h2>${esc(t("topSources"))}</h2><button class="text-button" data-action="all-sources">${esc(t("allSources"))} ${icon("chevron-right")}</button></div>${this._sourceTable(d.sources,true)}</section>
      <section class="card table-card"><div class="section-heading"><h2>${esc(t("recentEvents"))}</h2><button class="text-button" data-action="all-events">${esc(t("allEvents"))} ${icon("chevron-right")}</button></div>${this._eventTable(d.events,true)}</section></div>
    ${this._status(s)}<p class="footnote">${esc(t("dataNote"))}</p>`;
  }
  _chart(trend,auto=false,showWarnings=false){
    const metric=k=>this.t(this._system?({failures:"sysError",bans:"critical",warnings:"sysWarnings",emptyTrend:"sysEmpty"}[k]||k):auto?({failures:"starts",bans:"errors",emptyTrend:"noStarts"}[k]||k):k);
    if(auto)trend={...trend,buckets:trend.buckets.map(r=>({...r,failures:r.starts,bans:r.errors}))};
    const rows=trend?.buckets||[];if(!rows.length||!rows.some(r=>r.failures||r.bans||(showWarnings&&r.warnings)))return `<div class="empty chart-empty">${icon("chart-bar")}${esc(metric("emptyTrend"))}</div>`;
    const peak=Math.max(1,...rows.map(r=>Math.max(number(r.failures)||0,number(r.bans)||0,showWarnings?(number(r.warnings)||0):0)));
    const max=Math.ceil(peak/4)*4||4;
    const label=(r)=>{const d=new Date(r.time_utc);return new Intl.DateTimeFormat(this._lang,trend.bucket_seconds===3600?{...this._clock(),hour:"2-digit",minute:"2-digit",timeZone:"UTC"}:{month:"short",day:"numeric",year:auto&&this._days===365?"numeric":undefined,timeZone:"UTC"}).format(d);};
    return `<div class="chart"><div class="y-axis">${[max,max*.75,max*.5,max*.25,0].map(n=>`<span>${esc(this.n(n))}</span>`).join("")}</div><div class="chart-main"><div class="plot">
      ${rows.map(r=>{const f=number(r.failures)||0,b=number(r.bans)||0,w=number(r.warnings)||0;return `<div class="bar-group${showWarnings?" triple":""}" title="${esc(label(r)+" · "+metric("failures")+": "+f+" · "+metric("bans")+": "+b+(showWarnings?" · "+metric("warnings")+": "+w:""))}">${showWarnings?`<div class="bar warnings" style="height:${Math.max(0,Math.min(100,w/max*100))}%"></div>`:""}<div class="bar failures" style="height:${Math.max(0,Math.min(100,f/max*100))}%"></div><div class="bar bans" style="height:${Math.max(0,Math.min(100,b/max*100))}%"></div></div>`;}).join("")}
      </div><div class="x-axis">${[0,Math.floor((rows.length-1)/2),rows.length-1].map(i=>`<span>${esc(label(rows[i]))}</span>`).join("")}</div></div></div><details class="chart-details"><summary>${esc(this.t("chartData"))}</summary><div class="table-scroll"><table><thead><tr><th>${esc(this.t("date"))} (UTC)</th><th>${esc(metric("failures"))}</th><th>${esc(metric("bans"))}</th>${showWarnings?`<th>${esc(metric("warnings"))}</th>`:""}</tr></thead><tbody>${rows.map(r=>`<tr><td>${esc(this.date(r.time_utc,false,true))}</td><td>${esc(this.n(r.failures))}</td><td>${esc(this.n(r.bans))}</td>${showWarnings?`<td>${esc(this.n(r.warnings??0))}</td>`:""}</tr>`).join("")}</tbody></table></div></details>`;
  }
  _country(intelligence){
    const code=intelligence?.profile?.country_code;if(typeof code!=="string"||!/^([A-Z]{2})$/.test(code))return "—";
    const flag=String.fromCodePoint(...[...code].map(c=>127397+c.charCodeAt(0)));
    let name=code;try{name=new Intl.DisplayNames([this._lang],{type:"region"}).of(code)||code;}catch{}
    return `${flag} ${esc(name)} <span class="muted country-code">${esc(code)}</span>`;
  }
  _score(intelligence){
    const score=number(intelligence?.profile?.abuse_confidence_score);
    if(score===null)return `<span class="muted">${esc(this.t(intelligence?.status||"not_checked"))}</span>`;
    const val=Math.max(0,Math.min(100,score)), level=intelligence.status==="stale"?"stale":val>=75?"high":val>=25?"medium":"low";
    return `<div class="score-wrap"><span class="score ${level}">${esc(this.n(val))}<small>/100</small></span><span class="mini-track"><i class="${level}" style="width:${val}%"></i></span>${intelligence.status==="stale"?`<small class="muted">${esc(this.t("stale"))}</small>`:""}</div>`;
  }
  _eventTable(rows=[],compact=false){
    if(!rows.length)return `<div class="empty">${esc(this.t("noEvents"))}</div>`;
    const t=k=>this.t(k);
    return `<div class="table-scroll"><table><thead><tr><th>${esc(t("date"))}</th><th>${esc(t("ip"))}</th><th>${esc(t("event"))}</th>${compact?"":`<th>${esc(t("scope"))}</th><th>${esc(t("path"))}</th><th>${esc(t("client"))}</th>`}</tr></thead><tbody>
      ${rows.map(e=>`<tr><td class="nowrap">${esc(this.date(e.time_utc))}</td><td>${this._ip(e.ip)}</td><td><span class="event-label ${e.kind==="ban"?"high":e.suspected_probe?"medium":"neutral"}">${icon(e.kind==="ban"?"shield-lock-outline":e.suspected_probe?"radar":"shield-alert-outline")}${esc(t(e.kind==="ban"?"ban":e.suspected_probe?"probe":"auth_failure"))}</span></td>${compact?"":`<td>${this._pill(e.scope,e.scope==="external"?t("scope_external"):t(e.scope))}</td><td class="mono wrap">${esc(e.path)}</td><td>${esc(e.client)}</td>`}</tr>`).join("")}</tbody></table></div>`;
  }
  _sourceTable(rows=[],compact=false){
    if(!rows.length)return `<div class="empty">${esc(this.t("noSources"))}</div>`;const t=k=>this.t(k);
    return `<div class="table-scroll"><table><thead><tr><th>${esc(t("ip"))}</th><th>${esc(t("country"))}</th><th class="right">${esc(t("failures"))}</th><th>${esc(t("score"))}</th>${compact?"":`<th>${esc(t("bans"))}</th><th>${esc(t("last"))}</th>`}</tr></thead><tbody>${rows.map(s=>`<tr><td>${this._ip(s.ip)}<small class="muted block">${esc(s.scope==="external"?t("scope_external"):t(s.scope))}</small></td><td><span class="country">${this._country(s.intelligence)}</span><small class="muted block truncate" title="${esc(s.intelligence?.profile?.isp)}">${esc(s.intelligence?.profile?.isp)}</small></td><td class="right numeric">${esc(this.n(s.failures))}</td><td>${this._score(s.intelligence)}</td>${compact?"":`<td class="numeric">${esc(this.n(s.bans))}</td><td class="nowrap">${esc(this.date(s.last_seen))}</td>`}</tr>`).join("")}</tbody></table></div>`;
  }
  _pagination(d){const t=k=>this.t(k),total=number(d.total)||0,page=number(d.page)||0,pages=Math.max(1,Math.ceil(total/(number(d.page_size)||25)));
    return `<footer class="pagination"><span>${esc(this.n(total))} ${esc(t(total===1?"singleMatch":"total"))}</span><div><button class="button" data-action="previous" ${page<=0?"disabled":""}>${icon("chevron-left")}${esc(t("previous"))}</button><span>${esc(t("page"))} ${page+1} ${esc(t("of"))} ${pages}</span><button class="button" data-action="next" ${page+1>=pages?"disabled":""}>${esc(t("next"))}${icon("chevron-right")}</button></div></footer>`;}
  _alertList(rows=[]){
    if(!rows.length)return `<div class="empty">${esc(this.t("noAlerts"))}</div>`;
    const channelLabels={event:"eventChannel",persistent:"persistentChannel",notify:"notifyChannel",delivery:"deliveryChannel"};
    return `<div class="alert-list">${rows.map(a=>`<article class="alert-row"><div class="alert-head"><div class="alert-title">${this._pill(a.severity)}${a.deferred?`<span class="tag">${esc(this.t("deferred"))}</span>`:""}<span class="muted">${esc(this.date(a.attempted_at))}</span></div>${this._pill(a.outcome)}</div><ul class="reasons">${this._reasons(a.reasons)}</ul>${a.deferred?`<p class="muted">${esc(this.t("risk"))}: ${esc(this.t(a.current_severity))}</p>`:""}<div class="channels">${Object.entries(a.channels||{}).map(([k,v])=>`<span class="tag ${v?"active":"failed"}">${icon(v?"check-circle-outline":"alert-circle-outline")}${esc(this.t(channelLabels[k]||k))}: ${esc(this.t(v?"sent":"notSent"))}</span>`).join("")}</div></article>`).join("")}</div>`;
  }
  _status(s){
    const intel=s.intelligence||{},alerts=s.alerts||{},t=k=>this.t(k);
    const cards=[
      ["logging","shield-check-outline",s.logging_ok?"active":"inactive",null],
      ["storage","database-outline",s.history_ok?"active":"inactive",`${t("dropped")}: ${this.n(s.dropped)}`],
      ["intelligence","radar",intel.status||"unknown",`${t("budget")}: ${this.n(intel.requests_today)} / ${this.n(intel.daily_limit)} · ${t("cached")}: ${this.n(intel.cached_profiles)}`],
      ["notifications","bell-outline",alerts.status||"unknown",`${t("alertAttempts")}: ${this.n(alerts.attempts_24h)} / 24 h`],
    ];
    return `<section class="card status-card"><div class="section-heading"><h2>${esc(t("monitoring"))}</h2><a class="text-button" href="/config/integrations">${esc(t("settings"))} ${icon("chevron-right")}</a></div><div class="status-grid">${cards.map(([label,i,state,detail])=>`<div class="status-item"><div>${icon(i)}<strong>${esc(t(label))}</strong></div>${this._pill(state)}${detail?`<small class="muted">${esc(detail)}</small>`:""}</div>`).join("")}</div></section>`;
  }
  _closeProfile(){if(this._dialog()?.open)this._dialog().close();}
  async _openProfile(ip){
    if(!ip||!this._hass?.user?.is_admin)return;
    const dialog=this._dialog(),container=this.shadowRoot.querySelector("#profile-content"),token=++this._profileRequest;
    this.shadowRoot.querySelector("#profile-title").textContent=ip;container.innerHTML=`<div class="empty">${esc(this._wd?this._wdLabel("loading"):this.t(this._system?"sysLoading":this._auto?"autoLoading":"loading"))}</div>`;
    if(!dialog.open)dialog.showModal();
    try{
      const d=await this._hass.callWS({type:COMMAND,view:"profile",days:this._days,ip});
      if(token!==this._profileRequest||!dialog.open||!this.isConnected)return;
      container.innerHTML=this._profile(d);
    }catch{if(token===this._profileRequest&&dialog.open)container.innerHTML=`<div class="empty">${esc(this.t("error"))}</div>`;}
  }
  _profile(d){
    const s=d.source,t=k=>this.t(k);if(!s)return `<div class="empty">${esc(t("profileMissing"))}</div>`;
    const intel=s.intelligence||{},p=intel.profile||{},yn=v=>v===true?t("yes"):v===false?t("no"):"—";
    const field=(k,v,raw=false)=>`<div><dt>${esc(t(k))}</dt><dd>${raw?v:esc(v)}</dd></div>`;
    const group=(title,rows)=>`<section class="detail-section"><h3>${esc(t(title))}</h3>${rows.length?`<ul class="detail-list">${rows.map(r=>`<li><span>${esc(r.value)}</span><strong>${esc(this.n(r.count))}</strong></li>`).join("")}</ul>`:`<div class="empty">—</div>`}</section>`;
    return `<div class="profile-top"><div><span class="small-label">${esc(t("score"))}</span>${this._score(intel)}<p class="footnote">${esc(t("scoreNote"))}</p></div><div>${this._pill(intel.status||"not_checked")}<strong class="profile-country">${this._country(intel)}</strong><small class="muted block">${esc(t("checked"))}: ${esc(this.date(intel.checked_at))}</small></div></div>
       <section class="detail-section"><h3>${esc(t("timeRange"))}</h3><dl class="detail-grid">${field("observed",this.n(s.events))}${field("failures",this.n(s.failures))}${field("bans",this.n(s.bans))}${field("probes",this.n(s.probes))}${field("first",this.date(s.first_seen))}${field("last",this.date(s.last_seen))}</dl></section>
       <section class="detail-section"><h3>${esc(t("network"))}</h3><dl class="detail-grid">${field("isp",p.isp)}${field("usage",p.usage_type)}${field("domain",p.domain)}${field("tor",yn(p.is_tor))}${field("whitelisted",yn(p.is_whitelisted))}${field("provider",p.provider)}${field("reports",this.n(p.total_reports))}${field("reporters",this.n(p.distinct_reporters))}${field("lastReport",this.date(p.last_reported_at))}${field("hostnames",(Array.isArray(p.hostnames)?p.hostnames.join(", "):null))}</dl></section>
       <div class="profile-groups">${group("paths",d.paths||[])}${group("clients",d.clients||[])}</div><section class="detail-section"><h3>${esc(t("recentEvents"))}</h3><ul class="detail-list">${(d.events||[]).map(e=>`<li><span>${esc(this.date(e.time_utc))} · ${esc(t(e.kind==="ban"?"ban":e.suspected_probe?"probe":"auth_failure"))}<small class="block muted mono">${esc(e.path)}</small></span><span class="muted">${esc(e.client)}</span></li>`).join("")}</ul></section><p class="footnote">${esc(t("profileNote"))}</p>`;
  }
}
if(!customElements.get("ha-vantage-point-panel"))customElements.define("ha-vantage-point-panel",VantagePointPanel);
