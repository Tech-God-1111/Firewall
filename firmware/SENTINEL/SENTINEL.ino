/*
 * SENTINEL - ESP32-S3 Network Security Appliance
 * Target: ESP32-S3 N16R8 (16 MB flash, 8 MB OPI PSRAM)
 * Framework: Arduino-ESP32 3.x
 *
 * Defensive lab appliance:
 * - Wi-Fi AP configuration portal, optional station connection
 * - HTTP dashboard and JSON API
 * - TCP decoy listeners (metadata-only; never records passwords)
 * - Minimal DNS query counter / NXDOMAIN responder
 * - Rate-based alerting and bounded event history
 *
 * IMPORTANT: Use only on networks you own or are authorized to monitor.
 * This firmware is a lab prototype, not a production firewall/IDS.
 */

#include <WiFi.h>
#include <WebServer.h>
#include <WiFiServer.h>
#include <WiFiUdp.h>
#include <Preferences.h>
#include <esp_system.h>
#include <esp_heap_caps.h>
#include <time.h>

static const char *FW_NAME = "SENTINEL";
static const char *FW_VERSION = "0.1.0";
static const uint16_t HTTP_PORT = 80;
static const uint16_t DNS_PORT = 53;
static const uint8_t MAX_EVENTS = 60;
static const uint8_t MAX_CLIENTS_PER_SERVICE = 3;
static const uint32_t EVENT_WINDOW_MS = 60000;
static const uint8_t ALERT_THRESHOLD = 12;

WebServer web(HTTP_PORT);
Preferences prefs;
WiFiUDP dnsUdp;

struct Service {
  const char *name;
  uint16_t port;
  const char *banner;
  WiFiServer *server;
  bool enabled;
  uint32_t hits;
};

WiFiServer ftpServer(21);
WiFiServer telnetServer(23);
WiFiServer smtpServer(25);
WiFiServer pop3Server(110);
WiFiServer imapServer(143);
WiFiServer sshDecoyServer(2222); // Non-standard port; never impersonates a real SSH daemon.

Service services[] = {
  {"FTP decoy", 21, "220 SENTINEL FTP research endpoint\r\n", &ftpServer, true, 0},
  {"Telnet decoy", 23, "SENTINEL Telnet research endpoint\r\n", &telnetServer, true, 0},
  {"SMTP decoy", 25, "220 sentinel.local ESMTP research endpoint\r\n", &smtpServer, true, 0},
  {"POP3 decoy", 110, "+OK SENTINEL POP3 research endpoint\r\n", &pop3Server, true, 0},
  {"IMAP decoy", 143, "* OK SENTINEL IMAP4 research endpoint\r\n", &imapServer, true, 0},
  {"SSH-like decoy", 2222, "SENTINEL research endpoint - no SSH authentication\r\n", &sshDecoyServer, false, 0}
};
static const size_t SERVICE_COUNT = sizeof(services) / sizeof(services[0]);

struct Event {
  uint32_t id;
  uint32_t uptime;
  String type;
  String source;
  String detail;
  String severity;
};
Event events[MAX_EVENTS];
uint8_t eventHead = 0;
uint8_t eventCount = 0;
uint32_t nextEventId = 1;

String deviceName = "SENTINEL";
String apSsid = "SENTINEL-LAB";
String apPassword = "S-8264";
String staSsid;
String staPassword;
String adminUser = "admin";
String adminPassword = "S-8264";
bool staEnabled = false;
bool dnsEnabled = true;
bool detectionEnabled = true;
bool setupMode = true;
uint32_t bootMillis = 0;
uint32_t totalConnections = 0;
uint32_t totalDnsQueries = 0;
uint32_t totalAlerts = 0;
uint32_t lastEventAt = 0;
uint32_t recentConnections[20];
uint8_t recentCursor = 0;
uint8_t recentCount = 0;

const char DASHBOARD[] PROGMEM = R"HTML(
<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#090f1c"><title>SENTINEL | Network Security</title>
<style>
:root{color-scheme:dark;--bg:#080e19;--panel:#111c2d;--line:#24344c;--muted:#8da2bd;--text:#e8f0fb;--cyan:#39d6d0;--green:#43d18a;--amber:#f4b84b;--red:#ff657a}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 80% 0,#142943 0,transparent 35%),var(--bg);color:var(--text);font:14px system-ui,Segoe UI,sans-serif}
header{display:flex;align-items:center;justify-content:space-between;padding:18px 4vw;border-bottom:1px solid var(--line);position:sticky;top:0;background:#09111eee;backdrop-filter:blur(12px);z-index:3}
.brand{display:flex;gap:12px;align-items:center;font-weight:800;letter-spacing:1.5px}.mark{width:36px;height:36px;border:1px solid #2d7c83;border-radius:11px;display:grid;place-items:center;color:var(--cyan);font-size:20px}
.pill{border:1px solid var(--line);border-radius:99px;padding:7px 11px;color:var(--muted);font-size:12px}.live{color:var(--green)}main{max-width:1400px;margin:auto;padding:26px 4vw 60px}
h1{font-size:clamp(24px,4vw,36px);margin:4px 0}.sub{color:var(--muted);margin:6px 0 24px}
.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}.card{background:linear-gradient(145deg,#142238,#101a2a);border:1px solid var(--line);border-radius:16px;padding:18px;min-width:0}
.klabel{color:var(--muted);font-size:12px}.value{font-size:30px;font-weight:750;margin:8px 0}.hint{font-size:12px;color:var(--muted)}
.section{display:grid;grid-template-columns:1.35fr 1fr;gap:14px;margin-top:14px}.section h2{font-size:16px;margin:0 0 14px}
.status{display:inline-flex;align-items:center;gap:7px;color:var(--green)}.dot{width:8px;height:8px;background:currentColor;border-radius:50%;display:inline-block}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:11px 8px;border-bottom:1px solid #25354a;font-size:12px}th{color:var(--muted);font-weight:600}
.events{max-height:370px;overflow:auto}.event{display:grid;grid-template-columns:64px 1fr auto;gap:10px;padding:11px 0;border-bottom:1px solid #24344c;font-size:12px}.event small{color:var(--muted)}.sev{font-size:10px;border-radius:99px;padding:4px 7px;background:#183c34;color:var(--green);height:max-content}.sev.warn{background:#49391d;color:var(--amber)}.sev.high{background:#4b2330;color:var(--red)}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}.btn{border:1px solid #31506d;background:#17314a;color:var(--text);border-radius:9px;padding:9px 13px;cursor:pointer}.btn:hover{border-color:var(--cyan)}input{background:#091321;border:1px solid var(--line);border-radius:8px;padding:10px;color:var(--text);width:100%;margin:5px 0 12px}
label{color:var(--muted);font-size:12px}.formgrid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.footer{color:var(--muted);font-size:11px;margin-top:20px}
@media(max-width:900px){.grid{grid-template-columns:repeat(2,1fr)}.section{grid-template-columns:1fr}}@media(max-width:520px){.grid{grid-template-columns:1fr 1fr}.card{padding:13px}.value{font-size:24px}.formgrid{grid-template-columns:1fr}header{padding:13px 4vw}}
</style></head><body>
<header><div class="brand"><div class="mark">⌁</div><div>SENTINEL <span style="color:var(--muted);font-weight:500">/ SECURITY</span></div></div><div class="pill"><span class="dot live"></span> <span id="state">CONNECTING</span></div></header>
<main><h1>Network Security Center</h1><p class="sub">ESP32-S3 defensive lab monitor · <span id="version">firmware</span></p>
<div class="grid">
<div class="card"><div class="klabel">Honeypot connections</div><div class="value" id="connections">—</div><div class="hint">Since device boot</div></div>
<div class="card"><div class="klabel">DNS queries</div><div class="value" id="dns">—</div><div class="hint">Queries received by SENTINEL</div></div>
<div class="card"><div class="klabel">Security alerts</div><div class="value" id="alerts">—</div><div class="hint">Rule-based detections</div></div>
<div class="card"><div class="klabel">Free heap</div><div class="value" id="heap">—</div><div class="hint">Kilobytes available</div></div>
</div>
<div class="section">
<div class="card"><h2>Live security events</h2><div class="events" id="events"><p class="hint">Waiting for events…</p></div></div>
<div class="card"><h2>Decoy services</h2><table><thead><tr><th>SERVICE</th><th>PORT</th><th>STATE</th><th>HITS</th></tr></thead><tbody id="services"></tbody></table><div class="hint" style="margin-top:12px">Decoys record connection metadata only. No passwords or payloads are stored.</div></div>
</div>
<div class="section">
<div class="card"><h2>Network status</h2><div id="network" class="hint">Loading…</div></div>
<div class="card"><h2>System controls</h2><div class="actions"><button class="btn" onclick="refresh()">Refresh now</button><button class="btn" onclick="downloadLogs()">Export events</button><button class="btn" onclick="reboot()">Reboot device</button></div><div class="hint">Use the isolated lab network. Do not expose decoy services to the public internet.</div></div>
</div>
<div class="section"><div class="card"><h2>Wi-Fi configuration</h2><div class="formgrid"><div><label>Network SSID</label><input id="ssid" maxlength="32" placeholder="Your lab Wi-Fi"></div><div><label>Network password</label><input id="pass" type="password" maxlength="63" placeholder="Wi-Fi password"></div></div><div class="actions"><button class="btn" onclick="saveWifi()">Save Wi-Fi settings</button></div><div class="hint" id="saveMsg">Station mode is optional. The setup access point remains available.</div></div>
<div class="card"><h2>Security notes</h2><p class="hint">This is an experimental embedded lab monitor, not a certified firewall. It sees connections sent to its own decoy services and DNS listener; it cannot passively inspect all traffic on another router.</p><p class="hint">Telemetry endpoints are readable by any client connected to the SENTINEL setup AP. Keep the AP private. Configuration and reboot still require administrator authentication. Change the default credentials before enabling station mode on a shared network.</p></div></div>
<div class="footer">SENTINEL v<span id="v2">—</span> · Local device dashboard · No cloud telemetry</div></main>
<script>
const $=id=>document.getElementById(id);
let apiAuth=null, refreshBusy=false;
async function api(path,opts={}){
  const makeHeaders=()=>({'Content-Type':'application/json',...(apiAuth?{'Authorization':'Basic '+apiAuth}:{}),...(opts.headers||{})});
  let r=await fetch(path,{...opts,credentials:'same-origin',cache:'no-store',headers:makeHeaders()});
  if(r.status===401){
    const user=window.prompt('SENTINEL API login — username:','admin');
    if(user===null) throw Error('Authentication cancelled');
    const pass=window.prompt('SENTINEL API password:');
    if(pass===null) throw Error('Authentication cancelled');
    apiAuth=btoa(unescape(encodeURIComponent(user+':'+pass)));
    r=await fetch(path,{...opts,credentials:'same-origin',cache:'no-store',headers:makeHeaders()});
  }
  if(!r.ok){const body=await r.text();throw Error('HTTP '+r.status+' '+(body||r.statusText));}
  return r.json();
}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function showError(err){$('state').textContent='API ERROR';$('network').textContent='Dashboard API error: '+err.message;}
async function refresh(){
 if(refreshBusy)return; refreshBusy=true;
 try{
  const s=await api('/api/status');
  $('state').textContent='ONLINE';$('version').textContent='firmware '+s.version;$('v2').textContent=s.version;
  $('connections').textContent=s.connections;$('dns').textContent=s.dnsQueries;$('alerts').textContent=s.alerts;$('heap').textContent=(s.freeHeap/1024).toFixed(1);
  $('network').innerHTML='<p><span class="status"><i class="dot"></i> '+(s.staConnected?'Station connected':'Setup access point active')+'</span></p><p>AP: '+esc(s.apSsid)+' · '+esc(s.apIp)+'</p><p>STA: '+esc(s.staIp||'not connected')+'</p><p>Uptime: '+esc(s.uptime)+'</p><p>Chip: '+esc(s.chip)+' · Flash: '+esc(s.flashMb)+' MB</p>';
  $('services').innerHTML=s.services.map(x=>'<tr><td>'+esc(x.name)+'</td><td>'+x.port+'</td><td>'+(x.enabled?'<span class="status">ON</span>':'OFF')+'</td><td>'+x.hits+'</td></tr>').join('');
  const e=await api('/api/events');
  $('events').innerHTML=e.events.length?e.events.slice().reverse().map(x=>'<div class="event"><small>'+esc(x.time)+'</small><div><b>'+esc(x.type)+'</b><br><small>'+esc(x.source)+' · '+esc(x.detail)+'</small></div><span class="sev '+(x.severity==='HIGH'?'high':x.severity==='WARN'?'warn':'')+'">'+esc(x.severity)+'</span></div>').join(''):'<p class="hint">No events yet. Your lab is quiet.</p>';
 }catch(err){showError(err);}finally{refreshBusy=false;}
}
async function saveWifi(){try{await api('/api/config',{method:'POST',body:JSON.stringify({ssid:$('ssid').value,password:$('pass').value})});$('saveMsg').textContent='Saved. Device will attempt to connect.'}catch(e){$('saveMsg').textContent='Save failed: '+e.message}}
async function downloadLogs(){const d=await api('/api/events');const b=new Blob([JSON.stringify(d,null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='sentinel-events.json';a.click();URL.revokeObjectURL(a.href)}
async function reboot(){if(confirm('Reboot SENTINEL?')){await api('/api/reboot',{method:'POST',body:'{}'});}}
refresh();setInterval(refresh,2500);
</script></body></html>
)HTML";

String jsonEscape(const String &s) {
  String out; out.reserve(s.length() + 8);
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') { out += '\\'; out += c; }
    else if (c == '\n') out += "\\n";
    else if (c == '\r') out += "\\r";
    else if ((uint8_t)c >= 0x20) out += c;
  }
  return out;
}

String ipString(const IPAddress &ip) { return ip.toString(); }

String uptimeString() {
  uint32_t sec = (millis() - bootMillis) / 1000;
  char b[32]; snprintf(b, sizeof(b), "%lu d %02lu:%02lu:%02lu",
    (unsigned long)(sec / 86400), (unsigned long)((sec / 3600) % 24),
    (unsigned long)((sec / 60) % 60), (unsigned long)(sec % 60));
  return String(b);
}

void addEvent(const String &type, const String &source, const String &detail, const String &severity = "INFO") {
  Event &e = events[eventHead];
  e.id = nextEventId++;
  e.uptime = millis() / 1000;
  e.type = type; e.source = source; e.detail = detail; e.severity = severity;
  eventHead = (eventHead + 1) % MAX_EVENTS;
  if (eventCount < MAX_EVENTS) eventCount++;
  lastEventAt = millis();
  if (severity == "WARN" || severity == "HIGH") totalAlerts++;
  Serial.printf("[EVENT] %lu %s %s %s\n", (unsigned long)e.id, type.c_str(), source.c_str(), detail.c_str());
}

bool authorized() {
  if (web.authenticate(adminUser.c_str(), adminPassword.c_str())) return true;
  web.requestAuthentication(BASIC_AUTH, "SENTINEL", "Login required");
  return false;
}

String eventsJson() {
  String out = "{\"events\":[";
  for (uint8_t n = 0; n < eventCount; n++) {
    uint8_t idx = (eventHead + MAX_EVENTS - eventCount + n) % MAX_EVENTS;
    Event &e = events[idx];
    if (n) out += ",";
    uint32_t age = (millis() / 1000) - e.uptime;
    out += "{\"id\":" + String(e.id) + ",\"time\":\"" + String(age) + "s ago\",\"type\":\"" + jsonEscape(e.type) +
      "\",\"source\":\"" + jsonEscape(e.source) + "\",\"detail\":\"" + jsonEscape(e.detail) +
      "\",\"severity\":\"" + e.severity + "\"}";
  }
  out += "]}";
  return out;
}

String statusJson() {
  String out = "{\"name\":\"" + String(FW_NAME) + "\",\"version\":\"" + FW_VERSION +
    "\",\"connections\":" + String(totalConnections) + ",\"dnsQueries\":" + String(totalDnsQueries) +
    ",\"alerts\":" + String(totalAlerts) + ",\"freeHeap\":" + String(ESP.getFreeHeap()) +
    ",\"uptime\":\"" + uptimeString() + "\",\"chip\":\"ESP32-S3\",\"flashMb\":" +
    String(ESP.getFlashChipSize() / (1024UL * 1024UL)) + ",\"apSsid\":\"" + jsonEscape(apSsid) +
    "\",\"apIp\":\"" + ipString(WiFi.softAPIP()) + "\",\"staConnected\":" +
    String(WiFi.status() == WL_CONNECTED ? "true" : "false") + ",\"staIp\":\"" +
    (WiFi.status() == WL_CONNECTED ? ipString(WiFi.localIP()) : "") + "\",\"services\":[";
  for (size_t i = 0; i < SERVICE_COUNT; i++) {
    if (i) out += ",";
    out += "{\"name\":\"" + String(services[i].name) + "\",\"port\":" + String(services[i].port) +
      ",\"enabled\":" + String(services[i].enabled ? "true" : "false") + ",\"hits\":" + String(services[i].hits) + "}";
  }
  out += "]}";
  return out;
}

void handleRoot() {
  // Serve the dashboard shell without an HTTP-auth challenge. The page then
  // authenticates its JSON API requests explicitly, avoiding browser-native
  // Basic Auth handling that can interfere with background fetch() requests.
  web.sendHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  web.sendHeader("Pragma", "no-cache");
  web.send_P(200, "text/html; charset=utf-8", DASHBOARD);
}
// Read-only telemetry endpoints are intentionally available to clients on
// the isolated SENTINEL setup AP so dashboard polling cannot get stuck on
// browser Basic-Auth prompts. Keep this AP private; configuration and reboot
// remain administrator-authenticated below.
void handleStatus() {
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "application/json", statusJson());
}
void handleEvents() {
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "application/json", eventsJson());
}

void handleConfig() {
  if (!authorized()) return;
  if (!web.hasArg("plain")) { web.send(400, "application/json", "{\"error\":\"JSON body required\"}"); return; }
  String body = web.arg("plain");
  // The dashboard sends JSON. Extract the two known fields without a third-party parser.
  int si = body.indexOf("\"ssid\"");
  int pi = body.indexOf("\"password\"");
  if (si < 0 || pi < 0) { web.send(400, "application/json", "{\"error\":\"ssid and password required\"}"); return; }
  auto extract = [&](int keyPos) -> String {
    int colon = body.indexOf(':', keyPos);
    int q1 = body.indexOf('"', colon + 1);
    int q2 = body.indexOf('"', q1 + 1);
    if (colon < 0 || q1 < 0 || q2 < 0) return "";
    return body.substring(q1 + 1, q2);
  };
  String ssid = extract(si), pass = extract(pi);
  if (ssid.length() > 32 || pass.length() > 63 || (ssid.length() && pass.length() < 8)) {
    web.send(400, "application/json", "{\"error\":\"SSID max 32; Wi-Fi password must be 8-63 characters\"}"); return;
  }
  prefs.begin("sentinel", false);
  prefs.putString("ssid", ssid); prefs.putString("wifi_pass", pass);
  prefs.end();
  staSsid = ssid; staPassword = pass; staEnabled = ssid.length() > 0;
  addEvent("CONFIG", "local-admin", "Wi-Fi settings updated", "WARN");
  web.send(200, "application/json", "{\"ok\":true,\"message\":\"Saved; reconnecting\"}");
  delay(300);
  if (staEnabled) WiFi.begin(staSsid.c_str(), staPassword.c_str());
}

void handleReboot() {
  if (!authorized()) return;
  web.send(200, "application/json", "{\"ok\":true}");
  delay(250); ESP.restart();
}

void startWeb() {
  web.on("/", HTTP_GET, handleRoot);
  web.on("/api/status", HTTP_GET, handleStatus);
  web.on("/api/events", HTTP_GET, handleEvents);
  web.on("/api/config", HTTP_POST, handleConfig);
  web.on("/api/reboot", HTTP_POST, handleReboot);
  web.onNotFound([]() { web.send(404, "application/json", "{\"error\":\"not found\"}"); });
  web.begin();
}

void startNetwork() {
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(apSsid.c_str(), apPassword.c_str());
  addEvent("SYSTEM", "local", "Setup access point started: " + ipString(WiFi.softAPIP()));
  if (staEnabled && staSsid.length()) {
    WiFi.begin(staSsid.c_str(), staPassword.c_str());
    addEvent("SYSTEM", "local", "Attempting configured station connection");
  }
}

void startServices() {
  for (size_t i = 0; i < SERVICE_COUNT; i++) {
    if (services[i].enabled) {
      services[i].server->begin();
      services[i].server->setNoDelay(true);
    }
  }
  if (dnsEnabled) {
    if (dnsUdp.begin(DNS_PORT)) addEvent("DNS", "local", "DNS query counter enabled on UDP/53");
    else addEvent("ERROR", "local", "Could not bind UDP/53", "WARN");
  }
}

void processService(Service &svc) {
  if (!svc.enabled) return;
  WiFiClient client = svc.server->available();
  if (!client) return;
  client.setTimeout(250);
  IPAddress remote = client.remoteIP();
  String source = ipString(remote);
  svc.hits++; totalConnections++;
  addEvent("HONEYPOT", source, String(svc.name) + " connection to TCP/" + String(svc.port), "WARN");
  recentConnections[recentCursor] = millis();
  recentCursor = (recentCursor + 1) % 20;
  if (recentCount < 20) recentCount++;
  if (detectionEnabled && recentCount >= 12) {
    uint8_t recent = 0;
    for (uint8_t i = 0; i < recentCount; i++)
      if (millis() - recentConnections[i] <= EVENT_WINDOW_MS) recent++;
    if (recent >= ALERT_THRESHOLD) addEvent("DETECTION", source, "High connection rate: " + String(recent) + " events/min", "HIGH");
  }
  if (svc.banner && client.connected()) client.print(svc.banner);
  // Metadata-only collection: never read or persist credentials or application payloads.
  delay(5);
  client.stop();
}

void processDns() {
  if (!dnsEnabled) return;
  int packetSize = dnsUdp.parsePacket();
  if (packetSize < 12 || packetSize > 512) return;
  uint8_t packet[512];
  int len = dnsUdp.read(packet, sizeof(packet));
  if (len < 12) return;
  IPAddress remote = dnsUdp.remoteIP();
  totalDnsQueries++;
  addEvent("DNS_QUERY", ipString(remote), "DNS query received (" + String(len) + " bytes)", "INFO");
  // Return NXDOMAIN: preserve transaction ID and question, set QR + RA + RCODE=3.
  packet[2] = 0x81;
  packet[3] = 0x83;
  packet[6] = packet[7] = packet[8] = packet[9] = packet[10] = packet[11] = 0;
  dnsUdp.beginPacket(remote, dnsUdp.remotePort());
  dnsUdp.write(packet, len);
  dnsUdp.endPacket();
}

void setup() {
  Serial.begin(115200);
  delay(500);
  bootMillis = millis();
  Serial.println();
  Serial.println("==================================");
  Serial.printf("%s v%s starting\n", FW_NAME, FW_VERSION);
  Serial.println("ESP32-S3 defensive network lab");
  Serial.println("==================================");

  prefs.begin("sentinel", true);
  staSsid = prefs.getString("ssid", "");
  staPassword = prefs.getString("wifi_pass", "");
  prefs.end();
  staEnabled = staSsid.length() > 0;

  startNetwork();
  startWeb();
  startServices();
  addEvent("SYSTEM", "local", "SENTINEL startup complete");
  Serial.printf("[+] Dashboard: http://%s/\n", WiFi.softAPIP().toString().c_str());
  Serial.printf("[+] AP SSID: %s\n", apSsid.c_str());
  Serial.println("[!] Dashboard and AP credentials are configured locally; secrets are not printed.");
}

void loop() {
  web.handleClient();
  for (size_t i = 0; i < SERVICE_COUNT; i++) processService(services[i]);
  processDns();
  static uint32_t lastWifiCheck = 0;
  if (millis() - lastWifiCheck > 10000) {
    lastWifiCheck = millis();
    if (WiFi.status() == WL_CONNECTED) {
      static bool announced = false;
      if (!announced) {
        addEvent("NETWORK", "local", "Station connected: " + ipString(WiFi.localIP()));
        announced = true;
      }
    }
  }
  delay(2);
}
