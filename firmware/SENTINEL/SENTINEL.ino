
/*
 * SENTINEL - ESP32-S3 Network Security Appliance
 * Board: ESP32-S3 N16R8 (16 MB flash, 8 MB PSRAM)
 * Framework: Arduino-ESP32 3.x
 * Firmware: v2.3.1 - dual-IMU recovery and physical security (dual MPU6050 + HW-201) and system diagnostics
 *
 * v2.3.1 adds dual-IMU I2C recovery on top of the v2.3.0 feature set:
 * - Two MPU6050 IMUs on a shared I2C bus (GPIO 4/5, addresses 0x68 and 0x69)
 *   with movement, vibration and tilt/orientation detection
 * - One HW-201 IR obstacle sensor on GPIO 6 (polarity auto-detected)
 * - "Physical Security" and "System Diagnostics" dashboard panels
 * - Compact on-demand diagnostic tests and health summary (/api/sysdiag)
 *
 * Defensive lab monitor:
 * - Management Wi-Fi AP (always on) + non-blocking station link to the router
 * - Router / Internet / DNS reachability checks with failure history
 * - Local device observations (ARP table, decoy hits, DNS listener, AP clients)
 * - Optional DNS listener: NXDOMAIN sinkhole or bounded forwarding proxy
 *   (disabled by default; only started after an explicit admin configuration)
 * - HTTP dashboard and JSON API
 * - TCP decoy listeners (metadata only)
 * - Bounded, rate-limited diagnostics: local port checks, Wi-Fi scanning
 * - Optional read-only router API fetch (single GET, disabled by default)
 *
 * Router administrator credentials are NOT required and never guessed or
 * brute-forced. SENTINEL never changes router, WAN, VLAN, GPON or voice
 * settings. It only observes what reaches it and what it can check from its
 * own station link.
 *
 * Use only on networks you own or are authorized to monitor.
 */

#include <WiFi.h>
#include <WebServer.h>
#include <WiFiServer.h>
#include <WiFiUdp.h>
#include <Preferences.h>
#include <esp_system.h>
#include <esp_heap_caps.h>
#include <esp_wifi.h>
#include <esp_event.h>
#include <esp_random.h>
#include <lwip/sockets.h>
#include <lwip/netif.h>
#include <errno.h>
#include <Wire.h>
#include <math.h>

#if __has_include(<lwip/etharp.h>)
#include <lwip/etharp.h>
#define SENTINEL_HAVE_ETHARP 1
#endif

static const char *FW_NAME = "SENTINEL";
static const char *FW_VERSION = "2.3.1";

static const uint16_t HTTP_PORT = 80;
static const uint16_t DNS_PORT = 53;

/* ---- v2.1 limits (kept) ---- */
static const uint8_t MAX_EVENTS = 60;
static const uint32_t EVENT_WINDOW_MS = 60000;
static const uint32_t ALERT_COOLDOWN_MS = 30000;
static const uint8_t ALERT_THRESHOLD = 12;
static const uint8_t MAX_DEVICES = 16;
static const uint8_t MAX_DNS_DOMAINS = 24;
static const uint8_t DNS_BURST_THRESHOLD = 30;
static const uint32_t DEVICE_STALE_MS = 1800000UL;

/* ---- v2.2 device observation limits ---- */
static const uint32_t DEVICE_ACTIVE_MS = 300000UL;   /* seen < 5 min ago => "active" */
static const uint32_t DEVICE_EXPIRE_MS = 1800000UL;  /* idle 30 min => record freed */
static const uint32_t DISCOVERY_TICK_MS = 15000UL;   /* ARP + AP harvest + RSSI sample */
static const uint32_t RSSI_SAMPLE_MS = 15000UL;
static const uint8_t RSSI_HISTORY = 16;

/* ---- Wi-Fi station state machine ---- */
static const uint8_t STA_MAX_ATTEMPTS = 5;
static const uint32_t STA_CONNECT_TIMEOUT_MS = 15000UL;
static const uint32_t STA_BACKOFF_MIN_MS = 2000UL;
static const uint32_t STA_BACKOFF_MAX_MS = 16000UL;
static const uint32_t STA_ABORT_SETTLE_MS = 400UL;

/* ---- connectivity checks ---- */
static const uint32_t DIAG_INTERVAL_MS = 30000UL;
static const uint32_t DIAG_MANUAL_MIN_GAP_MS = 5000UL;
static const uint32_t PROBE_TIMEOUT_MS = 1000UL;
static const uint32_t DNS_CHECK_TIMEOUT_MS = 1800UL;
static const uint8_t DIAG_HISTORY_MAX = 12;
static const char *DIAG_DNS_NAME = "dns.google";

/* ---- DNS listener / forwarder ---- */
static const uint8_t DNS_FWD_SLOTS = 4;
static const uint32_t DNS_FWD_TIMEOUT_MS = 2000UL;
static const uint8_t DNS_RECENT_MAX = 8;
static const uint8_t DNS_WINDOW = 64;

/* ---- Wi-Fi scan ---- */
static const uint8_t MAX_SCAN_RESULTS = 20;
static const uint32_t SCAN_MIN_GAP_MS = 6000UL;
static const uint32_t SCAN_TIMEOUT_MS = 12000UL;
static const uint32_t SCAN_FRESH_MS = 15000UL;

/* ---- local port check ---- */
static const uint8_t PORTSCAN_MAX_PORTS = 5;
static const uint32_t PORTSCAN_PROBE_TIMEOUT_MS = 1200UL;
static const uint32_t PORTSCAN_MIN_GAP_MS = 3000UL;
static const uint32_t PORTSCAN_JOB_TIMEOUT_MS = 12000UL;

/* ---- optional read-only router API fetch ---- */
static const uint32_t ROUTER_POLL_OK_MS = 60000UL;
static const uint32_t ROUTER_POLL_ERR_MS = 120000UL;
static const uint32_t ROUTER_POLL_AUTH_MS = 300000UL;
static const uint32_t ROUTER_TIMEOUT_MS = 2500UL;
static const uint16_t ROUTER_BODY_MAX = 1024;
static const uint16_t ROUTER_RX_MAX = 3072;

/* ---- v2.3 physical sensors ---- */
static const uint8_t PIN_I2C_SDA = 4;            /* MPU6050 A + B share this bus */
static const uint8_t PIN_I2C_SCL = 5;
static const uint8_t PIN_IR = 6;                 /* HW-201 digital OUT */
static const uint32_t I2C_CLOCK_HZ = 50000UL;    /* 50 kHz fallback for marginal shared-bus signal integrity */
static const uint16_t I2C_TIMEOUT_MS = 40;       /* bounded Wire timeout, no bus lock-ups */
static const uint8_t MPU_COUNT = 2;
static const uint8_t MPU_ADDR_A = 0x68;
static const uint8_t MPU_ADDR_B = 0x69;
static const uint16_t MPU_SAMPLE_MS = 100;       /* 10 Hz sampling for both IMUs */
static const uint16_t MPU_REINIT_MS = 5000UL;    /* retry an offline IMU this often */
static const uint8_t MPU_MAX_FAILS = 3;          /* consecutive read errors -> offline */
static const uint8_t MPU_RECOVERY_EVERY = 3;       /* attempt controller/bus recovery after this many failed IMU init attempts */
static const uint8_t I2C_BUS_CLEAR_PULSES = 9;
static const float MPU_FILTER_ALPHA = 0.25f;     /* first-order low-pass filter */
static const uint32_t MPU_VIB_HOLD_MS = 2500UL;  /* vibration stays latched this long */
static const uint32_t SENSOR_EVENT_COOLDOWN_MS = 10000UL; /* per-sensor event rate limit */
static const uint16_t IR_SAMPLE_MS = 10;         /* raw IR sampling period */
static const uint8_t IR_DEBOUNCE_SAMPLES = 4;    /* 40 ms stable state before accepting */
static const uint32_t IR_HELD_WARN_MS = 120000UL; /* detected continuously -> advisory */
static const uint8_t IR_DETECT_DEBOUNCE = 3;

/* Configurable thresholds (persisted in NVS "sentinel", clamped on load/API) */
static const float THR_MOVE_MIN = 0.03f;
static const float THR_MOVE_MAX = 1.00f;
static const float THR_MOVE_DEF = 0.08f;         /* g, deviation from 1 g */
static const float THR_VIB_MIN = 0.05f;
static const float THR_VIB_MAX = 2.00f;
static const float THR_VIB_DEF = 0.25f;          /* g, high-pass acceleration magnitude */
static const uint8_t THR_TILT_MIN = 5;
static const uint8_t THR_TILT_MAX = 80;
static const uint8_t THR_TILT_DEF = 25;          /* degrees from flat */
static const uint16_t IR_COOLDOWN_MIN = 1;
static const uint16_t IR_COOLDOWN_MAX = 3600;
static const uint16_t IR_COOLDOWN_DEF = 30;      /* seconds between IR alert events */

WebServer web(HTTP_PORT);
Preferences prefs;
WiFiUDP dnsUdp;      /* DNS listener (UDP/53) */
WiFiUDP dnsUpUdp;    /* forward-mode upstream socket */
WiFiUDP diagUdp;     /* DNS resolution check socket */

struct Service {
  const char *name;
  uint16_t port;
  const char *banner;
  WiFiServer *server;
  bool enabled;
  uint32_t hits;
  uint32_t lastHit;
  bool listening = false;   /* v2.3: listener started and not stopped since */
};

WiFiServer ftpServer(21);
WiFiServer telnetServer(23);
WiFiServer smtpServer(25);
WiFiServer pop3Server(110);
WiFiServer imapServer(143);
WiFiServer sshDecoyServer(2222);

Service services[] = {
  {"FTP decoy", 21, "220 SENTINEL FTP research endpoint\r\n", &ftpServer, true, 0, 0},
  {"Telnet decoy", 23, "SENTINEL Telnet research endpoint\r\n", &telnetServer, true, 0, 0},
  {"SMTP decoy", 25, "220 sentinel.local ESMTP research endpoint\r\n", &smtpServer, true, 0, 0},
  {"POP3 decoy", 110, "+OK SENTINEL POP3 research endpoint\r\n", &pop3Server, true, 0, 0},
  {"IMAP decoy", 143, "* OK SENTINEL IMAP4 research endpoint\r\n", &imapServer, true, 0, 0},
  {"SSH-like decoy", 2222, "SENTINEL research endpoint - no SSH authentication\r\n", &sshDecoyServer, false, 0, 0}
};

static const size_t SERVICE_COUNT =
  sizeof(services) / sizeof(services[0]);

struct Event {
  uint32_t id;
  uint32_t uptime;
  String type;
  String source;
  String detail;
  String severity;
};

/* Device observation methods (bit flags) */
enum ObsMethod : uint8_t {
  OBS_ARP = 0x01,
  OBS_DECOY = 0x02,
  OBS_DNS = 0x04,
  OBS_AP = 0x08
};

struct DeviceRecord {
  bool used = false;
  String ip;            /* empty for MAC-only observations (AP stations) */
  String mac;           /* empty until genuinely obtained (ARP / AP list) */
  uint8_t methods = 0;  /* ObsMethod bit flags */
  uint32_t queries = 0;
  uint32_t connections = 0;
  uint32_t firstSeen = 0;  /* millis() based, like v2.1 */
  uint32_t lastSeen = 0;
  bool arpPresent = false;
  bool apPresent = false;
  uint8_t arpTick = 0;     /* harvest generation when last seen in ARP */
  uint8_t apTick = 0;      /* harvest generation when last seen on AP */
};

struct DomainRecord {
  bool used = false;
  String domain;
  uint32_t count = 0;
  uint32_t lastSeen = 0;
};

struct DnsRecentEntry {
  bool used = false;
  uint32_t at = 0;
  String source;
  String domain;
  bool malformed = false;
};

struct DnsSlot {
  bool used = false;
  IPAddress clientIp;
  uint16_t clientPort = 0;
  uint16_t clientTx = 0;
  uint16_t upTx = 0;
  uint32_t startedAt = 0;
  uint16_t len = 0;
  uint8_t packet[512];
};

DeviceRecord devices[MAX_DEVICES];
DomainRecord domains[MAX_DNS_DOMAINS];
DnsRecentEntry dnsRecent[DNS_RECENT_MAX];
uint8_t dnsRecentHead = 0;
uint8_t dnsRecentCount = 0;
DnsSlot dnsSlots[DNS_FWD_SLOTS];
uint32_t dnsWindow[DNS_WINDOW] = {0};
uint8_t dnsWindowCursor = 0;
uint8_t dnsWindowCount = 0;
uint32_t lastDnsAlert = 0;
uint32_t dnsAllowed = 0;
uint32_t dnsBlocked = 0;
uint32_t dnsMalformed = 0;
uint32_t dnsForwarded = 0;
uint32_t dnsForwardFailed = 0;
uint16_t dnsPeakPerMin = 0;
uint32_t lastDnsBurstAt = 0;
uint8_t dnsMode = 0;       /* 0 = sinkhole (NXDOMAIN), 1 = forward */
String dnsUpstream;        /* configured upstream IPv4; empty = DHCP DNS */
bool dnsUpReady = false;
String dnsBindError;

Event events[MAX_EVENTS];

uint8_t eventHead = 0;
uint8_t eventCount = 0;

uint32_t nextEventId = 1;

String apSsid = "SENTINEL-LAB";

/* CHANGE THESE TWO PASSWORDS BEFORE USE. */
String apPassword = "moses@moses@";
String adminUser = "admin";
String adminPassword = "password@123@";

String staSsid;
String staPassword;

bool staEnabled = false;
bool dnsEnabled = false; /* Safe default: DNS listener is opt-in. */
bool detectionEnabled = true;
bool dnsStarted = false;
bool dnsForwardEnabled = false; /* persisted "dns_forward" (optional upstream forwarding, off by default) */
bool dnsForwardActive = false;  /* true while forwarding to the optional upstream */

uint32_t bootMillis = 0;
uint32_t totalConnections = 0;
uint32_t totalDnsQueries = 0;
uint32_t totalAlerts = 0;

uint32_t recentConnections[20] = {0};
uint8_t recentCursor = 0;
uint8_t recentCount = 0;

uint32_t lastRateAlert = 0;

/* ---- Wi-Fi station state machine state ---- */
enum StaState : uint8_t {
  STA_IDLE = 0,
  STA_CONNECTING = 1,
  STA_CONNECTED = 2,
  STA_DISCONNECTED = 3,
  STA_FAILED = 4,
  STA_RETRY_WAIT = 5
};

uint8_t staState = STA_IDLE;
uint32_t staStateSince = 0;
uint32_t staAttemptStarted = 0;
uint32_t staConnectedSince = 0;
uint32_t staRetryAt = 0;
uint32_t staBackoffMs = 0;
uint32_t staLastAbortAt = 0;
uint8_t staAttempts = 0;
String staLastError;
bool staReconnectRequested = false;
bool staHwReady = false;

/* ---- RSSI history ---- */
int8_t rssiHist[RSSI_HISTORY];
uint8_t rssiCount = 0;
uint8_t rssiCursor = 0;
uint32_t rssiLastSampleAt = 0;

/* ---- connectivity checks ---- */
enum CheckStatus : uint8_t {
  CHK_UNKNOWN = 0,
  CHK_RUNNING = 1,
  CHK_OK = 2,
  CHK_FAIL = 3,
  CHK_SKIPPED = 4
};

enum DiagStage : uint8_t {
  DST_IDLE = 0,
  DST_GW_PROBE,
  DST_GW_WAIT,
  DST_NET_PROBE,
  DST_NET_WAIT,
  DST_DNS_SEND,
  DST_DNS_WAIT
};

struct CheckResult {
  uint8_t status = CHK_UNKNOWN;
  bool everRan = false;
  uint32_t checkedAt = 0;
  uint16_t latencyMs = 0;
  uint32_t okCount = 0;
  uint32_t failCount = 0;
  String detail;
  String target;
};

struct DiagHistoryEntry {
  bool used = false;
  uint32_t at = 0;
  String check;
  bool ok = false;
  String detail;
};

CheckResult diagChecks[3]; /* 0 gateway, 1 internet, 2 dns */
DiagHistoryEntry diagHistory[DIAG_HISTORY_MAX];
uint8_t diagHistHead = 0;
uint8_t diagHistCount = 0;
uint8_t diagStage = DST_IDLE;
uint8_t diagProbeIdx = 0;
uint8_t diagTargetsTried = 0;
uint32_t diagLastRequestAt = 0;
uint32_t diagLastDoneAt = 0;
uint32_t diagNextCycleAt = 0;
uint32_t diagCycleStartedAt = 0;
uint32_t diagDnsSentAt = 0;
uint16_t diagDnsTx = 0;
IPAddress diagDnsServer;
bool diagDnsSocketReady = false;

/* ---- non-blocking TCP probe (shared) ---- */
enum ProbeResult : uint8_t {
  PROBE_OK = 0,       /* TCP connection established (port open) */
  PROBE_REFUSED = 1,  /* host answered with RST (reachable, port closed) */
  PROBE_TIMEOUT = 2,  /* no answer within the deadline */
  PROBE_ERROR = 3     /* socket / route error */
};

struct TcpProbe {
  bool active = false;
  int fd = -1;
  uint32_t startedAt = 0;
  uint32_t limitMs = 0;
  uint8_t result = PROBE_TIMEOUT;
  int errCode = 0;
};

TcpProbe diagProbe;

/* ---- Wi-Fi scan ---- */
struct ApRecord {
  char ssid[33];
  int8_t rssi = 0;
  uint8_t channel = 0;
  bool secure = true;
};

ApRecord wifiScanResults[MAX_SCAN_RESULTS];
uint8_t wifiScanState = 0; /* 0 idle, 1 running, 2 done, 3 failed */
uint8_t wifiScanCount = 0;
int16_t wifiScanTotal = 0;
uint32_t wifiScanStartedAt = 0;
uint32_t wifiScanFinishedAt = 0;
uint32_t wifiScanLastStart = 0;

/* ---- local port check job ---- */
struct PortScanJob {
  uint8_t state = 0; /* 0 idle, 1 running, 2 done */
  String ip;
  IPAddress target;
  uint8_t portCount = 0;
  uint16_t ports[PORTSCAN_MAX_PORTS];
  uint8_t results[PORTSCAN_MAX_PORTS]; /* 0 pending, 1 open, 2 closed, 3 timeout, 4 error */
  uint16_t latency[PORTSCAN_MAX_PORTS];
  uint8_t idx = 0;
  uint32_t startedAt = 0;
  uint32_t finishedAt = 0;
  uint32_t lastStartAt = 0;
  String error;
  TcpProbe probe;
  bool probeStarted = false;
};

PortScanJob portScan;

/* ---- optional read-only router API client ---- */
enum RouterState : uint8_t {
  RTR_DISABLED = 0,
  RTR_WAITING_LINK = 1,
  RTR_IDLE = 2,
  RTR_OK = 3,
  RTR_HTTP_ERROR = 4,
  RTR_AUTH_REJECTED = 5,
  RTR_UNREACHABLE = 6,
  RTR_INVALID_CONFIG = 7
};

bool routerEnabled = false;
String routerUrl;
String routerUser;
String routerPass;
uint8_t routerState = RTR_DISABLED;
uint16_t routerHttpStatus = 0;
uint32_t routerLastAt = 0;
uint32_t routerLastOkAt = 0;
uint32_t routerNextAt = 0;
String routerBody;
String routerError;
bool routerBodyTruncated = false;
uint8_t routerPhase = 0; /* 0 idle, 1 connecting, 2 sending, 3 receiving */
int routerFd = -1;
uint32_t routerPhaseAt = 0;
uint32_t routerDeadline = 0;
String routerRx;
String routerTx;
size_t routerTxOff = 0;

/* ---- v2.3 shared diagnostics counters (the single place diagnostics read from) ---- */
struct DiagCounters {
  uint32_t httpRequests = 0;      /* every request that reached a route or 404 */
  uint32_t httpFailures = 0;      /* responses with status >= 400 */
  uint32_t httpNotFound = 0;
  uint32_t webStartedAt = 0;
  uint32_t i2cErrors = 0;         /* Wire-level failures (init + read) */
  uint32_t sensorReadFails = 0;   /* failed IMU sample reads */
  uint32_t sensorInitFails = 0;
  uint32_t sensorAlerts = 0;      /* physical WARN events raised */
  uint32_t staReconnects = 0;     /* station link losses */
  uint32_t staFailedAttempts = 0; /* failed station connect attempts */
  uint32_t eventWarn = 0;
  uint32_t eventError = 0;
  uint32_t eventOverwrites = 0;   /* ring buffer overwrote the oldest event */
  uint32_t nvsLoads = 0;          /* successful read-only NVS sessions */
  uint32_t nvsSaves = 0;          /* committed NVS write sessions */
  uint32_t nvsErrors = 0;         /* failed NVS open/put/commit */
  bool nvsLastOk = true;
  uint32_t nvsLastSaveAt = 0;
  bool nvsDirty = false;
};
DiagCounters sysc;

/* ---- v2.3 dual MPU6050 state ---- */
struct MpuSensor {
  uint8_t addr = 0;
  bool online = false;
  bool everOk = false;
  bool primed = false;      /* low-pass filter primed with the first sample */
  bool moved = false;
  bool vibrating = false;
  bool tilted = false;
  bool orientValid = false;
  uint8_t whoAmI = 0;
  uint8_t failStreak = 0;
  uint8_t orientation = 0;  /* 0 unknown, 1 flat up, 2 flat down, 3 +X down, 4 -X, 5 +Y, 6 -Y */
  uint32_t lastOkAt = 0;
  uint32_t lastInitAt = 0;
  uint32_t lastMoveAt = 0;
  uint32_t lastVibAt = 0;
  uint32_t lastOrientAt = 0;
  uint32_t lastEventAt = 0;
  uint32_t samples = 0;     /* successful 14-byte sample reads */
  uint32_t reads = 0;
  uint32_t readErrors = 0;
  uint32_t initErrors = 0;
  int16_t rawAx = 0, rawAy = 0, rawAz = 0, rawGx = 0, rawGy = 0, rawGz = 0, rawTemp = 0;
  float fAx = 0, fAy = 0, fAz = 0;   /* filtered acceleration, g */
  float fGx = 0, fGy = 0, fGz = 0;   /* filtered angular rate, deg/s */
  float accel = 0;                    /* filtered |a|, g */
  float gyro = 0;                     /* filtered |w|, deg/s */
  float tempC = 0;
  float tiltDeg = 0;
  float vibPeak = 0;                  /* g, last accepted high-pass spike */
};
MpuSensor mpu[MPU_COUNT];
static const char *MPU_LABEL[MPU_COUNT] = {"A", "B"};
static const char *MPU_SRC[MPU_COUNT] = {"mpu-a", "mpu-b"};
static const char *ORIENT_NAMES[7] = {"unknown", "flat up", "flat down", "+X down", "-X down", "+Y down", "-Y down"};

/* ---- v2.3 HW-201 IR state ---- */
struct IrSensor {
  bool detected = false;
  bool polarityKnown = false;
  uint8_t activeLevel = LOW;   /* the pin level that means "object detected" */
  int8_t polarityMode = -1;    /* -1 auto-detect at boot, 0 active-low, 1 active-high */
  uint8_t rawLevel = HIGH;
  uint8_t debounceCount = 0;
  uint32_t detections = 0;
  uint32_t clears = 0;
  uint32_t lastDetectAt = 0;
  uint32_t firstDetectAt = 0;
  uint32_t lastChangeAt = 0;
  uint32_t lastAlertAt = 0;
  uint32_t lastSampleAt = 0;
};
IrSensor ir;

/* ---- v2.3 configurable sensor thresholds ---- */
struct SensorConfig {
  float moveG = THR_MOVE_DEF;
  float vibG = THR_VIB_DEF;
  uint8_t tiltDeg = THR_TILT_DEF;
  uint16_t irCooldownSec = IR_COOLDOWN_DEF;
};
SensorConfig sensorCfg;

uint32_t sensorLastMpuPoll = 0;
uint32_t sensorLastIrPoll = 0;
bool wireReady = false;

/* ---- v2.3 on-demand diagnostic tests ---- */
enum TestId : uint8_t {
  T_CTRL = 0, T_MEM, T_WIFI_AP, T_WIFI_STA, T_HTTP, T_DNS, T_TCP,
  T_I2C, T_MPU_A, T_MPU_B, T_IR, T_EVENTS, T_CONFIG, T_COUNT
};

enum TestResult : uint8_t {
  TR_NOT_TESTED = 0, TR_PASS, TR_FAIL, TR_WARN, TR_UNKNOWN
};

struct TestEntry {
  uint8_t result = TR_NOT_TESTED;
  uint32_t at = 0;
  char detail[80] = "";
};
TestEntry sysTests[T_COUNT];
uint32_t sysTestsRunAt = 0;

static const char *TEST_KEYS[T_COUNT] = {
  "controller", "memory", "wifi_ap", "wifi_sta", "http", "dns", "tcp",
  "i2c", "mpu_a", "mpu_b", "ir", "events", "config"
};
static const char *TEST_NAMES[T_COUNT] = {
  "Controller", "Memory", "Wi-Fi AP", "Wi-Fi station", "HTTP / API", "DNS subsystem", "TCP decoys",
  "I2C bus", "MPU6050 A", "MPU6050 B", "HW-201 IR", "Event system", "Configuration storage"
};

const char DASHBOARD[] PROGMEM = R"HTML(<!doctype html>
<html lang="en" data-theme="dark" data-motion="full" data-water="subtle">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#1A1D46">
<meta name="color-scheme" content="dark light">
<title>SENTINEL | Overview</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='16' fill='%231A1D46'/%3E%3Cpath d='M32 10l16 6v12c0 10-6.6 17.6-16 20-9.4-2.4-16-10-16-20V16l16-6z' fill='none' stroke='%23D5B0B0' stroke-width='5' stroke-linejoin='round'/%3E%3Ccircle cx='32' cy='28' r='4' fill='%23F4F0EB'/%3E%3C/svg%3E">
<style>
:root{
  --cream:#F4F0EB; --rose:#D5B0B0; --indigo:#3B3B5E; --deep:#1A1D46;
  --f-body:"Segoe UI",system-ui,-apple-system,Roboto,"Helvetica Neue",Arial,sans-serif;
  --f-head:"Segoe UI Semibold","Segoe UI",system-ui,-apple-system,Roboto,"Helvetica Neue",Arial,sans-serif;
  --f-mono:ui-monospace,"Cascadia Mono","SF Mono",Consolas,"Liberation Mono",monospace;
  --text:#F4F0EB; --muted:#B9B5D4; --faint:#8F8BB0;
  --ok:#9FD3C0; --warn:#E7C08A; --err:#E79099; --info:#E3C9C9; --on-err:#2B0D13;
  --line:rgba(213,176,176,.16); --line-strong:rgba(213,176,176,.38);
  --glass-2:rgba(59,59,94,.35); --glass-3:rgba(59,59,94,.62);
  --card-bg:linear-gradient(160deg,rgba(59,59,94,.50),rgba(26,29,70,.55));
  --card-shadow:0 18px 40px -24px rgba(4,6,24,.8);
  --shadow:0 24px 60px -24px rgba(6,8,26,.8);
  --pal-bg:#20234F; --code-bg:rgba(20,23,58,.65);
  --topbar-bg:rgba(26,29,70,.74);
  --dock-bg:rgba(26,29,70,.86);
  --dock-shadow:0 22px 50px -18px rgba(4,6,24,.85);
  --pill-bg:linear-gradient(135deg,#D5B0B0,#F4F0EB); --dock-on-ink:#1A1D46;
  --h1-a:#F4F0EB; --h1-b:#D5B0B0;
  --rose-ink:#D5B0B0; --icon-accent:#D5B0B0;
  --chart-a:#D5B0B0; --chart-b:#3B3B5E;
  --spot:rgba(213,176,176,.10);
  --filter-on-bg:linear-gradient(135deg,#E2C4C4,#D5B0B0); --filter-on-ink:#1A1D46; --filter-on-b:rgba(26,29,70,.16);
  --focus:#E6C6C6;
  --bg-layers:radial-gradient(900px 520px at 88% -12%,rgba(213,176,176,.17),transparent 62%),radial-gradient(820px 560px at -12% 18%,rgba(59,59,94,.6),transparent 62%),linear-gradient(180deg,#1A1D46 0%,#171A42 55%,#121435 100%);
  color-scheme:dark;
}
html[data-theme="light"]{
  --text:#1A1D46; --muted:#55547A; --faint:#7C7A99;
  --ok:#2E7D6B; --warn:#96621C; --err:#B04A57; --info:#7A5060; --on-err:#FFFFFF;
  --line:rgba(59,59,94,.13); --line-strong:rgba(59,59,94,.32);
  --glass-2:rgba(59,59,94,.05); --glass-3:rgba(59,59,94,.10);
  --card-bg:rgba(255,255,255,.62);
  --card-shadow:0 16px 34px -24px rgba(26,29,70,.38);
  --shadow:0 22px 48px -22px rgba(26,29,70,.35);
  --pal-bg:#FBF8F4; --code-bg:rgba(59,59,94,.06);
  --topbar-bg:rgba(244,240,235,.84);
  --dock-bg:rgba(252,250,247,.9);
  --dock-shadow:0 20px 44px -20px rgba(26,29,70,.4);
  --pill-bg:linear-gradient(135deg,#1A1D46,#3B3B5E); --dock-on-ink:#F4F0EB;
  --h1-a:#1A1D46; --h1-b:#96697B;
  --rose-ink:#8A5A6C; --icon-accent:#3B3B5E;
  --chart-a:#3B3B5E; --chart-b:#D5B0B0;
  --spot:rgba(59,59,94,.05);
  --filter-on-bg:#1A1D46; --filter-on-ink:#F4F0EB; --filter-on-b:rgba(244,240,235,.24);
  --focus:#3B3B5E;
  --bg-layers:radial-gradient(900px 520px at 88% -12%,rgba(213,176,176,.5),transparent 62%),radial-gradient(820px 560px at -12% 18%,rgba(59,59,94,.10),transparent 62%),linear-gradient(180deg,#F4F0EB 0%,#F1EBE7 55%,#ECE4E0 100%);
  color-scheme:light;
}
*{box-sizing:border-box;scrollbar-width:thin;scrollbar-color:var(--line-strong) transparent}
::-webkit-scrollbar{width:9px;height:9px}
::-webkit-scrollbar-thumb{background:var(--line-strong);border-radius:9px;border:2px solid transparent;background-clip:content-box}
::-webkit-scrollbar-track{background:transparent}
html,body{max-width:100%}
body{margin:0;min-height:100vh;font-family:var(--f-body);font-size:14px;line-height:1.5;color:var(--text);background:var(--bg-layers);background-attachment:fixed;overflow-x:hidden;-webkit-font-smoothing:antialiased}
body::before{content:"";position:fixed;inset:-20%;z-index:0;pointer-events:none;background:radial-gradient(380px 300px at 20% 30%,rgba(213,176,176,.12),transparent 70%),radial-gradient(420px 340px at 80% 70%,rgba(59,59,94,.35),transparent 70%);animation:drift 22s ease-in-out infinite alternate}
html[data-theme="light"] body::before{background:radial-gradient(380px 300px at 20% 30%,rgba(213,176,176,.35),transparent 70%),radial-gradient(420px 340px at 80% 70%,rgba(59,59,94,.08),transparent 70%)}
body::after{content:"";position:fixed;inset:0;z-index:1;pointer-events:none;background:radial-gradient(520px circle at var(--px,50%) var(--py,30%),var(--spot),transparent 65%)}
::selection{background:var(--rose);color:#1A1D46}
button{font-family:inherit}
a{color:inherit}
[hidden]{display:none !important}
.ic{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
.mono{font-family:var(--f-mono);font-size:12.5px}
@keyframes drift{from{transform:translate3d(-2%,-1%,0) scale(1)}to{transform:translate3d(2%,2%,0) scale(1.06)}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
@keyframes fade{from{opacity:0}to{opacity:1}}
@keyframes toastIn{from{opacity:0;transform:translateY(-8px) scale(.98)}to{opacity:1;transform:none}}
@keyframes toastOut{to{opacity:0;transform:translateX(16px)}}
@keyframes pulseDot{0%,100%{opacity:1}50%{opacity:.35}}
.water-canvas{position:fixed;inset:0;z-index:1;width:100%;height:100%;pointer-events:none;display:block}
html[data-water="off"] .water-canvas{display:none}
html[data-motion="reduce"] .water-canvas{display:none}
html[data-motion="reduce"] *,html[data-motion="reduce"] *::before,html[data-motion="reduce"] *::after{animation:none !important;transition:none !important}
/* topbar */
.topbar{position:sticky;top:0;z-index:30;display:flex;align-items:center;justify-content:space-between;gap:14px;padding:12px 22px;background:var(--topbar-bg);border-bottom:1px solid var(--line);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px)}
.brand{display:inline-flex;align-items:center;gap:10px;border:0;background:none;color:inherit;cursor:pointer;padding:0}
.brand-mark{width:34px;height:34px;border-radius:11px;display:flex;align-items:center;justify-content:center;font:800 17px var(--f-head);color:#1A1D46;background:linear-gradient(135deg,#F4F0EB,#D5B0B0);box-shadow:0 8px 22px -8px rgba(213,176,176,.7)}
.brand-name{font:700 15px var(--f-head);letter-spacing:.02em}
.brand-tag{font:700 10px var(--f-mono);letter-spacing:.14em;color:var(--rose-ink);border:1px solid var(--line-strong);border-radius:999px;padding:3px 8px}
.top-right{display:flex;align-items:center;gap:10px}
.clock{display:flex;flex-direction:column;align-items:flex-end;line-height:1.15;margin-right:4px}
#clockTime{font:700 13px var(--f-mono);font-variant-numeric:tabular-nums}
#clockDate{font-size:11px;color:var(--muted)}
.search{display:inline-flex;align-items:center;gap:8px;border:1px solid var(--line);background:var(--glass-2);color:var(--muted);border-radius:12px;padding:8px 10px 8px 12px;font:13px var(--f-body);cursor:pointer;transition:border-color .2s,background .2s}
.search:hover{border-color:var(--line-strong);background:var(--glass-3)}
.search kbd{margin-left:4px}
.status-pill{display:inline-flex;align-items:center;gap:9px;border:1px solid var(--line);background:var(--glass-2);padding:8px 14px;border-radius:999px;color:var(--text);font:600 13px var(--f-body);cursor:pointer;transition:border-color .2s,background .2s;white-space:nowrap}
.status-pill:hover{border-color:var(--line-strong)}
.status-pill[data-state="ok"]{border-color:rgba(120,200,170,.35)}
.status-pill[data-state="bad"]{border-color:rgba(231,144,153,.45)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--faint);flex:none}
.dot.ok{background:var(--ok);box-shadow:0 0 0 4px rgba(159,211,192,.16)}
.dot.bad{background:var(--err);box-shadow:0 0 0 4px rgba(231,144,153,.16)}
.dot.checking{background:var(--warn);box-shadow:0 0 0 4px rgba(231,192,138,.16);animation:pulseDot 1.4s ease-in-out infinite}
.round-btn{width:36px;height:36px;border-radius:50%;border:1px solid var(--line);background:var(--glass-2);color:var(--muted);display:flex;align-items:center;justify-content:center;cursor:pointer;transition:border-color .2s,color .2s,transform .2s}
.round-btn:hover{color:var(--text);border-color:var(--line-strong);transform:rotate(12deg)}
kbd{font-family:var(--f-mono);font-size:11px;background:var(--glass-2);border:1px solid var(--line);border-radius:6px;padding:1px 6px;color:var(--muted)}
/* layout */
.wrap{position:relative;z-index:2;max-width:1180px;margin:0 auto;padding:22px 20px 150px}
.view{display:none}
.view.active{display:block;animation:rise .35s ease both}
.hero{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:16px}
.eyebrow{display:inline-flex;align-items:center;gap:8px;margin:0;font:700 11px var(--f-body);letter-spacing:.16em;text-transform:uppercase;color:var(--rose-ink)}
.eyebrow .ic{width:13px;height:13px}
h1{font:800 clamp(28px,4vw,42px)/1.08 var(--f-head);letter-spacing:-.025em;margin:10px 0 0}
h1 em{font-style:normal;background:linear-gradient(90deg,var(--h1-a),var(--h1-b));-webkit-background-clip:text;background-clip:text;color:transparent;-webkit-text-fill-color:transparent}
.hero-actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.stamp{font-size:12px;color:var(--faint);white-space:nowrap}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
.chip{display:inline-flex;align-items:center;gap:7px;padding:6px 12px;border-radius:999px;border:1px solid var(--line);background:var(--glass-2);font-size:12.5px;color:var(--muted)}
.chip .ic{width:14px;height:14px;color:var(--rose-ink)}
/* buttons, tags, cards */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;border-radius:12px;padding:9px 14px;font:600 13px/1 var(--f-body);border:1px solid var(--line);background:var(--glass-2);color:var(--text);cursor:pointer;text-decoration:none;transition:border-color .2s,background .2s,transform .15s,filter .2s;white-space:nowrap}
.btn:hover{border-color:var(--line-strong);background:var(--glass-3)}
.btn:active{transform:translateY(1px)}
.btn:focus-visible,.dock-btn:focus-visible,.round-btn:focus-visible,.status-pill:focus-visible,.search:focus-visible,.filter:focus-visible,.jump:focus-visible,.ti-head:focus-visible,.brand:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.btn.primary{background:linear-gradient(135deg,#E2C4C4,#D5B0B0);color:#1A1D46;border-color:transparent;box-shadow:0 10px 24px -12px rgba(213,176,176,.55)}
.btn.primary:hover{filter:brightness(1.06);background:linear-gradient(135deg,#E2C4C4,#D5B0B0)}
.btn.ghost{background:transparent}
.btn.danger{color:var(--err);border-color:rgba(231,144,153,.4);background:rgba(231,144,153,.08)}
.btn.danger:hover{background:rgba(231,144,153,.16);border-color:rgba(231,144,153,.55)}
.btn.danger.armed{background:var(--err);color:var(--on-err);border-color:transparent}
.btn.tiny{padding:5px 10px;font-size:12px;border-radius:9px;gap:6px}
.btn.tiny .ic{width:14px;height:14px}
.btn[disabled]{opacity:.55;cursor:not-allowed}
.btn.busy .ic{animation:spin 1s linear infinite}
.tag{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;font:700 10.5px/1.4 var(--f-body);letter-spacing:.06em;text-transform:uppercase;border:1px solid var(--line);color:var(--muted);background:var(--glass-2);white-space:nowrap}
.tag.ok{color:var(--ok);border-color:rgba(120,200,170,.35);background:rgba(120,200,170,.10)}
.tag.warn{color:var(--warn);border-color:rgba(231,192,138,.38);background:rgba(231,192,138,.10)}
.tag.bad,.tag.high{color:var(--err);border-color:rgba(231,144,153,.4);background:rgba(231,144,153,.10)}
.tag.info{color:var(--info);border-color:rgba(213,176,176,.35);background:rgba(213,176,176,.10)}
.tag.src{text-transform:none;letter-spacing:.02em;background:transparent;color:var(--faint);border-color:var(--line);font-family:var(--f-mono);font-size:10px;font-weight:600}
.card{background:var(--card-bg);border:1px solid var(--line);border-radius:18px;box-shadow:var(--card-shadow);position:relative;transition:border-color .25s}
.card:hover{border-color:var(--line-strong)}
.stat-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin-bottom:14px}
.stat{padding:16px 18px;position:relative;overflow:hidden}
.stat::after{content:"";position:absolute;left:18px;right:18px;top:0;height:2px;border-radius:0 0 4px 4px;background:linear-gradient(90deg,var(--chart-a),var(--chart-b));opacity:.8}
.sc-top{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:12px}
.sc-ico{width:34px;height:34px;border-radius:11px;display:flex;align-items:center;justify-content:center;background:rgba(213,176,176,.12);color:var(--icon-accent)}
.sc-label{font-size:12.5px;color:var(--muted);letter-spacing:.02em}
.sc-value{font:800 30px/1.1 var(--f-head);letter-spacing:-.02em;margin:6px 0 4px;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.sc-sub{font-size:12px;color:var(--faint)}
.stat[data-tone="warn"] .sc-value{color:var(--warn)}
.stat[data-tone="bad"] .sc-value{color:var(--err)}
.stat[data-tone="ok"] .sc-value{color:var(--ok)}
.panel-grid{display:grid;grid-template-columns:1.12fr .88fr;gap:14px;margin-bottom:14px}
.panel{padding:18px 20px;margin-bottom:14px}
.panel-grid>.panel{margin-bottom:0}
.panel-top{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;margin-bottom:14px}
.panel-top h2{margin:0;font:700 15px var(--f-head);letter-spacing:-.01em}
.panel-top p{margin:3px 0 0;font-size:12.5px;color:var(--muted)}
.note-line{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:12px 0 0;font-size:12.5px;color:var(--muted);line-height:1.5}
.note-line .ic{width:14px;height:14px;color:var(--faint)}
.kv{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.25fr);margin:0}
.kv dt,.kv dd{margin:0;padding:8px 0;border-bottom:1px solid var(--line);font-size:13px;min-width:0}
.kv dt{color:var(--muted)}
.kv dd{text-align:right;font-weight:600;overflow-wrap:anywhere}
.kv dt:last-of-type,.kv dd:last-of-type{border-bottom:0}
.jump-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}
.jump{display:flex;align-items:center;gap:12px;text-align:left;border:1px solid var(--line);background:var(--glass-2);border-radius:14px;padding:12px 14px;color:inherit;cursor:pointer;transition:border-color .2s,transform .15s,background .2s}
.jump:hover{border-color:var(--line-strong);background:var(--glass-3);transform:translateY(-1px)}
.j-ico{width:34px;height:34px;border-radius:11px;flex:none;display:flex;align-items:center;justify-content:center;background:rgba(213,176,176,.12);color:var(--icon-accent)}
.jump b{display:block;font:600 13.5px var(--f-body)}
.jump small{display:block;color:var(--muted);font-size:11.5px;line-height:1.4;margin-top:2px}
.ic-arrow{margin-left:auto;color:var(--faint)}
/* states */
.spinner{width:14px;height:14px;border-radius:50%;border:2px solid var(--line-strong);border-top-color:var(--rose);animation:spin 1s linear infinite;flex:none}
.inline-state{display:flex;align-items:center;gap:10px;border:1px solid var(--line);background:var(--glass-2);border-radius:14px;padding:12px 14px;color:var(--muted);font-size:13px;margin-bottom:14px;line-height:1.5}
.inline-state.err{border-color:rgba(231,144,153,.4);background:rgba(231,144,153,.08);color:var(--text)}
.inline-state.err>.ic{color:var(--err)}
.inline-state .btn{margin-left:auto}
.empty-box{border:1px dashed var(--line-strong);border-radius:14px;padding:22px;text-align:center;color:var(--muted);font-size:13px;background:var(--glass-2)}
.empty-box b{display:block;color:var(--text);margin-bottom:4px;font-size:14px}
.empty-box .btn{margin-top:10px}
/* events */
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
.search-field{flex:1;min-width:210px;display:flex;align-items:center;gap:8px;border:1px solid var(--line);background:var(--glass-2);border-radius:12px;padding:0 12px;height:40px;color:var(--muted);transition:border-color .2s}
.search-field:focus-within{border-color:var(--line-strong)}
.search-field input{flex:1;min-width:0;background:none;border:0;outline:none;color:var(--text);font:13.5px var(--f-body);height:100%}
.filters{display:flex;gap:6px;flex-wrap:wrap}
.filter{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);background:var(--glass-2);color:var(--muted);border-radius:999px;padding:7px 12px;font:600 12.5px var(--f-body);cursor:pointer;transition:border-color .2s,background .2s,color .2s}
.filter:hover{border-color:var(--line-strong)}
.filter b{font:700 11px var(--f-mono);background:var(--glass-3);padding:1px 6px;border-radius:999px;color:var(--text)}
.filter.active{background:var(--filter-on-bg);color:var(--filter-on-ink);border-color:transparent}
.filter.active b{background:var(--filter-on-b);color:inherit}
.timeline{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:8px}
.timeline-item{border:1px solid var(--line);background:var(--card-bg);border-radius:14px;overflow:hidden;transition:border-color .2s}
.timeline-item:hover,.timeline-item.open{border-color:var(--line-strong)}
.ti-head{display:flex;align-items:center;gap:12px;width:100%;background:none;border:0;color:inherit;font:inherit;text-align:left;padding:12px 14px;cursor:pointer}
.ti-dot{width:10px;height:10px;border-radius:50%;flex:none;box-shadow:0 0 0 4px rgba(213,176,176,.12)}
.timeline-item.sev-info .ti-dot{background:#D5B0B0}
.timeline-item.sev-warn .ti-dot{background:#E7C08A}
.timeline-item.sev-high .ti-dot{background:#E79099}
.ti-main{flex:1;min-width:0;display:flex;flex-direction:column;gap:2px}
.ti-title{font:600 13.5px var(--f-body);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ti-sub{font-size:12px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ti-chev{color:var(--faint);transition:transform .2s}
.timeline-item.open .ti-chev{transform:rotate(180deg)}
.ti-body{padding:0 14px 14px 36px;border-top:1px dashed var(--line)}
.ti-result{font-family:var(--f-mono);font-size:12.5px;line-height:1.55;white-space:pre-wrap;word-break:break-word;background:var(--code-bg);border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin:12px 0 10px;color:var(--text)}
.ti-actions{display:flex;gap:8px;flex-wrap:wrap}
/* chart */
.chart{margin-top:4px}
.bars{display:flex;align-items:flex-end;gap:5px;height:120px;padding:6px 2px 0}
.bar{flex:1;height:100%;display:flex;align-items:flex-end;border-radius:6px;background:var(--glass-2);overflow:hidden}
.bar i{display:block;width:100%;height:4%;border-radius:6px 6px 0 0;background:var(--chart-b);opacity:.4;transition:height .35s ease}
.bar.has i{background:linear-gradient(180deg,var(--chart-a),var(--chart-b));opacity:1}
.chart-axis{display:flex;justify-content:space-between;color:var(--faint);font-size:11px;margin-top:6px;font-family:var(--f-mono)}
.stack-bar{display:flex;height:8px;border-radius:999px;overflow:hidden;background:var(--glass-2);margin-top:14px;gap:2px}
.stack-bar i{display:block;height:100%}
.seg-info{background:#D5B0B0}.seg-warn{background:#E7C08A}.seg-high{background:#E79099}
.legend{display:flex;gap:14px;flex-wrap:wrap;margin-top:10px;font-size:12px;color:var(--muted)}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend i{width:9px;height:9px;border-radius:3px;display:inline-block}
.legend b{color:var(--text);font-weight:700}
/* dns / devices / decoys / network / wifi / system */
.dom-row{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(60px,1.4fr) auto;align-items:center;gap:12px;padding:9px 0;border-bottom:1px solid var(--line)}
.dom-row:last-child{border-bottom:0}
.dom-name{font-family:var(--f-mono);font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dom-bar{height:7px;border-radius:999px;background:var(--glass-2);overflow:hidden}
.dom-bar i{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,var(--chart-b),var(--chart-a));min-width:4px}
.dom-count{font:700 12.5px var(--f-mono);color:var(--muted)}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:14px;background:var(--glass-2)}
.tbl{width:100%;border-collapse:collapse;font-size:13px;min-width:540px}
.tbl th{font:700 10.5px var(--f-body);letter-spacing:.08em;text-transform:uppercase;color:var(--faint);text-align:left;padding:10px 14px;border-bottom:1px solid var(--line);white-space:nowrap}
.tbl td{padding:11px 14px;border-bottom:1px solid var(--line);vertical-align:middle}
.tbl tr:last-child td{border-bottom:0}
.tbl td b{font-family:var(--f-mono);font-weight:600;font-size:12.5px}
.tbl small{display:block;color:var(--faint);font-size:11px;margin-top:1px}
.decoy-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}
.decoy{padding:16px 18px;display:flex;flex-direction:column;gap:12px;border:1px solid var(--line);background:var(--card-bg);border-radius:18px;box-shadow:var(--card-shadow);transition:border-color .25s}
.decoy.on{border-color:rgba(120,200,170,.3)}
.decoy-top{display:flex;align-items:flex-start;justify-content:space-between;gap:10px}
.decoy-top h3{margin:0;font:700 15px var(--f-head)}
.decoy-top p{margin:3px 0 0;font-family:var(--f-mono);font-size:12px;color:var(--muted)}
.decoy-stats{display:flex;gap:22px}
.decoy-stats span{display:block;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--faint)}
.decoy-stats b{font:700 20px var(--f-head);font-variant-numeric:tabular-nums}
.decoy .btn{width:100%;margin-top:auto}
.ap-row{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:4px 12px;padding:12px 14px;border:1px solid var(--line);border-radius:14px;background:var(--glass-2);margin-bottom:8px}
.ap-row b{font-size:13.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ap-meta{grid-column:1/-1;display:flex;align-items:center;gap:10px;color:var(--muted);font-size:12px;flex-wrap:wrap}
.sig{flex:1;min-width:80px;max-width:170px;height:5px;border-radius:999px;background:var(--glass-3);overflow:hidden}
.sig i{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,var(--chart-b),var(--chart-a))}
.formgrid{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px}
.field label{display:block;font:600 12px var(--f-body);color:var(--muted);margin-bottom:6px;letter-spacing:.02em}
.field input{width:100%;border:1px solid var(--line);background:var(--glass-2);color:var(--text);border-radius:12px;padding:11px 13px;font:14px var(--f-body);outline:none;transition:border-color .2s,background .2s}
.field input:focus{border-color:var(--line-strong);background:var(--glass-3)}
.field input::placeholder{color:var(--faint)}
.field small{display:block;margin-top:6px;color:var(--faint);font-size:11.5px}
.field-note{font-size:12.5px;color:var(--muted);margin:12px 0 0;line-height:1.55}
.field-note.ok{color:var(--ok)}
.field-note.err{color:var(--err)}
.pass-wrap{position:relative;display:flex;align-items:center}
.pass-wrap input{padding-right:46px}
.icon-btn{position:absolute;right:6px;top:50%;transform:translateY(-50%);padding:7px;border-radius:9px;background:transparent;border:0;color:var(--muted);cursor:pointer;display:flex}
.icon-btn:hover,.icon-btn.on{color:var(--text)}
.notes{margin:0;padding-left:18px;color:var(--muted);font-size:13px;line-height:1.65;display:flex;flex-direction:column;gap:6px}
.ctrl-grid{display:flex;flex-direction:column;gap:12px}
.ctrl-row{display:flex;gap:10px;flex-wrap:wrap}
.seg{display:inline-flex;padding:3px;gap:3px;border-radius:12px;border:1px solid var(--line);background:var(--glass-2)}
.seg label{position:relative;cursor:pointer}
.seg input{position:absolute;opacity:0;inset:0;margin:0;cursor:pointer}
.seg span{display:inline-flex;padding:7px 14px;border-radius:9px;font:600 12.5px var(--f-body);color:var(--muted);transition:background .2s,color .2s}
.seg label.on span{background:var(--filter-on-bg);color:var(--filter-on-ink)}
.set-row{display:flex;align-items:center;justify-content:space-between;gap:14px;padding-top:12px;border-top:1px solid var(--line)}
.set-row b{display:block;font:600 13px var(--f-body)}
.set-row small{display:block;color:var(--muted);font-size:12px;margin-top:2px}
.switch-row{display:inline-flex;align-items:center;cursor:pointer;flex:none}
.switch-row input{position:absolute;opacity:0;width:0;height:0}
.switch{position:relative;width:42px;height:24px;border-radius:999px;background:var(--glass-3);border:1px solid var(--line-strong);flex:none;transition:background .2s}
.switch::after{content:"";position:absolute;top:2px;left:2px;width:18px;height:18px;border-radius:50%;background:var(--faint);transition:transform .2s,background .2s}
.switch-row input:checked+.switch{background:var(--rose)}
.switch-row input:checked+.switch::after{transform:translateX(18px);background:#1A1D46}
html[data-theme="light"] .switch-row input:checked+.switch{background:#3B3B5E}
html[data-theme="light"] .switch-row input:checked+.switch::after{background:#F4F0EB}
.switch-row input:focus-visible+.switch{outline:2px solid var(--focus);outline-offset:2px}
.foot{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;color:var(--faint);font-size:12px;padding:22px 4px 0;border-top:1px solid var(--line);margin-top:26px}
/* dock */
.dock{position:fixed;left:50%;bottom:18px;transform:translateX(-50%);z-index:25;display:flex;flex-direction:column;align-items:center;gap:8px;pointer-events:none;max-width:calc(100vw - 16px)}
.dock-label{pointer-events:none;font:600 11.5px var(--f-body);letter-spacing:.06em;text-transform:uppercase;color:var(--muted);background:var(--dock-bg);border:1px solid var(--line);padding:4px 12px;border-radius:999px;backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px)}
.dock-inner{pointer-events:auto;position:relative;padding:7px;border-radius:999px;background:var(--dock-bg);border:1px solid var(--line-strong);box-shadow:var(--dock-shadow);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px)}
.dock-track{position:relative;display:flex;align-items:center;gap:4px}
.dock-pill{position:absolute;left:0;top:0;height:100%;width:44px;border-radius:999px;background:var(--pill-bg);opacity:0;transition:transform .32s cubic-bezier(.22,1,.36,1),width .32s cubic-bezier(.22,1,.36,1),opacity .2s;pointer-events:none}
.dock-btn{position:relative;z-index:1;width:44px;height:44px;border-radius:50%;border:0;background:transparent;color:var(--muted);display:flex;align-items:center;justify-content:center;cursor:pointer;transition:color .2s,transform .15s}
.dock-btn:hover{color:var(--text);transform:translateY(-2px)}
.dock-btn.active{color:var(--dock-on-ink)}
.dock-btn .ic{width:20px;height:20px}
.dock-btn .count{position:absolute;top:1px;right:-1px;min-width:16px;height:16px;padding:0 4px;border-radius:999px;background:#D5B0B0;color:#1A1D46;font:700 10px/16px var(--f-mono);text-align:center;box-shadow:0 0 0 2px var(--dock-bg)}
.dock-btn .count.bad{background:var(--err);color:var(--on-err)}
/* toasts, overlays */
.toasts{position:fixed;top:74px;right:20px;z-index:60;display:flex;flex-direction:column;gap:10px;width:min(360px,calc(100vw - 32px));pointer-events:none}
.toast-item{pointer-events:auto;display:flex;align-items:flex-start;gap:10px;padding:12px 12px 12px 14px;border-radius:14px;background:var(--pal-bg);border:1px solid var(--line-strong);box-shadow:var(--shadow);animation:toastIn .28s cubic-bezier(.22,1,.36,1) both}
.toast-item.out{animation:toastOut .22s ease both}
.toast-ico{width:30px;height:30px;border-radius:10px;flex:none;display:flex;align-items:center;justify-content:center;background:rgba(213,176,176,.14);color:var(--rose-ink)}
.toast-item.success .toast-ico{background:rgba(120,200,170,.14);color:var(--ok)}
.toast-item.error .toast-ico{background:rgba(231,144,153,.16);color:var(--err)}
.toast-item.warn .toast-ico{background:rgba(231,192,138,.16);color:var(--warn)}
.toast-copy{flex:1;min-width:0;display:flex;flex-direction:column;gap:1px;font-size:12.5px;color:var(--muted);overflow-wrap:anywhere}
.toast-copy b{color:var(--text);font:600 13px var(--f-body)}
.toast-x{background:none;border:0;color:var(--faint);cursor:pointer;padding:4px;border-radius:8px;display:flex}
.toast-x:hover{color:var(--text);background:var(--glass-2)}
.overlay{position:fixed;inset:0;z-index:70;background:rgba(10,12,34,.55);backdrop-filter:blur(4px);-webkit-backdrop-filter:blur(4px);display:flex;align-items:flex-start;justify-content:center;padding:12vh 16px 16px;animation:fade .15s ease both}
.palette{width:100%;max-width:580px;background:var(--pal-bg);border:1px solid var(--line-strong);border-radius:18px;box-shadow:var(--shadow);overflow:hidden;display:flex;flex-direction:column;max-height:70vh}
.palette-top{display:flex;align-items:center;gap:10px;padding:14px 16px;border-bottom:1px solid var(--line);color:var(--muted)}
.palette-top input{flex:1;min-width:0;background:none;border:0;outline:none;color:var(--text);font:15px var(--f-body)}
.palette-top input::placeholder{color:var(--faint)}
.palette-list{overflow-y:auto;padding:8px;display:flex;flex-direction:column;gap:2px}
.palette-group{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--faint);padding:10px 10px 4px;font-weight:700}
.palette-item{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:12px;border:1px solid transparent;background:none;color:inherit;cursor:pointer;text-align:left;width:100%}
.palette-item.sel{background:var(--glass-3);border-color:var(--line-strong)}
.pi-ico{width:32px;height:32px;border-radius:10px;flex:none;display:flex;align-items:center;justify-content:center;background:rgba(213,176,176,.14);color:var(--icon-accent)}
.pi-main{flex:1;min-width:0;display:flex;flex-direction:column}
.pi-main b{font-size:13.5px;font-weight:600}
.pi-main small{color:var(--muted);font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.palette-empty{padding:22px;text-align:center;color:var(--muted);font-size:13px}
.palette-foot{display:flex;gap:14px;padding:10px 16px;border-top:1px solid var(--line);color:var(--muted);font-size:11.5px;flex-wrap:wrap}
.modal-bg{position:fixed;inset:0;z-index:80;background:rgba(10,12,34,.6);backdrop-filter:blur(5px);-webkit-backdrop-filter:blur(5px);display:flex;align-items:center;justify-content:center;padding:16px;animation:fade .15s ease both}
.modal{width:100%;max-width:410px;background:var(--pal-bg);border:1px solid var(--line-strong);border-radius:20px;box-shadow:var(--shadow);padding:22px}
.modal-head{display:flex;gap:12px;align-items:flex-start;margin-bottom:16px}
.modal-ico{width:38px;height:38px;border-radius:12px;flex:none;display:flex;align-items:center;justify-content:center;background:rgba(213,176,176,.14);color:var(--icon-accent)}
.modal-head h2{margin:0;font:700 17px var(--f-head)}
.modal-head p{margin:4px 0 0;font-size:12.5px;color:var(--muted);line-height:1.5}
.modal .field{margin-bottom:12px}
.modal-actions{display:flex;justify-content:flex-end;gap:10px;margin-top:16px}
.noscript{position:relative;z-index:5;margin:40px auto;max-width:520px;text-align:center;padding:22px;border:1px solid var(--line-strong);border-radius:16px;background:var(--pal-bg)}
@media (max-width:1020px){.stat-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.panel-grid{grid-template-columns:1fr}.decoy-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:900px){.search span,.search kbd{display:none}.search{padding:9px}}
@media (max-width:720px){
  .clock{display:none}.brand-tag{display:none}.topbar{padding:10px 14px;gap:8px}
  .wrap{padding:18px 14px 140px}
  .stat-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.stat{padding:14px}
  .sc-value{font-size:24px}.sc-top{margin-bottom:8px}
  .panel{padding:15px 16px}
  .decoy-grid{grid-template-columns:1fr}.formgrid{grid-template-columns:1fr}
  .dock{bottom:12px}.dock-inner{padding:6px}.dock-track{gap:2px}.dock-btn{width:40px;height:40px}.dock-btn .ic{width:18px;height:18px}
  .dock-label{display:none}
  .toasts{top:64px;right:12px}
  .ti-body{padding-left:14px}
  .hero{align-items:flex-start}
}
@media (max-width:400px){.status-pill{padding:8px 11px}.brand-name{font-size:14px}}
/* ---- v2.2 additions: topology, checks, DNS recent, port check, router panel ---- */
.inline-state.warn{border-color:rgba(231,192,138,.4);background:rgba(231,192,138,.08);color:var(--text)}
.inline-state.warn>.ic{color:var(--warn)}
.inline-state b{color:var(--text)}
.scope-banner{margin-bottom:14px}
.stamp.is-stale{color:var(--warn)}
.kv-sub{display:inline-block;margin-left:6px;color:var(--faint);font-size:11.5px;font-weight:500}
.topo{display:flex;align-items:stretch;gap:0;margin:2px 0 4px}
.topo .empty-box{flex:1}
.topo-node{flex:1 1 0;min-width:0;display:flex;flex-direction:column;gap:5px;padding:12px 12px 11px;border:1px solid var(--line);border-radius:14px;background:var(--glass-2);position:relative}
.topo-node b{font:700 13px var(--f-head);letter-spacing:-.01em}
.tn-ico{width:30px;height:30px;border-radius:10px;display:flex;align-items:center;justify-content:center;background:rgba(213,176,176,.12);color:var(--icon-accent)}
.tn-val{font-family:var(--f-mono);font-size:12px;overflow-wrap:anywhere}
.tn-sub{font-size:11.5px;color:var(--muted);line-height:1.4;overflow-wrap:anywhere}
.topo-node .tag{align-self:flex-start;margin-top:auto}
.topo-node[data-tone="ok"]{border-color:rgba(120,200,170,.35)}
.topo-node[data-tone="bad"]{border-color:rgba(231,144,153,.45)}
.topo-node[data-tone="warn"]{border-color:rgba(231,192,138,.4)}
.topo-link{flex:0 0 46px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;color:var(--faint);font-size:10px;text-align:center;line-height:1.2;padding:0 2px}
.topo-link .ic{width:16px;height:16px}
.topo-link.on{color:var(--ok)}
.topo-link.off{color:var(--err)}
.checks{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.checks .empty-box{grid-column:1/-1}
.chk{border:1px solid var(--line);border-radius:14px;background:var(--glass-2);padding:14px;display:flex;flex-direction:column;gap:8px;min-width:0}
.chk[data-tone="ok"]{border-color:rgba(120,200,170,.35)}
.chk[data-tone="bad"]{border-color:rgba(231,144,153,.45)}
.chk[data-tone="warn"]{border-color:rgba(231,192,138,.4)}
.chk-head{display:flex;align-items:center;gap:8px}
.chk-ico{width:28px;height:28px;border-radius:9px;display:flex;align-items:center;justify-content:center;background:rgba(213,176,176,.12);color:var(--icon-accent);flex:none}
.chk-title{font:700 13px var(--f-head);flex:1;min-width:0}
.chk-val{font-size:12.5px;color:var(--text);line-height:1.5;overflow-wrap:anywhere;min-height:38px}
.chk-meta{display:flex;flex-wrap:wrap;gap:4px 12px;font-size:11.5px;color:var(--muted)}
.chk-meta b{color:var(--text);font-weight:600}
.spark{display:flex;align-items:flex-end;gap:4px;height:84px;padding:6px 2px 0}
.spark i{flex:1;min-width:4px;border-radius:5px 5px 0 0;background:linear-gradient(180deg,var(--chart-a),var(--chart-b));opacity:.85;display:block}
.spark-cap{display:flex;justify-content:space-between;font:11px var(--f-mono);color:var(--faint);margin-top:4px}
.formgrid3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.field select{width:100%;border:1px solid var(--line);background:var(--glass-2);color:var(--text);border-radius:12px;padding:11px 13px;font:14px var(--f-body);outline:none}
.field select:focus{border-color:var(--line-strong)}
.field select option{background:var(--pal-bg);color:var(--text)}
.tool-line{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}
.tool-line .field{flex:1 1 170px;min-width:0}
.tool-line .btn{height:42px}
.recent-list{display:flex;flex-direction:column;gap:6px}
.recent-row{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:4px 12px;align-items:center;padding:9px 12px;border:1px solid var(--line);border-radius:12px;background:var(--glass-2);font-size:12.5px}
.recent-row .rr-when{color:var(--faint);font:11.5px var(--f-mono);white-space:nowrap}
.recent-row .rr-dom{font-family:var(--f-mono);overflow-wrap:anywhere;min-width:0}
.recent-row .rr-src{grid-column:1/-1;color:var(--muted);font-size:11.5px;overflow-wrap:anywhere}
.code-box{font-family:var(--f-mono);font-size:12px;line-height:1.5;white-space:pre-wrap;word-break:break-word;background:var(--code-bg);border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin:10px 0 0;color:var(--text);max-height:180px;overflow:auto}
.method-tags{display:flex;gap:4px;flex-wrap:wrap}
.tbl td .btn.tiny{margin:0}
.tbl.wide{min-width:860px}
.decoy-stats{flex-wrap:wrap;gap:10px 22px}
.decoy-stats .decoy-last{font-size:13px;font-family:var(--f-mono);font-weight:600;white-space:nowrap}
@media (max-width:1020px){.checks{grid-template-columns:1fr}.topo{flex-direction:column}.topo-node{flex:1 1 auto}.topo-link{flex:0 0 26px;flex-direction:row;height:26px;gap:8px}}
@media (max-width:720px){.formgrid3{grid-template-columns:1fr}.tool-line .btn{width:100%}.spark{height:64px}.panel-grid>.panel>.panel-grid{grid-template-columns:1fr}}
/* ---- v2.3 additions: physical security + system diagnostics ---- */
.sensor-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.sensor-grid .empty-box{grid-column:1/-1}
.sensor-card{border:1px solid var(--line);border-radius:14px;background:var(--glass-2);padding:14px;display:flex;flex-direction:column;gap:10px;min-width:0}
.sensor-card[data-tone="ok"]{border-color:rgba(120,200,170,.35)}
.sensor-card[data-tone="warn"]{border-color:rgba(231,192,138,.42)}
.sensor-card[data-tone="bad"]{border-color:rgba(231,144,153,.45)}
.sensor-head{display:flex;align-items:center;gap:8px}
.sensor-title{font:700 13px var(--f-head);flex:1;min-width:0}
.sensor-sub{font:11px var(--f-mono);color:var(--faint);overflow-wrap:anywhere}
.sensor-rows{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px 10px}
.sr{display:flex;flex-direction:column;gap:1px;min-width:0}
.sr span{font-size:10.5px;letter-spacing:.08em;text-transform:uppercase;color:var(--faint);font-weight:700}
.sr b{font:600 13px var(--f-mono);overflow-wrap:anywhere}
.sensor-flags{display:flex;flex-wrap:wrap;gap:5px;min-height:22px}
.health-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.health-grid .empty-box{grid-column:1/-1}
.health-cell{border:1px solid var(--line);border-radius:13px;background:var(--glass-2);padding:11px 12px;display:flex;flex-direction:column;gap:5px;min-width:0}
.health-cell[data-tone="ok"]{border-color:rgba(120,200,170,.35)}
.health-cell[data-tone="warn"]{border-color:rgba(231,192,138,.4)}
.health-cell[data-tone="bad"]{border-color:rgba(231,144,153,.45)}
.health-cell em{font-style:normal;font-size:10.5px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint);font-weight:700}
.health-cell b{font:700 13px var(--f-head)}
.health-cell[data-tone="ok"] b{color:var(--ok)}
.health-cell[data-tone="warn"] b{color:var(--warn)}
.health-cell[data-tone="bad"] b{color:var(--err)}
.test-list{display:flex;flex-direction:column;gap:6px}
.test-row{display:grid;grid-template-columns:auto minmax(0,1fr) auto minmax(0,1.5fr);gap:4px 12px;align-items:start;padding:10px 12px;border:1px solid var(--line);border-radius:12px;background:var(--glass-2);min-width:0}
.test-row[data-tone="ok"]{border-color:rgba(120,200,170,.32)}
.test-row[data-tone="warn"]{border-color:rgba(231,192,138,.4)}
.test-row[data-tone="bad"]{border-color:rgba(231,144,153,.45)}
.test-ico{width:28px;height:28px;border-radius:9px;display:flex;align-items:center;justify-content:center;background:rgba(213,176,176,.12);color:var(--icon-accent);flex:none}
.test-ico .ic{width:15px;height:15px}
.test-name{font:700 13px var(--f-head);padding-top:4px;min-width:0;overflow-wrap:anywhere}
.test-when{font:11.5px var(--f-mono);color:var(--faint);padding-top:4px;white-space:nowrap}
.test-detail{font-size:12.5px;color:var(--text);line-height:1.5;padding-top:3px;min-width:0;overflow-wrap:anywhere}
.formgrid4{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
@media (max-width:1020px){.sensor-grid{grid-template-columns:1fr}.health-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.formgrid4{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:720px){.health-grid{grid-template-columns:1fr}.formgrid4{grid-template-columns:1fr}.test-row{grid-template-columns:auto minmax(0,1fr) auto}.test-detail,.test-when{grid-column:2/4}.test-when{padding-top:0}}
@media (max-width:480px){.dock-inner{padding:5px}.dock-track{gap:1px}.dock-btn{width:31px;height:31px}.dock-btn .ic{width:15px;height:15px}.dock-btn .count{top:-2px;right:-3px}}
</style>
</head>
<body data-state="loading">
<noscript><div class="noscript"><b>SENTINEL needs JavaScript</b><br>Enable JavaScript in your browser to view live device telemetry.</div></noscript>
<svg width="0" height="0" style="position:absolute" aria-hidden="true" focusable="false"><defs>
<symbol id="i-grid" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/></symbol>
<symbol id="i-pulse" viewBox="0 0 24 24"><path d="M3 12h4l2-6 4 12 2-6h6"/></symbol>
<symbol id="i-globe" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.8 2.6 4.2 5.6 4.2 9s-1.4 6.4-4.2 9c-2.8-2.6-4.2-5.6-4.2-9S9.2 5.6 12 3z"/></symbol>
<symbol id="i-cpu" viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="2"/><rect x="10" y="10" width="4" height="4"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/></symbol>
<symbol id="i-device" viewBox="0 0 24 24"><rect x="3" y="4" width="14" height="10" rx="2"/><path d="M7 20h7M10.5 14v6"/><rect x="17.5" y="10" width="4" height="10" rx="1.4"/></symbol>
<symbol id="i-layers" viewBox="0 0 24 24"><path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/><path d="M3 17l9 5 9-5"/></symbol>
<symbol id="i-wifi" viewBox="0 0 24 24"><path d="M2.5 9a15 15 0 0 1 19 0M5.5 12.5a10 10 0 0 1 13 0M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1" fill="currentColor" stroke="none"/></symbol>
<symbol id="i-sliders" viewBox="0 0 24 24"><path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/></symbol>
<symbol id="i-shield" viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 4.6-3.2 8-8 9-4.8-1-8-4.4-8-9V6l8-3z"/><path d="M9 12l2 2 5-4"/></symbol>
<symbol id="i-search" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/></symbol>
<symbol id="i-refresh" viewBox="0 0 24 24"><path d="M20 12a8 8 0 1 1-2.3-5.6M20 4v5h-5"/></symbol>
<symbol id="i-theme" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8"/><path d="M12 4a8 8 0 0 1 0 16V4z" fill="currentColor" stroke="none"/></symbol>
<symbol id="i-download" viewBox="0 0 24 24"><path d="M12 4v11M7 10l5 5 5-5M4 20h16"/></symbol>
<symbol id="i-trash" viewBox="0 0 24 24"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6"/></symbol>
<symbol id="i-power" viewBox="0 0 24 24"><path d="M12 3v9M6.3 7.5a8 8 0 1 0 11.4 0"/></symbol>
<symbol id="i-x" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></symbol>
<symbol id="i-check" viewBox="0 0 24 24"><path d="M4 12.5l5 5L20 6.5"/></symbol>
<symbol id="i-alert" viewBox="0 0 24 24"><path d="M12 4l9 16H3L12 4z"/><path d="M12 10v4M12 17.2v.3"/></symbol>
<symbol id="i-info" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 7.8v.3"/></symbol>
<symbol id="i-chev" viewBox="0 0 24 24"><path d="M6 9l6 6 6-6"/></symbol>
<symbol id="i-copy" viewBox="0 0 24 24"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></symbol>
<symbol id="i-drop" viewBox="0 0 24 24"><path d="M12 3c3.5 4.6 6 8 6 11a6 6 0 0 1-12 0c0-3 2.5-6.4 6-11z"/></symbol>
<symbol id="i-clock" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></symbol>
<symbol id="i-lock" viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></symbol>
<symbol id="i-radar" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.2" fill="currentColor" stroke="none"/><path d="M12 12l6.4-6.4"/></symbol>
<symbol id="i-eye" viewBox="0 0 24 24"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></symbol>
<symbol id="i-arrow" viewBox="0 0 24 24"><path d="M5 12h14M13 6l6 6-6 6"/></symbol>
<symbol id="i-spark" viewBox="0 0 24 24"><path d="M12 3l1.9 5.6L19.5 10l-5.6 1.9L12 17.5l-1.9-5.6L4.5 10l5.6-1.4L12 3z"/></symbol>
<symbol id="i-route" viewBox="0 0 24 24"><circle cx="6" cy="19" r="2"/><circle cx="18" cy="5" r="2"/><path d="M8 19h6a3.5 3.5 0 0 0 0-7h-4a3.5 3.5 0 0 1 0-7h6"/></symbol>
<symbol id="i-play" viewBox="0 0 24 24"><path d="M7 4.5v15l12-7.5-12-7.5z"/></symbol>
<symbol id="i-topo" viewBox="0 0 24 24"><rect x="9" y="3" width="6" height="5" rx="1.5"/><rect x="2" y="16" width="6" height="5" rx="1.5"/><rect x="16" y="16" width="6" height="5" rx="1.5"/><path d="M12 8v4M5 16v-2h14v2"/></symbol>
<symbol id="i-router" viewBox="0 0 24 24"><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h2M12 16.5h5"/><path d="M12 13V9"/><path d="M8.5 6a5 5 0 0 1 7 0"/></symbol>
<symbol id="i-motion" viewBox="0 0 24 24"><circle cx="12" cy="4.5" r="2"/><path d="M12 7v6M8.5 10.5L12 8l3.5 2.5M9 21l3-8 3 8"/></symbol>
<symbol id="i-activity" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="4"/><path d="M6 12h3l2-4.2 2 8.4 2-4.2h3"/></symbol>
</defs></svg>
<header class="topbar">
  <button class="brand" id="brandHome" type="button" aria-label="SENTINEL overview">
    <span class="brand-mark" aria-hidden="true">S</span>
    <span class="brand-name">SENTINEL</span>
    <span class="brand-tag">ORBIT</span>
  </button>
  <div class="top-right">
    <div class="clock" aria-hidden="true"><time id="clockTime">--:--:--</time><span id="clockDate">local time</span></div>
    <button class="search" id="searchButton" type="button" title="Command palette (Ctrl K)" aria-label="Open command palette">
      <svg class="ic" aria-hidden="true"><use href="#i-search"/></svg><span>Search or jump</span><kbd>Ctrl K</kbd>
    </button>
    <button class="status-pill" id="deviceStatus" type="button" data-state="checking" title="Device status. Click to refresh.">
      <span class="dot checking" id="statusDot"></span><b id="statusText">Connecting...</b>
    </button>
    <button class="round-btn" id="themeToggle" type="button" aria-label="Switch theme" title="Toggle light / dark theme">
      <svg class="ic" aria-hidden="true"><use href="#i-theme"/></svg>
    </button>
  </div>
</header>

<main class="wrap">
  <div class="inline-state err" id="errorBanner" role="alert" hidden></div>

  <!-- ============ OVERVIEW ============ -->
  <section class="view active" id="overviewView" aria-label="Overview">
    <div class="hero">
      <div>
        <p class="eyebrow"><span class="dot ok"></span>Live device snapshot</p>
        <h1>Network <em>overview</em></h1>
      </div>
      <div class="hero-actions">
        <span class="stamp" id="overviewUpdated">Waiting for device...</span>
        <button class="btn" type="button" data-refresh id="overviewRefresh"><svg class="ic" aria-hidden="true"><use href="#i-refresh"/></svg><span>Refresh</span></button>
      </div>
    </div>
    <div class="chips">
      <span class="chip"><svg class="ic" aria-hidden="true"><use href="#i-wifi"/></svg><span id="chipMode">Mode --</span></span>
      <span class="chip"><svg class="ic" aria-hidden="true"><use href="#i-layers"/></svg><span id="chipServices">Decoys --</span></span>
      <span class="chip"><svg class="ic" aria-hidden="true"><use href="#i-cpu"/></svg><span id="chipHeap">Heap --</span></span>
    </div>
    <div class="stat-grid">
      <article class="card stat" id="ovConnectionsCard">
        <div class="sc-top"><span class="tag src">GET /api/status</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-layers"/></svg></span></div>
        <div class="sc-label">Honeypot connections</div>
        <div class="sc-value" id="ovConnections">--</div>
        <div class="sc-sub" id="ovConnectionsSub">Total connections seen by decoy listeners</div>
      </article>
      <article class="card stat">
        <div class="sc-top"><span class="tag src">GET /api/status</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-globe"/></svg></span></div>
        <div class="sc-label">DNS queries</div>
        <div class="sc-value" id="ovDns">--</div>
        <div class="sc-sub" id="ovDnsSub">Sinkholed -- - allowed --</div>
      </article>
      <article class="card stat" id="ovAlertsCard" data-tone="ok">
        <div class="sc-top"><span class="tag src">GET /api/status</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-alert"/></svg></span></div>
        <div class="sc-label">Security alerts</div>
        <div class="sc-value" id="ovAlerts">--</div>
        <div class="sc-sub" id="ovAlertsSub">WARN and HIGH events recorded</div>
      </article>
      <article class="card stat">
        <div class="sc-top"><span class="tag src">GET /api/status</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-device"/></svg></span></div>
        <div class="sc-label">Active devices</div>
        <div class="sc-value" id="ovDevices">--</div>
        <div class="sc-sub" id="ovDevicesSub">Seen in the last 30 minutes</div>
      </article>
      <article class="card stat">
        <div class="sc-top"><span class="tag src">GET /api/status</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-cpu"/></svg></span></div>
        <div class="sc-label">Free heap</div>
        <div class="sc-value" id="ovHeap">--</div>
        <div class="sc-sub" id="ovHeapSub">Free internal RAM</div>
      </article>
      <article class="card stat">
        <div class="sc-top"><span class="tag src">GET /api/status</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-clock"/></svg></span></div>
        <div class="sc-label">Uptime</div>
        <div class="sc-value" id="ovUptime">--</div>
        <div class="sc-sub" id="ovUptimeSub">Since last boot</div>
      </article>
    </div>
    <article class="panel card" id="ovTopoCard">
      <div class="panel-top">
        <div><h2>Network topology</h2><p>What SENTINEL can observe from its own station link. Link states come from real status and check results.</p></div>
        <span class="tag" id="topoTag">--</span>
      </div>
      <div class="topo" id="topoBox"><div class="empty-box"><b>Waiting for device</b>The topology is drawn after the first refresh.</div></div>
      <p class="note-line"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg>No router credentials are used and no router settings are changed. A router-wide client list is not available without an authorised ISP API.</p>
    </article>
    <div class="panel-grid">
      <article class="panel card">
        <div class="panel-top">
          <div><h2>Router &amp; internet status</h2><p>Active checks from /api/diagnostics: gateway, internet and DNS are tested separately.</p></div>
          <span class="tag" id="reachTag">--</span>
        </div>
        <dl class="kv" id="reachInfo"></dl>
      </article>
      <article class="panel card">
        <div class="panel-top">
          <div><h2>Link &amp; device</h2><p>Reported by /api/status and /api/diagnostics.</p></div>
          <span class="tag" id="linkTag">--</span>
        </div>
        <dl class="kv" id="linkInfo"></dl>
      </article>
    </div>
    <div class="panel-grid">
      <article class="panel card">
        <div class="panel-top">
          <div><h2>Event pulse</h2><p>Events recorded per minute over the last 15 minutes, computed from event ages returned by /api/events.</p></div>
          <span class="tag" id="pulseSummary">--</span>
        </div>
        <div class="chart">
          <div class="bars" id="pulseChart"></div>
          <div class="chart-axis"><span>-15 min</span><span>-7 min</span><span>now</span></div>
        </div>
        <div class="stack-bar" id="sevBar"></div>
        <div class="legend" id="sevLegend"></div>
      </article>
      <article class="panel card">
        <div class="panel-top"><div><h2>Jump to</h2><p>Every workspace reads the device's own JSON API - nothing here is invented.</p></div></div>
        <div class="jump-grid">
        <button class="jump" type="button" data-goto="eventsView"><span class="j-ico"><svg class="ic" aria-hidden="true"><use href="#i-pulse"/></svg></span><span><b>Live events</b><small>Search, filter, expand and export the event ring buffer</small></span><svg class="ic ic-arrow" aria-hidden="true"><use href="#i-arrow"/></svg></button>
        <button class="jump" type="button" data-goto="dnsView"><span class="j-ico"><svg class="ic" aria-hidden="true"><use href="#i-globe"/></svg></span><span><b>DNS intelligence</b><small>Queries seen, sinkhole replies and top domains</small></span><svg class="ic ic-arrow" aria-hidden="true"><use href="#i-arrow"/></svg></button>
        <button class="jump" type="button" data-goto="devicesView"><span class="j-ico"><svg class="ic" aria-hidden="true"><use href="#i-device"/></svg></span><span><b>Observed devices</b><small>Local ARP, decoy, DNS and AP observations - not the router client list</small></span><svg class="ic ic-arrow" aria-hidden="true"><use href="#i-arrow"/></svg></button>
        <button class="jump" type="button" data-goto="decoysView"><span class="j-ico"><svg class="ic" aria-hidden="true"><use href="#i-layers"/></svg></span><span><b>Decoy services</b><small>Enable or disable the listening honeypot ports</small></span><svg class="ic ic-arrow" aria-hidden="true"><use href="#i-arrow"/></svg></button>
        <button class="jump" type="button" data-goto="networkView"><span class="j-ico"><svg class="ic" aria-hidden="true"><use href="#i-wifi"/></svg></span><span><b>Link diagnostics</b><small>Connectivity checks, port check, RSSI, router API and Wi-Fi scan</small></span><svg class="ic ic-arrow" aria-hidden="true"><use href="#i-arrow"/></svg></button>
        <button class="jump" type="button" data-goto="wifiView"><span class="j-ico"><svg class="ic" aria-hidden="true"><use href="#i-sliders"/></svg></span><span><b>Wi-Fi configuration</b><small>Join an existing network in station mode</small></span><svg class="ic ic-arrow" aria-hidden="true"><use href="#i-arrow"/></svg></button>
        <button class="jump" type="button" data-goto="systemView"><span class="j-ico"><svg class="ic" aria-hidden="true"><use href="#i-shield"/></svg></span><span><b>System &amp; controls</b><small>Firmware details, interface settings, clear and reboot</small></span><svg class="ic ic-arrow" aria-hidden="true"><use href="#i-arrow"/></svg></button>
        </div>
      </article>
    </div>
  </section>

  <!-- ============ EVENTS ============ -->
  <section class="view" id="eventsView" aria-label="Live events">
    <div class="hero">
      <div>
        <p class="eyebrow"><svg class="ic" aria-hidden="true"><use href="#i-pulse"/></svg>Ring buffer - newest first</p>
        <h1>Event <em>timeline</em></h1>
      </div>
      <div class="hero-actions">
        <span class="stamp" id="eventsUpdated">Waiting for device...</span>
        <span class="tag" id="eventsCount">0 of 60 stored</span>
        <button class="btn" type="button" id="exportEvents"><svg class="ic" aria-hidden="true"><use href="#i-download"/></svg><span>Export JSON</span></button>
        <button class="btn" type="button" data-refresh id="eventsRefresh"><svg class="ic" aria-hidden="true"><use href="#i-refresh"/></svg><span>Refresh</span></button>
      </div>
    </div>
    <div class="toolbar">
      <label class="search-field" aria-label="Search events">
        <svg class="ic" aria-hidden="true"><use href="#i-search"/></svg>
        <input id="eventSearch" type="search" placeholder="Search type, source or detail..." autocomplete="off" spellcheck="false">
      </label>
      <div class="filters" id="eventFilters" role="group" aria-label="Filter events by severity">
        <button class="filter active" type="button" data-filter="all" aria-pressed="true">All <b id="cntAll">0</b></button>
        <button class="filter" type="button" data-filter="INFO" aria-pressed="false">Info <b id="cntInfo">0</b></button>
        <button class="filter" type="button" data-filter="WARN" aria-pressed="false">Warn <b id="cntWarn">0</b></button>
        <button class="filter" type="button" data-filter="HIGH" aria-pressed="false">High <b id="cntHigh">0</b></button>
      </div>
    </div>
    <div class="inline-state" id="eventsState" hidden></div>
    <ol class="timeline" id="eventsList"></ol>
    <p class="note-line"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg>Events are kept in a 60-entry ring buffer on the device and reset when it reboots. Tap an event to expand its full detail.</p>
  </section>

  <!-- ============ DNS ============ -->
  <section class="view" id="dnsView" aria-label="DNS intelligence">
    <div class="hero">
      <div>
        <p class="eyebrow"><svg class="ic" aria-hidden="true"><use href="#i-globe"/></svg>Port 53 listener</p>
        <h1>DNS <em>intelligence</em></h1>
      </div>
      <div class="hero-actions">
        <span class="stamp" id="dnsUpdated">Waiting for device...</span>
        <button class="btn" type="button" data-refresh id="dnsRefresh"><svg class="ic" aria-hidden="true"><use href="#i-refresh"/></svg><span>Refresh</span></button>
      </div>
    </div>
    <div class="stat-grid">
      <article class="card stat">
        <div class="sc-top"><span class="tag src">GET /api/dns</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-shield"/></svg></span></div>
        <div class="sc-label" id="dnsListenerLabel">DNS listener</div>
        <div class="sc-value" id="dnsListener" style="font-size:24px">--</div>
        <div class="sc-sub" id="dnsListenerSub">Waiting for device</div>
      </article>
      <article class="card stat">
        <div class="sc-top"><span class="tag src">GET /api/dns</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-globe"/></svg></span></div>
        <div class="sc-label">Total queries</div>
        <div class="sc-value" id="dnsTotal">--</div>
        <div class="sc-sub">Valid DNS requests received</div>
      </article>
      <article class="card stat">
        <div class="sc-top"><span class="tag src">GET /api/dns</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-pulse"/></svg></span></div>
        <div class="sc-label">Query rate</div>
        <div class="sc-value" id="dnsRate">--</div>
        <div class="sc-sub" id="dnsRateSub">Queries per minute</div>
      </article>
      <article class="card stat">
        <div class="sc-top"><span class="tag src">GET /api/dns</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-route"/></svg></span></div>
        <div class="sc-label">Allowed / answered</div>
        <div class="sc-value" id="dnsAllowed">--</div>
        <div class="sc-sub" id="dnsAllowedSub">Upstream replies relayed</div>
      </article>
      <article class="card stat">
        <div class="sc-top"><span class="tag src">GET /api/dns</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-alert"/></svg></span></div>
        <div class="sc-label" id="dnsBlockedLabel">Sinkholed queries</div>
        <div class="sc-value" id="dnsBlocked">--</div>
        <div class="sc-sub" id="dnsBlockedSub">NXDOMAIN replies sent</div>
      </article>
      <article class="card stat">
        <div class="sc-top"><span class="tag src">GET /api/dns</span><span class="sc-ico"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg></span></div>
        <div class="sc-label">Malformed packets</div>
        <div class="sc-value" id="dnsMalformed">--</div>
        <div class="sc-sub" id="dnsMalformedSub">Could not be parsed as DNS</div>
      </article>
    </div>
    <div class="panel-grid">
      <article class="panel card">
        <div class="panel-top">
          <div><h2>Top observed domains</h2><p>Every domain sent to the SENTINEL DNS listener, counted on the device.</p></div>
          <span class="tag" id="dnsDomainsTag">waiting</span>
        </div>
        <div id="dnsDomains"><div class="empty-box"><b>Waiting for device</b>The domain table fills in after the first refresh.</div></div>
        <p class="note-line"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg>The listener is disabled by default (safe router-monitor mode). Nothing is answered or forwarded until an administrator explicitly enables it in the settings panel.</p>
      </article>
      <article class="panel card">
        <div class="panel-top">
          <div><h2>Listener settings</h2><p>POST /api/dns/config - persisted in Preferences on the device.</p></div>
          <span class="tag src">admin</span>
        </div>
        <form id="dnsForm" autocomplete="off" novalidate>
          <div class="set-row" style="border-top:0;padding-top:0">
            <div><b>DNS listener enabled</b><small>Off by default. Listens on UDP/53 of the SENTINEL address only.</small></div>
            <label class="switch-row" aria-label="DNS listener enabled"><input type="checkbox" id="dnsEnabledInput"><span class="switch"></span></label>
          </div>
          <div class="set-row">
            <div><b>Mode</b><small>Sinkhole answers NXDOMAIN. Forward relays to an upstream server with timeouts and SERVFAIL on failure.</small></div>
            <div class="seg" role="radiogroup" aria-label="DNS mode">
              <label><input type="radio" name="dnsmode" value="sinkhole"><span>Sinkhole</span></label>
              <label><input type="radio" name="dnsmode" value="forward"><span>Forward</span></label>
            </div>
          </div>
          <div class="field" style="margin-top:12px">
            <label for="dnsUpstream">Upstream DNS server (forward mode)</label>
            <input id="dnsUpstream" type="text" maxlength="15" placeholder="IPv4, empty = use DHCP DNS" autocomplete="off" spellcheck="false" inputmode="decimal">
            <small>Optional IPv4 address. When empty the device uses the DNS server learned from DHCP.</small>
          </div>
          <div class="actions">
            <button class="btn primary" id="saveDnsBtn" type="submit"><svg class="ic" aria-hidden="true"><use href="#i-check"/></svg><span>Save DNS settings</span></button>
          </div>
          <p class="field-note" id="dnsFormMsg">Changing DNS settings requires the administrator login.</p>
        </form>
        <dl class="kv" id="dnsInfo" style="margin-top:6px"></dl>
      </article>
    </div>
    <article class="panel card">
      <div class="panel-top">
        <div><h2>Recent DNS queries</h2><p>Last 8 queries that reached the listener, newest first, with device uptime and age.</p></div>
        <span class="tag" id="dnsRecentTag">0 recent</span>
      </div>
      <div class="recent-list" id="dnsRecent"><div class="empty-box"><b>No DNS queries yet</b>Queries sent to the SENTINEL DNS listener appear here.</div></div>
    </article>
  </section>

  <!-- ============ DEVICES ============ -->
  <section class="view" id="devicesView" aria-label="Observed devices">
    <div class="hero">
      <div>
        <p class="eyebrow"><svg class="ic" aria-hidden="true"><use href="#i-device"/></svg>Local observations - not the router client list</p>
        <h1>Observed <em>devices</em></h1>
      </div>
      <div class="hero-actions">
        <span class="stamp" id="devicesUpdated">Waiting for device...</span>
        <span class="tag" id="devicesCount">0 observed</span>
        <button class="btn" type="button" data-refresh id="devicesRefresh"><svg class="ic" aria-hidden="true"><use href="#i-refresh"/></svg><span>Refresh</span></button>
      </div>
    </div>
    <div class="inline-state warn scope-banner" id="devicesScope">
      <svg class="ic" aria-hidden="true"><use href="#i-alert"/></svg>
      <span><b>Local observations only - this is not the router's client list.</b> <span id="devicesNote">SENTINEL lists devices it genuinely observed through its own ARP table, decoy listeners, DNS listener and setup AP. Router client-list integration is unavailable.</span></span>
    </div>
    <article class="panel card">
      <div class="panel-top"><div><h2>Observed device table</h2><p>IP, MAC (only when genuinely obtained), observation methods, DNS and decoy counts, first and last seen. Sorted by most recent activity.</p></div><span class="tag src">GET /api/devices</span></div>
      <div id="devicesList"><div class="empty-box"><b>Waiting for device</b>The observed device list fills in after the first refresh.</div></div>
      <p class="note-line"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg><span id="devicesRules">Records: max 16 - active = seen within 5 minutes - idle records expire after 30 minutes. Methods: ARP = ESP32 ARP table, DNS = query to the SENTINEL listener, DECOY = decoy port hit, AP = client joined the SENTINEL setup AP.</span></p>
    </article>
  </section>

  <!-- ============ DECOYS ============ -->
  <section class="view" id="decoysView" aria-label="Decoy services">
    <div class="hero">
      <div>
        <p class="eyebrow"><svg class="ic" aria-hidden="true"><use href="#i-layers"/></svg>Honeypot listeners</p>
        <h1>Decoy <em>services</em></h1>
      </div>
      <div class="hero-actions">
        <span class="stamp" id="decoysUpdated">Waiting for device...</span>
        <span class="tag" id="decoysSummary">waiting</span>
        <button class="btn" type="button" data-refresh id="decoysRefresh"><svg class="ic" aria-hidden="true"><use href="#i-refresh"/></svg><span>Refresh</span></button>
      </div>
    </div>
    <div class="decoy-grid" id="decoysList"><div class="empty-box"><b>Waiting for device</b>Decoy services are listed after the first refresh.</div></div>
    <p class="note-line"><svg class="ic" aria-hidden="true"><use href="#i-lock"/></svg><span>Toggling calls POST /api/services and requires the administrator login. Decoys record connection metadata only - no passwords or payloads are stored. Each card shows the hit count and how long ago the last connection was seen.</span> <span class="tag" id="adminState">Admin locked</span></p>
  </section>

  <!-- ============ NETWORK ============ -->
  <section class="view" id="networkView" aria-label="Router link diagnostics">
    <div class="hero">
      <div>
        <p class="eyebrow"><svg class="ic" aria-hidden="true"><use href="#i-wifi"/></svg>Station + AP - bounded, rate-limited checks</p>
        <h1>Router link <em>diagnostics</em></h1>
      </div>
      <div class="hero-actions">
        <span class="stamp" id="networkUpdated">Waiting for device...</span>
        <button class="btn" type="button" data-refresh id="networkRefresh"><svg class="ic" aria-hidden="true"><use href="#i-refresh"/></svg><span>Refresh</span></button>
      </div>
    </div>
    <div class="panel-grid">
      <article class="panel card">
        <div class="panel-top"><div><h2>Link details</h2><p>Reported by /api/diagnostics and /api/status.</p></div><span class="tag" id="diagTag">--</span></div>
        <dl class="kv" id="diagList"></dl>
      </article>
      <article class="panel card">
        <div class="panel-top">
          <div><h2>Nearby Wi-Fi networks</h2><p>Background scan from the ESP32 radio (bounded, rate-limited).</p></div>
          <span class="tag" id="wifiScanTag">no scan yet</span>
        </div>
        <button class="btn primary" type="button" id="scanWifiBtn"><svg class="ic" aria-hidden="true"><use href="#i-radar"/></svg><span>Scan nearby Wi-Fi</span></button>
        <div id="wifiScan" style="margin-top:12px"><div class="empty-box"><b>No scan yet</b>The scan runs only when you press the button.</div></div>
        <p class="note-line"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg>POST /api/wifi/scan starts one scan; this page polls the result until it finishes. One scan at a time, rate-limited on the device.</p>
      </article>
    </div>

    <article class="panel card">
      <div class="panel-top">
        <div><h2>Connectivity checks</h2><p>Router gateway, internet and DNS are tested separately with short timeouts. Each check runs independently.</p></div>
        <span class="tag" id="checksTag">--</span>
      </div>
      <div class="checks" id="checksBox"><div class="empty-box"><b>Waiting for device</b>Check results appear after the first refresh.</div></div>
      <div class="actions">
        <button class="btn primary" type="button" id="runChecksBtn"><svg class="ic" aria-hidden="true"><use href="#i-play"/></svg><span>Run checks now</span></button>
        <span class="stamp" id="checksMeta"></span>
      </div>
      <p class="field-note" id="checksMsg">Checks run automatically every 30 seconds while the station link is up. Manual runs are limited to one every 5 seconds.</p>
    </article>

    <div class="panel-grid">
      <article class="panel card">
        <div class="panel-top"><div><h2>Router link signal</h2><p>RSSI samples taken every 15 seconds while connected to the router.</p></div><span class="tag" id="rssiTag">--</span></div>
        <div id="rssiBox"><div class="empty-box"><b>No samples yet</b>RSSI history appears once the station link is up.</div></div>
      </article>
      <article class="panel card">
        <div class="panel-top"><div><h2>Local port check</h2><p>Bounded TCP connect probes to a device on the local subnet.</p></div><span class="tag" id="portScanTag">idle</span></div>
        <form id="portForm" autocomplete="off" novalidate>
          <div class="tool-line">
            <div class="field">
              <label for="portIp">Target IPv4</label>
              <input id="portIp" type="text" maxlength="15" placeholder="192.168.1.x" autocomplete="off" spellcheck="false" inputmode="decimal">
            </div>
            <div class="field">
              <label for="portPorts">Ports (max 5)</label>
              <input id="portPorts" type="text" maxlength="40" value="80,443" placeholder="80,443,8080" autocomplete="off" spellcheck="false" inputmode="numeric">
            </div>
            <button class="btn primary" id="portScanBtn" type="submit"><svg class="ic" aria-hidden="true"><use href="#i-radar"/></svg><span>Check ports</span></button>
          </div>
          <p class="field-note" id="portScanMsg">Administrator login required. Only devices on the SENTINEL station subnet or setup AP subnet can be checked; one check per 3 seconds.</p>
        </form>
        <div id="portScanRes" style="margin-top:12px"><div class="empty-box"><b>No port check yet</b>Enter a local IPv4 address and up to 5 TCP ports.</div></div>
      </article>
    </div>

    <article class="panel card">
      <div class="panel-top">
        <div><h2>Optional read-only router API</h2><p>One HTTP GET to an operator-supplied URL, disabled by default.</p></div>
        <span class="tag" id="routerTag">--</span>
      </div>
      <div class="inline-state"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg><span id="routerNote">Router client-list integration is not implemented for the DBC HGU-V210-4AC. SENTINEL never guesses or brute-forces router credentials and never changes WAN, VLAN, GPON or voice settings.</span></div>
      <div class="panel-grid" style="margin-bottom:0">
        <div>
          <dl class="kv" id="routerInfo"></dl>
          <pre class="code-box" id="routerBody" hidden></pre>
        </div>
        <form id="routerForm" autocomplete="off" novalidate>
          <div class="set-row" style="border-top:0;padding-top:0">
            <div><b>Enable read-only fetch</b><small>Off by default. Polls at most once per minute when healthy.</small></div>
            <label class="switch-row" aria-label="Enable read-only router API"><input type="checkbox" id="routerEnabled"><span class="switch"></span></label>
          </div>
          <div class="field" style="margin-top:12px">
            <label for="routerUrl">Router API URL (http:// only)</label>
            <input id="routerUrl" type="text" maxlength="160" placeholder="http://192.168.1.1/status" autocomplete="off" spellcheck="false">
            <small>IPv4 host, optional port, path up to 80 characters. HTTPS is not supported on this device.</small>
          </div>
          <div class="formgrid">
            <div class="field">
              <label for="routerUser">Username (optional)</label>
              <input id="routerUser" type="text" maxlength="64" autocomplete="off" spellcheck="false">
            </div>
            <div class="field">
              <label for="routerPass">Password (optional)</label>
              <input id="routerPass" type="password" maxlength="128" autocomplete="new-password" placeholder="Leave blank to keep saved">
            </div>
          </div>
          <div class="actions">
            <button class="btn primary" id="saveRouterBtn" type="submit"><svg class="ic" aria-hidden="true"><use href="#i-check"/></svg><span>Save router API settings</span></button>
          </div>
          <p class="field-note" id="routerMsg">Requires the administrator login. The saved password is never sent back to the browser.</p>
        </form>
      </div>
    </article>

    <article class="panel card">
      <div class="panel-top"><div><h2>Diagnostic history</h2><p>Failures and recoveries from the connectivity checks, newest first (max 12).</p></div><span class="tag" id="diagHistTag">0 entries</span></div>
      <div class="recent-list" id="diagHist"><div class="empty-box"><b>No failures recorded</b>History entries are added when a check fails or recovers.</div></div>
    </article>
    <p class="note-line"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg>Router mode reports what SENTINEL can actually observe from its own link. It is not a router-wide packet sniffer and does not claim router-wide visibility.</p>
  </section>

  <!-- ============ WIFI ============ -->
  <section class="view" id="wifiView" aria-label="Wi-Fi configuration">
    <div class="hero">
      <div>
        <p class="eyebrow"><svg class="ic" aria-hidden="true"><use href="#i-sliders"/></svg>Station state machine + setup AP</p>
        <h1>Wi-Fi <em>configuration</em></h1>
      </div>
      <div class="hero-actions">
        <span class="stamp" id="wifiUpdated">Waiting for device...</span>
        <button class="btn" type="button" data-refresh id="wifiRefresh"><svg class="ic" aria-hidden="true"><use href="#i-refresh"/></svg><span>Refresh</span></button>
      </div>
    </div>
    <div class="panel-grid">
      <article class="panel card">
        <div class="panel-top"><div><h2>Join an existing network</h2><p>Sent as POST /api/config to the device.</p></div><span class="tag src">POST /api/config</span></div>
        <form id="wifiForm" autocomplete="off" novalidate>
          <div class="formgrid">
            <div class="field">
              <label for="ssid">Network SSID</label>
              <input id="ssid" type="text" maxlength="32" placeholder="Your lab Wi-Fi" autocomplete="off" spellcheck="false">
              <small>Max 32 characters. Leave empty to disconnect station mode.</small>
            </div>
            <div class="field">
              <label for="pass">Network password</label>
              <div class="pass-wrap">
                <input id="pass" type="password" maxlength="63" placeholder="8-63 characters" autocomplete="new-password">
                <button type="button" class="icon-btn" id="togglePass" aria-label="Show password" aria-pressed="false"><svg class="ic" aria-hidden="true"><use href="#i-eye"/></svg></button>
              </div>
              <small>Empty for open networks, otherwise 8-63 characters.</small>
            </div>
          </div>
          <div class="actions">
            <button class="btn primary" id="saveWifiBtn" type="submit"><svg class="ic" aria-hidden="true"><use href="#i-check"/></svg><span>Save Wi-Fi settings</span></button>
          </div>
          <p class="field-note" id="saveMsg">Station mode is optional - the SENTINEL setup access point stays available. Saving requires the administrator login.</p>
        </form>
      </article>
      <article class="panel card">
        <div class="panel-top"><div><h2>Current link</h2><p>From /api/status and /api/diagnostics.</p></div></div>
        <dl class="kv" id="wifiLink"></dl>
      </article>
    </div>
    <article class="panel card">
      <div class="panel-top">
        <div><h2>Station state machine</h2><p>Non-blocking connection attempts reported by /api/diagnostics. The setup AP stays up during every state.</p></div>
        <span class="tag" id="staStateTag">--</span>
      </div>
      <dl class="kv" id="staInfo"></dl>
      <div class="actions">
        <button class="btn" type="button" id="wifiReconnectBtn"><svg class="ic" aria-hidden="true"><use href="#i-refresh"/></svg><span>Reconnect now</span></button>
        <button class="btn" type="button" data-goto="networkView"><svg class="ic" aria-hidden="true"><use href="#i-wifi"/></svg><span>Open link diagnostics</span></button>
      </div>
      <p class="field-note" id="wifiReconnectMsg">Reconnect now schedules a fresh connection attempt through the state machine (administrator login required).</p>
    </article>
    <article class="panel card">
      <div class="panel-top"><div><h2>Wi-Fi safety notes</h2></div></div>
      <ul class="notes">
        <li>SSID is limited to 32 characters; the password must be empty or 8-63 characters. The device validates the same rules before saving, and passwords are never printed to the serial log.</li>
        <li>After saving, the device applies the new credentials on its next loop pass. The setup AP remains up so you can always come back to this page.</li>
        <li>Connections use a single-owner state machine: idle, connecting, connected, disconnected, failed and retry wait. Attempts time out after 15 seconds, stop after 5 failed attempts, and back off from 2 to 16 seconds - no infinite retry loop and no overlapping connect calls.</li>
        <li>Wi-Fi configuration, DNS settings, router API settings and decoy toggles require the administrator login; read-only telemetry does not.</li>
      </ul>
    </article>
  </section>

  <!-- ============ SYSTEM ============ -->
  <section class="view" id="systemView" aria-label="System and controls">
    <div class="hero">
      <div>
        <p class="eyebrow"><svg class="ic" aria-hidden="true"><use href="#i-shield"/></svg>Device - interface - safety</p>
        <h1>System <em>controls</em></h1>
      </div>
      <div class="hero-actions">
        <span class="stamp" id="sysUpdated">Waiting for device...</span>
      </div>
    </div>
    <div class="panel-grid">
      <article class="panel card">
        <div class="panel-top"><div><h2>Device</h2><p>Firmware identity and live runtime values.</p></div><span class="tag src">GET /api/status</span></div>
        <dl class="kv" id="sysInfo"></dl>
      </article>
      <article class="panel card">
        <div class="panel-top"><div><h2>Controls</h2><p>Each action calls the device directly.</p></div></div>
        <div class="ctrl-grid">
          <div class="ctrl-row">
            <button class="btn" type="button" data-refresh id="sysRefresh"><svg class="ic" aria-hidden="true"><use href="#i-refresh"/></svg><span>Refresh now</span></button>
            <button class="btn" type="button" id="sysExport"><svg class="ic" aria-hidden="true"><use href="#i-download"/></svg><span>Export events</span></button>
          </div>
          <div class="ctrl-row">
            <button class="btn danger" type="button" id="clearEvents"><svg class="ic" aria-hidden="true"><use href="#i-trash"/></svg><span>Clear events</span></button>
            <button class="btn danger" type="button" id="rebootBtn"><svg class="ic" aria-hidden="true"><use href="#i-power"/></svg><span>Reboot device</span></button>
          </div>
          <p class="field-note" id="sysNote">Clear events and reboot are two-step: click once to arm, then click again to confirm. Both ask for the administrator login.</p>
        </div>
      </article>
    </div>
    <article class="panel card">
      <div class="panel-top"><div><h2>System health</h2><p>Live runtime values reported by /api/status and /api/diagnostics. Nothing is estimated.</p></div><span class="tag src">GET /api/status</span></div>
      <dl class="kv" id="healthInfo"></dl>
    </article>
    <div class="panel-grid">
      <article class="panel card">
        <div class="panel-top"><div><h2>Interface</h2><p>Stored in this browser only (localStorage).</p></div><span class="tag src">browser-local</span></div>
        <div class="ctrl-grid">
          <div class="set-row">
            <div><b>Theme</b><small>Both themes are built from the four-colour Sentinel palette.</small></div>
            <div class="seg" role="radiogroup" aria-label="Theme">
              <label><input type="radio" name="theme" value="dark" checked><span>Dark</span></label>
              <label><input type="radio" name="theme" value="light"><span>Light</span></label>
            </div>
          </div>
          <div class="set-row">
            <div><b>Water layer</b><small>Interactive ripple canvas under the interface. Subtle keeps it calm; Full makes waves stronger.</small></div>
            <div class="seg" role="radiogroup" aria-label="Water effect">
              <label><input type="radio" name="water" value="off"><span>Off</span></label>
              <label><input type="radio" name="water" value="subtle" checked><span>Subtle</span></label>
              <label><input type="radio" name="water" value="full"><span>Full</span></label>
            </div>
          </div>
          <div class="set-row">
            <div><b>Reduce motion</b><small>Pauses the water layer and interface animations. Your system setting is also respected automatically.</small></div>
            <label class="switch-row" aria-label="Reduce motion"><input type="checkbox" id="setReduceMotion"><span class="switch"></span></label>
          </div>
        </div>
      </article>
      <article class="panel card">
        <div class="panel-top"><div><h2>About &amp; safety notes</h2><p>What this appliance is - and what it is not.</p></div></div>
        <ul class="notes">
          <li>Experimental embedded lab monitor, not a certified firewall.</li>
          <li>It only sees traffic addressed to it: connections to its decoy ports, DNS queries sent to its listener (when enabled), devices in its own ARP table and clients that join its setup AP. It cannot passively inspect all traffic on another router.</li>
          <li>ISP-friendly by design: SENTINEL never bypasses, guesses or brute-forces router credentials and never changes router, WAN, VLAN, GPON or voice settings. The optional router API panel performs one read-only HTTP GET to a URL you supply.</li>
          <li>The router client list of the DBC HGU-V210-4AC is not integrated; this is reported honestly in the device API and on the Observed devices page.</li>
          <li>Read-only telemetry is available to clients connected to the SENTINEL setup access point. Configuration, service toggles, DNS and router API settings, clearing events and reboot require the administrator login.</li>
          <li>Use only on networks you own or are authorized to monitor.</li>
        </ul>
      </article>
    </div>
  </section>

  <!-- ============ PHYSICAL SECURITY ============ -->
  <section class="view" id="physicalView" aria-label="Physical security">
    <div class="hero">
      <div>
        <p class="eyebrow"><svg class="ic" aria-hidden="true"><use href="#i-motion"/></svg>Dual MPU6050 + HW-201 IR on GPIO 4 / 5 / 6</p>
        <h1>Physical <em>security</em></h1>
      </div>
      <div class="hero-actions">
        <span class="stamp" id="physicalUpdated">Waiting for device...</span>
        <button class="btn" type="button" data-refresh id="physicalRefresh"><svg class="ic" aria-hidden="true"><use href="#i-refresh"/></svg><span>Refresh</span></button>
      </div>
    </div>
    <div class="inline-state" id="sensorNotice"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg><span id="sensorNoticeText">Motion, tilt, vibration and infrared presence are sampled from the board's own sensors. The loop polls the IMUs at 10 Hz and the IR pin every 10 ms without adding a task or blocking the web server.</span></div>
    <article class="panel card">
      <div class="panel-top"><div><h2>Sensor status</h2><p>Two MPU6050 IMUs (0x68 and 0x69, &plusmn;2 g / &plusmn;250 &deg;/s) and one HW-201 infrared obstacle sensor.</p></div><span class="tag" id="sensorTag">--</span></div>
      <div class="sensor-grid" id="sensorGrid"><div class="empty-box"><b>Waiting for device</b>Sensor readings appear after the first refresh.</div></div>
    </article>
    <div class="panel-grid">
      <article class="panel card">
        <div class="panel-top"><div><h2>Detection thresholds</h2><p>Stored in NVS and applied on the next sample. Administrator login required.</p></div><span class="tag" id="sensorCfgTag">--</span></div>
        <form id="sensorForm" autocomplete="off" novalidate>
          <div class="formgrid4">
            <div class="field"><label for="cfgMove">Movement (g)</label><input id="cfgMove" type="number" step="0.01" min="0.03" max="1" inputmode="decimal"></div>
            <div class="field"><label for="cfgVib">Vibration (g)</label><input id="cfgVib" type="number" step="0.01" min="0.05" max="2" inputmode="decimal"></div>
            <div class="field"><label for="cfgTilt">Tilt (deg)</label><input id="cfgTilt" type="number" step="1" min="5" max="80" inputmode="numeric"></div>
            <div class="field"><label for="cfgIrCd">IR cooldown (s)</label><input id="cfgIrCd" type="number" step="1" min="1" max="3600" inputmode="numeric"></div>
          </div>
          <div class="formgrid">
            <div class="field"><label for="cfgIrPol">IR polarity</label><select id="cfgIrPol"><option value="-1">Auto-detect at boot</option><option value="0">Active low</option><option value="1">Active high</option></select></div>
          </div>
          <div class="actions"><button class="btn primary" id="saveSensorBtn" type="submit"><svg class="ic" aria-hidden="true"><use href="#i-check"/></svg><span>Save thresholds</span></button></div>
          <p class="field-note" id="sensorFormMsg">Ranges: movement 0.03-1 g, vibration 0.05-2 g, tilt 5-80 deg, IR cooldown 1-3600 s.</p>
        </form>
      </article>
      <article class="panel card">
        <div class="panel-top"><div><h2>Recent sensor events</h2><p>Newest motion, tilt, vibration and IR entries from the event log.</p></div><span class="tag" id="sensorEvTag">0</span></div>
        <div class="recent-list" id="sensorEvents"><div class="empty-box"><b>No sensor events yet</b>Events appear when a sensor detects motion, tilt, vibration or presence.</div></div>
      </article>
    </div>
    <p class="note-line"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg>Physical events are advisory: the classifier uses simple filtered thresholds, not calibrated kinematics, and every alert is rate-limited.</p>
  </section>

  <!-- ============ SYSTEM DIAGNOSTICS ============ -->
  <section class="view" id="diagnosticsView" aria-label="System diagnostics">
    <div class="hero">
      <div>
        <p class="eyebrow"><svg class="ic" aria-hidden="true"><use href="#i-activity"/></svg>Read-only health summary + on-demand tests</p>
        <h1>System <em>diagnostics</em></h1>
      </div>
      <div class="hero-actions">
        <span class="stamp" id="diagViewUpdated">Waiting for device...</span>
        <button class="btn primary" type="button" id="runSysDiagBtn"><svg class="ic" aria-hidden="true"><use href="#i-play"/></svg><span>Run all tests</span></button>
      </div>
    </div>
    <article class="panel card">
      <div class="panel-top"><div><h2>Health summary</h2><p>Derived from live runtime values on every request - nothing is cached on the device.</p></div><span class="tag" id="sysOverallTag">--</span></div>
      <div class="health-grid" id="healthGrid"><div class="empty-box"><b>Waiting for device</b>Health summary appears after the first refresh.</div></div>
      <p class="note-line"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg>Memory thresholds: warning below 32 KB free or 16 KB lowest, critical below 12 KB free or 8 KB lowest.</p>
    </article>
    <article class="panel card">
      <div class="panel-top"><div><h2>Diagnostic tests</h2><p>Each test performs a real, non-destructive check. Run all tests at once, or read the results from the last run.</p></div><span class="tag" id="sysTestsTag">--</span></div>
      <div class="test-list" id="testList"><div class="empty-box"><b>Waiting for device</b>Test results appear after the first refresh.</div></div>
      <p class="field-note" id="sysDiagMsg">Startup runs a cheap subset automatically. "Run all tests" requires the administrator login and never writes configuration or restarts the device.</p>
    </article>
    <div class="panel-grid">
      <article class="panel card">
        <div class="panel-top"><div><h2>Runtime counters</h2><p>HTTP, events, station reconnects and storage sessions since boot.</p></div><span class="tag" id="sysCountersTag">--</span></div>
        <dl class="kv" id="sysCounters"></dl>
      </article>
      <article class="panel card">
        <div class="panel-top"><div><h2>Controller &amp; storage</h2><p>Chip, memory and reset details from /api/sysdiag.</p></div><span class="tag" id="sysHwTag">--</span></div>
        <dl class="kv" id="sysHw"></dl>
      </article>
    </div>
    <p class="note-line"><svg class="ic" aria-hidden="true"><use href="#i-info"/></svg>Network reachability checks and port probes live on the Link diagnostics page; this page covers firmware health only. Machine-readable output: <span class="mono">GET /api/sysdiag</span>, <span class="mono">POST /api/sysdiag/run</span>.</p>
  </section>

  <footer class="foot">
    <span><b>SENTINEL</b> <span id="footVersion">v2.3.1</span> &middot; ESP32-S3 network security appliance</span>
    <span>Local device dashboard &middot; no cloud telemetry</span>
  </footer>
</main>

<nav class="dock" id="dock" aria-label="Workspaces">
  <span class="dock-label" id="dockLabel">Overview</span>
  <div class="dock-inner">
    <div class="dock-track" id="dockTrack">
      <span class="dock-pill" id="dockPill" aria-hidden="true"></span>
      <button class="dock-btn" type="button" data-view="overviewView" title="Overview (Alt 1)" aria-label="Overview"><svg class="ic" aria-hidden="true"><use href="#i-grid"/></svg><span class="count bad" id="dockAlerts" hidden>0</span></button>
      <button class="dock-btn" type="button" data-view="eventsView" title="Live events (Alt 2)" aria-label="Live events"><svg class="ic" aria-hidden="true"><use href="#i-pulse"/></svg><span class="count" id="dockEvents" hidden>0</span></button>
      <button class="dock-btn" type="button" data-view="dnsView" title="DNS intelligence (Alt 3)" aria-label="DNS intelligence"><svg class="ic" aria-hidden="true"><use href="#i-globe"/></svg></button>
      <button class="dock-btn" type="button" data-view="devicesView" title="Observed devices (Alt 4)" aria-label="Observed devices"><svg class="ic" aria-hidden="true"><use href="#i-device"/></svg></button>
      <button class="dock-btn" type="button" data-view="decoysView" title="Decoy services (Alt 5)" aria-label="Decoy services"><svg class="ic" aria-hidden="true"><use href="#i-layers"/></svg><span class="count" id="dockDecoys" hidden>0</span></button>
      <button class="dock-btn" type="button" data-view="networkView" title="Link diagnostics (Alt 6)" aria-label="Link diagnostics"><svg class="ic" aria-hidden="true"><use href="#i-wifi"/></svg></button>
      <button class="dock-btn" type="button" data-view="wifiView" title="Wi-Fi configuration (Alt 7)" aria-label="Wi-Fi configuration"><svg class="ic" aria-hidden="true"><use href="#i-sliders"/></svg></button>
      <button class="dock-btn" type="button" data-view="systemView" title="System controls (Alt 8)" aria-label="System controls"><svg class="ic" aria-hidden="true"><use href="#i-shield"/></svg></button>
      <button class="dock-btn" type="button" data-view="physicalView" title="Physical security (Alt 9)" aria-label="Physical security"><svg class="ic" aria-hidden="true"><use href="#i-motion"/></svg><span class="count bad" id="dockSensors" hidden>0</span></button>
      <button class="dock-btn" type="button" data-view="diagnosticsView" title="System diagnostics (Alt 0)" aria-label="System diagnostics"><svg class="ic" aria-hidden="true"><use href="#i-activity"/></svg><span class="count bad" id="dockHealth" hidden>!</span></button>
    </div>
  </div>
</nav>
<div class="toasts" id="toasts" role="status" aria-live="polite"></div>
<script>
(function () {
  'use strict';
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }
  function icon(name, cls) {
    return '<svg class="ic' + (cls ? ' ' + cls : '') + '" aria-hidden="true"><use href="#i-' + name + '"/></svg>';
  }
  function setText(sel, v) { var el = $(sel); if (el) el.textContent = v == null ? '' : String(v); }
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      for (var k in attrs) {
        var v = attrs[k];
        if (v == null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k === 'html') el.innerHTML = v;
        else if (k.slice(0, 2) === 'on' && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else if (v === true) el.setAttribute(k, '');
        else el.setAttribute(k, v);
      }
    }
    for (var i = 2; i < arguments.length; i++) {
      var kid = arguments[i];
      if (kid == null) continue;
      el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  function fmtDur(sec) {
    sec = Math.max(0, Math.floor(Number(sec) || 0));
    if (sec < 60) return sec + 's';
    if (sec < 3600) return Math.floor(sec / 60) + 'm ' + String(sec % 60).padStart(2, '0') + 's';
    if (sec < 86400) return Math.floor(sec / 3600) + 'h ' + String(Math.floor((sec % 3600) / 60)).padStart(2, '0') + 'm';
    return Math.floor(sec / 86400) + 'd ' + String(Math.floor((sec % 86400) / 3600)).padStart(2, '0') + 'h';
  }
  function parseUptime(str) {
    var m = /(\d+)\s*d\s*(\d+):(\d+):(\d+)/.exec(String(str || ''));
    return m ? (+m[1]) * 86400 + (+m[2]) * 3600 + (+m[3]) * 60 + (+m[4]) : null;
  }
  function fmtTime(ts) {
    try { return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }); }
    catch (e) { return new Date(ts).toTimeString().slice(0, 8); }
  }
  function ago(ts) {
    var s = Math.max(0, Math.round((Date.now() - ts) / 1000));
    return s < 2 ? 'just now' : s < 60 ? s + 's ago' : Math.floor(s / 60) + 'm ago';
  }
  function trunc(s, n) { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n - 1) + '...' : s; }

  /* ---------- settings ---------- */
  var SETTINGS_KEY = 'sentinel-orbit-settings';
  var S = (function () {
    try {
      var raw = JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}') || {};
      return {
        theme: raw.theme === 'light' ? 'light' : 'dark',
        water: (raw.water === 'off' || raw.water === 'full' || raw.water === 'subtle') ? raw.water : 'subtle',
        reduceMotion: !!raw.reduceMotion
      };
    } catch (e) { return { theme: 'dark', water: 'subtle', reduceMotion: false }; }
  })();
  function saveSettings() { try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(S)); } catch (e) {} }
  var reduceQ = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : { matches: false };
  function motionReduced() { return S.reduceMotion || !!reduceQ.matches; }

  /* ---------- state ---------- */
  var state = {
    view: 'overviewView',
    status: null, events: null, dns: null, devices: null, deviceInfo: null, diag: null, router: null,
    lastOk: 0, error: null, loading: true, refreshing: false, refreshPromise: null,
    eventFilter: 'all', eventQuery: '', expanded: {},
    busyService: {}, scan: null, scanBusy: false, scanFetched: false, scanPoll: 0, saving: false,
    portScan: null, portFetched: false, portBusy: false, portPoll: 0, portFormTouched: false,
    diagBusy: false, dnsDirty: false, dnsSaving: false, routerDirty: false, routerSaving: false,
    reconnectBusy: false, admin: false, rebooting: false, timer: 0,
    sensors: null, sysdiag: null, sensorsFetched: false, sysdiagFetched: false,
    sensorFormTouched: false, sensorSaving: false, sysdiagBusy: false
  };

  /* ---------- water ripple layer ---------- */
  var Water = (function () {
    var canvas = document.createElement('canvas');
    canvas.id = 'waterCanvas'; canvas.className = 'water-canvas'; canvas.setAttribute('aria-hidden', 'true');
    var ctx = canvas.getContext ? canvas.getContext('2d') : null;
    if (!ctx) return { splash: function () {}, refresh: function () {} };
    document.body.insertBefore(canvas, document.body.firstChild);
    var sim = document.createElement('canvas');
    var sctx = sim.getContext('2d');
    var STEP = 32, C2 = 0.26, DAMP = 0.992;
    var cols = 0, rows = 0, heightArr = null, nextArr = null, velArr = null, velNextArr = null, img = null;
    var cssW = 0, cssH = 0, lastTs = 0, acc = 0, energy = 0, scheduled = false, resizeT = 0;
    var pointer = { fx: 0.5, fy: 0.5, moved: false };
    var pending = [];
    function strength() { return S.water === 'full' ? 1 : S.water === 'subtle' ? 0.55 : 0; }
    function active() { return strength() > 0 && !motionReduced() && !document.hidden; }
    function colors() {
      return S.theme === 'light'
        ? { rgb: [[59, 59, 94], [213, 176, 176], [122, 96, 140]], alphaK: 0.34 }
        : { rgb: [[59, 59, 94], [213, 176, 176], [244, 240, 235]], alphaK: 0.30 };
    }
    function mix(a, b, t) {
      return [Math.round(a[0] + (b[0] - a[0]) * t), Math.round(a[1] + (b[1] - a[1]) * t), Math.round(a[2] + (b[2] - a[2]) * t)];
    }
    function resize() {
      cssW = Math.max(1, window.innerWidth); cssH = Math.max(1, window.innerHeight);
      var dpr = Math.min(1.5, window.devicePixelRatio || 1);
      var nc = Math.max(16, Math.ceil(cssW / STEP) + 1), nr = Math.max(12, Math.ceil(cssH / STEP) + 1);
      canvas.width = Math.round(cssW * dpr); canvas.height = Math.round(cssH * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (nc === cols && nr === rows && heightArr) return;
      cols = nc; rows = nr;
      var N = cols * rows;
      heightArr = new Float32Array(N); nextArr = new Float32Array(N);
      velArr = new Float32Array(N); velNextArr = new Float32Array(N);
      sim.width = cols; sim.height = rows;
      img = sctx.createImageData(cols, rows);
      sctx.clearRect(0, 0, cols, rows); ctx.clearRect(0, 0, cssW, cssH);
    }
    function toGrid(fx, fy) {
      var cx = 1 + Math.floor(Math.max(0, Math.min(1, fx)) * (cols - 3));
      var cy = 1 + Math.floor(Math.max(0, Math.min(1, fy)) * (rows - 3));
      return [cx, cy];
    }
    function disturb(cx, cy, amount, radius) {
      var r = Math.max(1, Math.round(radius));
      for (var dy = -r; dy <= r; dy++) {
        var y = cy + dy; if (y < 1 || y >= rows - 1) continue;
        for (var dx = -r; dx <= r; dx++) {
          var x = cx + dx; if (x < 1 || x >= cols - 1) continue;
          var d2 = dx * dx + dy * dy; if (d2 > r * r + 0.5) continue;
          var fall = 1 - Math.sqrt(d2) / (r + 1);
          var i = y * cols + x;
          heightArr[i] += amount * fall * 0.5;
          velArr[i] += amount * fall * 0.35;
        }
      }
    }
    function step() {
      var w = cols, h = rows, peak = 0, x, y, i;
      for (y = 1; y < h - 1; y++) {
        var row = y * w;
        for (x = 1; x < w - 1; x++) {
          i = row + x;
          var cur = heightArr[i];
          var lap = heightArr[i - 1] + heightArr[i + 1] + heightArr[i - w] + heightArr[i + w] - 4 * cur;
          var v = (velArr[i] + C2 * lap) * DAMP;
          velNextArr[i] = v;
          nextArr[i] = cur + v;
        }
      }
      var th = heightArr; heightArr = nextArr; nextArr = th;
      var tv = velArr; velArr = velNextArr; velNextArr = tv;
      for (i = 0; i < heightArr.length; i++) { var a = Math.abs(heightArr[i]); if (a > peak) peak = a; }
      energy = peak;
    }
    function paint() {
      if (!img) return;
      var w = cols, hgt = rows, c = colors(), data = img.data, x, y;
      for (y = 0; y < hgt; y++) {
        for (x = 0; x < w; x++) {
          i = y * w + x;
          var a = Math.abs(heightArr[i]);
          var t = Math.min(1, a * 0.28), rgb;
          if (t < 0.5) rgb = mix(c.rgb[0], c.rgb[1], t * 2);
          else rgb = mix(c.rgb[1], c.rgb[2], (t - 0.5) * 2);
          var o = i * 4;
          data[o] = rgb[0]; data[o + 1] = rgb[1]; data[o + 2] = rgb[2];
          data[o + 3] = Math.min(190, Math.round(a * c.alphaK * 255));
        }
      }
      sctx.putImageData(img, 0, 0);
      ctx.clearRect(0, 0, cssW, cssH);
      ctx.imageSmoothingEnabled = true;
      ctx.drawImage(sim, 0, 0, cssW, cssH);
    }
    var i;
    function schedule() {
      if (scheduled || !active()) return;
      scheduled = true;
      window.requestAnimationFrame(frame);
    }
    function frame(ts) {
      scheduled = false;
      if (!active()) { ctx.clearRect(0, 0, cssW, cssH); energy = 0; lastTs = 0; return; }
      if (!lastTs) lastTs = ts;
      var dt = Math.min(80, ts - lastTs); lastTs = ts; acc += dt;
      var hadInput = pointer.moved || pending.length > 0;
      var stepped = 0;
      while (acc >= STEP) { acc -= STEP; step(); stepped++; }
      if (stepped === 0 && hadInput) step();
      var injected = false;
      if (pointer.moved) {
        pointer.moved = false;
        var g = toGrid(pointer.fx, pointer.fy);
        disturb(g[0], g[1], 2.2 * strength(), 1);
        injected = true;
      }
      while (pending.length) {
        var d = pending.shift();
        disturb(d.gx, d.gy, d.amount * strength(), d.radius);
        injected = true;
      }
      if (energy > 0.02 || injected) { paint(); schedule(); }
      else { energy = 0; lastTs = 0; }
    }
    function splash(cx, cy, big) {
      if (!active() || !heightArr) return;
      var g = toGrid(cx / Math.max(1, window.innerWidth), cy / Math.max(1, window.innerHeight));
      pending.push({ gx: g[0], gy: g[1], amount: big ? 7.5 : 3.4, radius: big ? 3 : 2 });
      schedule();
    }
    function refresh() {
      if (!active()) { energy = 0; lastTs = 0; ctx.clearRect(0, 0, cssW, cssH); return; }
      if (!heightArr) resize();
      if (energy > 0.02) { paint(); schedule(); }
    }
    window.addEventListener('pointermove', function (e) {
      if (!active()) return;
      pointer.fx = e.clientX / Math.max(1, window.innerWidth);
      pointer.fy = e.clientY / Math.max(1, window.innerHeight);
      pointer.moved = true;
      schedule();
    }, { passive: true });
    window.addEventListener('pointerdown', function (e) {
      if (!active()) return;
      splash(e.clientX, e.clientY, true);
    }, { passive: true });
    window.addEventListener('resize', function () {
      clearTimeout(resizeT);
      resizeT = setTimeout(function () { resize(); if (active()) schedule(); }, 150);
    }, { passive: true });
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) { energy = 0; lastTs = 0; }
      else refresh();
    });
    setInterval(function () {
      if (!active() || energy > 0.5) return;
      pending.push({ gx: 2 + Math.floor(Math.random() * Math.max(1, cols - 4)), gy: 2 + Math.floor(Math.random() * Math.max(1, rows - 4)), amount: 2.6, radius: 1 });
      schedule();
    }, 4200);
    resize();
    return { splash: splash, refresh: refresh };
  })();

  /* ---------- spotlight ---------- */
  var spotRaf = 0, spotX = 0, spotY = 0;
  window.addEventListener('pointermove', function (e) {
    spotX = e.clientX; spotY = e.clientY;
    if (spotRaf || motionReduced()) return;
    spotRaf = window.requestAnimationFrame(function () {
      spotRaf = 0;
      document.documentElement.style.setProperty('--px', spotX + 'px');
      document.documentElement.style.setProperty('--py', spotY + 'px');
    });
  }, { passive: true });

  /* ---------- toasts + copy ---------- */
  function showToast(msg, type, title) {
    var wrap = $('#toasts'); if (!wrap) return;
    var ic = type === 'success' ? 'check' : type === 'error' ? 'alert' : type === 'warn' ? 'alert' : 'info';
    var gone = false;
    function remove() { if (gone) return; gone = true; el.classList.add('out'); setTimeout(function () { el.remove(); }, 220); }
    var el = h('div', { class: 'toast-item ' + (type || 'info') },
      h('span', { class: 'toast-ico', html: icon(ic) }),
      h('div', { class: 'toast-copy' }, title ? h('b', { text: title }) : null, h('span', { text: String(msg) })),
      h('button', { class: 'toast-x', type: 'button', 'aria-label': 'Dismiss notification', html: icon('x'), onclick: remove }));
    wrap.append(el);
    while (wrap.children.length > 4) wrap.firstChild.remove();
    setTimeout(remove, type === 'error' ? 6500 : 4200);
  }
  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return legacyCopy(text); });
    }
    return Promise.resolve(legacyCopy(text));
  }
  function legacyCopy(text) {
    try {
      var ta = document.createElement('textarea');
      ta.value = text; ta.setAttribute('readonly', '');
      ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0';
      document.body.append(ta); ta.select();
      var ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch (e) { return false; }
  }

  /* ---------- api + login ---------- */
  var apiAuth = null, loginPending = null;
  function renderAdminState() {
    var el = $('#adminState'); if (!el) return;
    el.textContent = state.admin ? 'Admin unlocked for this tab' : 'Admin locked';
    el.className = 'tag' + (state.admin ? ' ok' : '');
  }
  function askLogin() {
    if (loginPending) return loginPending;
    loginPending = new Promise(function (resolve) {
      var done = false;
      var user = h('input', { id: 'loginUser', type: 'text', value: 'admin', autocomplete: 'username', maxlength: '64', spellcheck: 'false' });
      var pass = h('input', { id: 'loginPass', type: 'password', autocomplete: 'current-password', maxlength: '128' });
      var err = h('p', { class: 'field-note err', id: 'loginErr', hidden: true, text: 'Enter the administrator username and password.' });
      var bg = { el: null };
      var onKey = function (e) {
        if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); finish(null); }
      };
      function finish(val) {
        if (done) return;
        done = true;
        document.removeEventListener('keydown', onKey, true);
        if (bg.el) bg.el.remove();
        loginPending = null;
        resolve(val);
      }
      var form = h('form', {
        id: 'loginForm', novalidate: true,
        onsubmit: function (e) {
          e.preventDefault();
          var u = user.value.trim();
          if (!u || !pass.value) { err.hidden = false; return; }
          finish({ user: u, pass: pass.value });
        }
      },
        h('div', { class: 'field' }, h('label', { for: 'loginUser', text: 'Username' }), user),
        h('div', { class: 'field' }, h('label', { for: 'loginPass', text: 'Password' }), pass),
        err,
        h('div', { class: 'modal-actions' },
          h('button', { class: 'btn ghost', type: 'button', id: 'loginCancel', text: 'Cancel', onclick: function () { finish(null); } }),
          h('button', { class: 'btn primary', type: 'submit', id: 'loginSubmit', text: 'Log in' })));
      var box = h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'loginTitle' },
        h('div', { class: 'modal-head' },
          h('span', { class: 'modal-ico', html: icon('lock') }),
          h('div', null,
            h('h2', { id: 'loginTitle', text: 'Administrator login' }),
            h('p', { text: 'Required for configuration and service changes. Sent as HTTP Basic auth to the device and kept in this tab only.' }))),
        form);
      var wrap = h('div', { class: 'modal-bg', id: 'loginBg', role: 'presentation' }, box);
      bg.el = wrap;
      wrap.addEventListener('mousedown', function (e) { if (e.target === wrap) finish(null); });
      document.addEventListener('keydown', onKey, true);
      document.body.append(wrap);
      setTimeout(function () { try { user.focus(); user.select(); } catch (e) {} }, 30);
    });
    return loginPending;
  }
  function api(path, opts) {
    opts = opts || {};
    var headers = Object.assign({ 'Content-Type': 'application/json', 'X-Sentinel-Client': 'dashboard' }, opts.headers || {});
    if (apiAuth) headers.Authorization = 'Basic ' + apiAuth;
    function go() {
      return fetch(path, {
        method: opts.method || 'GET', headers: headers, body: opts.body,
        cache: 'no-store', credentials: 'same-origin'
      }).then(function (r) { return r; }, function (e) {
        throw new Error('Device unreachable (' + (e && e.message ? e.message : 'network error') + ')');
      });
    }
    function finish(r) {
      var ct = r.headers.get('content-type') || '';
      var parse = ct.indexOf('application/json') >= 0
        ? r.json().catch(function () { throw new Error('Invalid JSON from device (HTTP ' + r.status + ')'); })
        : r.text().catch(function () { return ''; });
      return parse.then(function (data) {
        if (!r.ok) {
          var msg = data && data.error ? data.error : (typeof data === 'string' && data ? data : (r.statusText || 'Request failed'));
          var err = new Error('HTTP ' + r.status + (msg ? ' - ' + msg : ''));
          err.status = r.status; err.data = data;
          throw err;
        }
        return data;
      });
    }
    /* The device answers a missing or wrong Basic credential with 401 + WWW-Authenticate,
       which makes browsers pop their own native login dialog for same-origin fetches.
       So credentials are always attached up front: ask for them here first when absent. */
    function loginAndRetry() {
      return askLogin().then(function (cred) {
        if (!cred) throw new Error('Administrator login cancelled');
        apiAuth = btoa(unescape(encodeURIComponent(cred.user + ':' + cred.pass)));
        headers.Authorization = 'Basic ' + apiAuth;
        return go().then(function (r2) {
          if (r2.status === 401) {
            apiAuth = null; state.admin = false; renderAdminState();
            throw new Error('HTTP 401 - incorrect administrator username or password.');
          }
          state.admin = true; renderAdminState();
          return finish(r2);
        });
      });
    }
    if (opts.auth && !apiAuth) return loginAndRetry();
    return go().then(function (r) {
      if (r.status === 401) {
        apiAuth = null; state.admin = false; renderAdminState();
        return loginAndRetry();
      }
      if (opts.auth && apiAuth) { state.admin = true; renderAdminState(); }
      return finish(r);
    });
  }

  /* ---------- views + routing ---------- */
  var VIEWS = [
    { id: 'overviewView', hash: 'overview', label: 'Overview', icon: 'grid' },
    { id: 'eventsView', hash: 'events', label: 'Live events', icon: 'pulse' },
    { id: 'dnsView', hash: 'dns', label: 'DNS intelligence', icon: 'globe' },
    { id: 'devicesView', hash: 'devices', label: 'Observed devices', icon: 'device' },
    { id: 'decoysView', hash: 'decoys', label: 'Decoy services', icon: 'layers' },
    { id: 'networkView', hash: 'network', label: 'Link diagnostics', icon: 'wifi' },
    { id: 'wifiView', hash: 'wifi', label: 'Wi-Fi configuration', icon: 'sliders' },
    { id: 'systemView', hash: 'system', label: 'System controls', icon: 'shield' },
    { id: 'physicalView', hash: 'physical', label: 'Physical security', icon: 'motion' },
    { id: 'diagnosticsView', hash: 'diagnostics', label: 'System diagnostics', icon: 'activity' }
  ];
  function viewFromHash() {
    var hsh = String(location.hash || '').replace(/^#\/?/, '').toLowerCase();
    for (var i = 0; i < VIEWS.length; i++) if (VIEWS[i].hash === hsh) return VIEWS[i];
    return null;
  }
  function positionDockPill() {
    var pill = $('#dockPill'), track = $('#dockTrack');
    if (!pill || !track) return;
    var active = track.querySelector('.dock-btn.active');
    if (!active) { pill.style.opacity = '0'; return; }
    pill.style.opacity = '1';
    pill.style.width = active.offsetWidth + 'px';
    pill.style.transform = 'translateX(' + active.offsetLeft + 'px)';
  }
  function setView(id, opts) {
    opts = opts || {};
    var meta = null;
    for (var i = 0; i < VIEWS.length; i++) if (VIEWS[i].id === id) meta = VIEWS[i];
    if (!meta) { meta = VIEWS[0]; id = meta.id; }
    state.view = id;
    $$('.view').forEach(function (v) { v.classList.toggle('active', v.id === id); });
    $$('#dockTrack .dock-btn').forEach(function (b) {
      var on = b.getAttribute('data-view') === id;
      b.classList.toggle('active', on);
      if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
    });
    setText('#dockLabel', meta.label);
    document.title = 'SENTINEL | ' + meta.label;
    positionDockPill();
    if (opts.push !== false && location.hash !== '#' + meta.hash) {
      try { history.pushState(null, '', '#' + meta.hash); } catch (e) { location.hash = meta.hash; }
    }
    if (id === 'eventsView') renderEvents();
    if (id === 'decoysView') renderDecoys();
    if (id === 'systemView') renderSystem();
    if (id === 'networkView') { renderNetwork(); ensureAux(); }
    if (id === 'physicalView') { renderSensors(); ensureViewData(); }
    if (id === 'diagnosticsView') { renderSysDiag(); ensureViewData(); }
  }

  /* ---------- refresh pipeline ---------- */
  var SYS_NOTE_DEFAULT = 'Clear events and reboot are two-step: click once to arm, then click again to confirm. Both ask for the administrator login.';
  function setSysNote(t) { setText('#sysNote', t); }
  function refresh(opts) {
    opts = opts || {};
    if (state.refreshPromise) return state.refreshPromise;
    if (document.hidden && !opts.force) return Promise.resolve(false);
    state.refreshPromise = doRefresh(opts).then(function (v) { state.refreshPromise = null; return v; }, function () { state.refreshPromise = null; return false; });
    return state.refreshPromise;
  }
  function doRefresh(opts) {
    var first = !state.status;
    if (first) { renderEvents(); renderStatusPill(); }
    return api('/api/status').then(function (s) {
      if (!s || typeof s !== 'object') throw new Error('Malformed status response');
      return api('/api/events').then(function (e) {
        /* v2.3 panels are only fetched once at boot and then while their view is open. */
        var wantSensors = state.view === 'physicalView' || !state.sensorsFetched;
        var wantSys = state.view === 'diagnosticsView' || !state.sysdiagFetched;
        return Promise.all([
          api('/api/dns'), api('/api/devices'), api('/api/diagnostics'), api('/api/router'),
          wantSensors ? api('/api/sensors').catch(function () { return null; }) : Promise.resolve(null),
          wantSys ? api('/api/sysdiag').catch(function () { return null; }) : Promise.resolve(null)
        ]).then(function (rest) {
          state.status = s;
          state.events = e && Array.isArray(e.events) ? e.events : [];
          state.dns = rest[0] || null;
          state.deviceInfo = rest[1] || null;
          state.devices = rest[1] && Array.isArray(rest[1].devices) ? rest[1].devices : [];
          state.diag = rest[2] || null;
          state.router = rest[3] || null;
          if (rest[4]) { state.sensors = rest[4]; state.sensorsFetched = true; }
          if (rest[5]) { state.sysdiag = rest[5]; state.sysdiagFetched = true; }
          var hadError = !!state.error, wasRebooting = state.rebooting;
          state.error = null; state.lastOk = Date.now(); state.loading = false; state.rebooting = false;
          document.body.dataset.state = 'online';
          if (wasRebooting) { setSysNote(SYS_NOTE_DEFAULT); showToast('Device is back online after the restart.', 'success', 'SENTINEL online'); }
          else if (hadError && !first) showToast('Device reachable again; telemetry is live.', 'success', 'SENTINEL online');
          else if (opts.notify) showToast('Telemetry refreshed from the device.', 'success', 'Refresh');
          renderAll();
          if (state.view === 'networkView') ensureAux();
          return true;
        });
      });
    }).catch(function (err) {
      var msg = String(err && err.message ? err.message : err);
      state.loading = false;
      state.error = new Error(msg);
      document.body.dataset.state = 'error';
      renderStatusPill(); renderErrorBanner(); renderEvents(); updateStamps();
      if (opts.notify) showToast(msg, 'error', 'Refresh failed');
      return false;
    });
  }
  function renderAll() {
    renderStatusPill(); renderErrorBanner(); updateStamps();
    renderOverview(); renderEvents(); renderDns(); renderDevices();
    renderDecoys(); renderNetwork(); renderWifi(); renderSystem();
    renderSensors(); renderSysDiag();
    renderDockBadges(); renderAdminState();
  }
  function renderStatusPill() {
    var pill = $('#deviceStatus'), txt = $('#statusText'), dot = $('#statusDot');
    if (!pill) return;
    var cls, t, title;
    if (state.error) {
      if (state.rebooting) { cls = 'checking'; t = 'Restarting...'; }
      else { cls = 'bad'; t = 'API error'; }
      title = state.error.message || 'Request failed';
    } else if (!state.status) {
      cls = 'checking'; t = 'Connecting...'; title = 'Waiting for the device';
    } else {
      cls = 'ok'; t = 'Online';
      title = 'SENTINEL ' + state.status.name + ' v' + state.status.version + ' - click to refresh';
    }
    pill.dataset.state = cls; txt.textContent = t; pill.title = title;
    if (dot) dot.className = 'dot ' + cls;
  }
  function renderErrorBanner() {
    var b = $('#errorBanner'); if (!b) return;
    if (!state.error) { b.hidden = true; b.innerHTML = ''; return; }
    b.hidden = false;
    var extra = state.lastOk ? ' Showing last known data from ' + fmtTime(state.lastOk) + '.' : '';
    b.innerHTML = icon('alert') + '<span><b>Device API error:</b> ' + esc(state.error.message || 'request failed') + '.' + esc(extra) + '</span><button class="btn tiny" type="button" id="errorRetry">Retry</button>';
    var btn = $('#errorRetry');
    if (btn) btn.addEventListener('click', function () { refresh({ force: true, notify: true }); });
  }
  function updateStamps() {
    var stale = !!state.error && !!state.lastOk;
    var stamps = [['overviewUpdated', 'Updated'], ['eventsUpdated', 'Synced'], ['dnsUpdated', 'Updated'], ['devicesUpdated', 'Updated'], ['decoysUpdated', 'Updated'], ['networkUpdated', 'Updated'], ['wifiUpdated', 'Updated'], ['sysUpdated', 'Updated'], ['physicalUpdated', 'Updated'], ['diagViewUpdated', 'Updated']];
    stamps.forEach(function (p) {
      var el = $('#' + p[0]); if (!el) return;
      if (!state.lastOk) { el.textContent = 'Waiting for device...'; el.title = ''; el.classList.remove('is-stale'); return; }
      el.textContent = stale ? ('Stale - last update ' + fmtTime(state.lastOk)) : (p[1] + ' ' + ago(state.lastOk));
      el.title = stale ? ('Device API error: ' + (state.error.message || 'request failed') + '. Showing last known data from ' + fmtTime(state.lastOk) + '.') : ('Last updated ' + fmtTime(state.lastOk));
      el.classList.toggle('is-stale', stale);
    });
  }
  function kvHtml(rows) {
    if (!rows.length) return '<dt>Status</dt><dd>Waiting for device data...</dd>';
    return rows.map(function (r) { return '<dt>' + esc(r[0]) + '</dt><dd>' + r[1] + '</dd>'; }).join('');
  }
  function kvRow(label, value, mono) {
    return [label, mono ? '<span class="mono">' + esc(value) + '</span>' : esc(value)];
  }
  function setMsg(sel, text, cls) {
    var el = $(sel); if (!el) return;
    el.textContent = text;
    el.className = 'field-note' + (cls ? ' ' + cls : '');
  }
  var STA_TONE = { connected: 'ok', connecting: 'warn', retry_wait: 'warn', disconnected: 'warn', failed: 'bad', idle: '' };
  function staText(st) {
    return ({ idle: 'Idle', connecting: 'Connecting', connected: 'Connected', disconnected: 'Disconnected', failed: 'Failed', retry_wait: 'Retry wait' })[st] || (st ? String(st) : 'Unknown');
  }
  function staTag(st) {
    var t = STA_TONE[st] || '';
    return '<span class="tag' + (t ? ' ' + t : '') + '">' + esc(staText(st)) + '</span>';
  }
  function agoText(sec) {
    sec = Number(sec);
    if (sec == null || !isFinite(sec) || sec < 0) return 'never';
    return fmtDur(sec) + ' ago';
  }
  function checkTag(c, okLabel, failLabel) {
    if (!c) return '<span class="tag">Not run</span>';
    if (c.status === 'running') return '<span class="tag warn">Running...</span>';
    if (c.status === 'ok') return '<span class="tag ok">' + esc(okLabel || 'OK') + '</span>';
    if (c.status === 'fail') return '<span class="tag bad">' + esc(failLabel || 'Failed') + '</span>';
    if (c.status === 'skipped') return '<span class="tag">Skipped</span>';
    return '<span class="tag">Not run</span>';
  }
  function checkTone(c) {
    if (!c) return '';
    if (c.status === 'ok') return 'ok';
    if (c.status === 'fail') return 'bad';
    if (c.status === 'running') return 'warn';
    return '';
  }

  /* ---------- overview ---------- */
  function renderOverview() {
    var s = state.status, dg = state.diag;
    if (s) {
      var svcs = Array.isArray(s.services) ? s.services : [];
      var on = svcs.filter(function (x) { return x.enabled; }).length;
      var heapKB = (Number(s.freeHeap) / 1024);
      heapKB = (Math.round(heapKB * 10) / 10) + ' KB';
      setText('#ovConnections', s.connections);
      setText('#ovConnectionsSub', 'Total connections seen by decoy listeners');
      setText('#ovDns', s.dnsQueries);
      setText('#ovDnsSub', 'Sinkholed ' + s.dnsBlocked + ' - allowed ' + s.dnsAllowed);
      setText('#ovAlerts', s.alerts);
      setText('#ovAlertsSub', Number(s.alerts) > 0 ? 'WARN and HIGH events recorded' : 'No alerts recorded');
      var ac = $('#ovAlertsCard'); if (ac) ac.dataset.tone = Number(s.alerts) > 0 ? 'warn' : 'ok';
      setText('#ovDevices', s.activeDevices);
      setText('#ovDevicesSub', 'Local records seen in the last 30 minutes');
      setText('#ovHeap', heapKB);
      setText('#ovHeapSub', 'Free internal RAM');
      setText('#ovUptime', s.uptime);
      setText('#ovUptimeSub', s.name + ' v' + s.version + ' - ' + s.chip);
      setText('#chipMode', s.staConnected ? 'Station + AP mode' : ('Setup AP only - station ' + staText(s.staState || 'idle').toLowerCase()));
      setText('#chipServices', on + ' of ' + svcs.length + ' decoys on');
      setText('#chipHeap', heapKB + ' heap free');
      setText('#footVersion', 'v' + s.version);
    }
    /* event pulse (derived from real event ages) */
    var events = state.events || [];
    var buckets = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    events.forEach(function (e) {
      var age = parseInt(String(e.time), 10);
      if (isFinite(age) && age >= 0 && age < 900) buckets[Math.min(14, Math.floor(age / 60))]++;
    });
    var series = buckets.slice().reverse();
    var max = 1; series.forEach(function (v) { if (v > max) max = v; });
    var total = series.reduce(function (a, b) { return a + b; }, 0);
    var chart = $('#pulseChart');
    if (chart) {
      chart.innerHTML = series.map(function (v, i) {
        var pct = v ? Math.max(8, Math.round(v / max * 100)) : 4;
        var label = v + ' event' + (v === 1 ? '' : 's') + ' - ' + (i === 14 ? 'this minute' : (14 - i) + '-' + (15 - i) + ' min ago');
        return '<div class="bar' + (v ? ' has' : '') + '" title="' + esc(label) + '"><i style="height:' + pct + '%"></i></div>';
      }).join('');
    }
    setText('#pulseSummary', total ? total + ' in 15 min' : (events.length ? 'None in 15 min' : 'No events yet'));
    var sev = { INFO: 0, WARN: 0, HIGH: 0 };
    events.forEach(function (e) { var k = String(e.severity || 'INFO').toUpperCase(); if (sev[k] != null) sev[k]++; });
    var sum = sev.INFO + sev.WARN + sev.HIGH;
    var bar = $('#sevBar'), legend = $('#sevLegend');
    if (bar) {
      bar.innerHTML = sum ? ['INFO', 'WARN', 'HIGH'].map(function (k) {
        if (!sev[k]) return '';
        return '<i class="seg-' + k.toLowerCase() + '" style="width:' + (sev[k] / sum * 100).toFixed(1) + '%" title="' + k + ': ' + sev[k] + '"></i>';
      }).join('') : '';
    }
    if (legend) {
      legend.innerHTML = sum ? ['INFO', 'WARN', 'HIGH'].map(function (k) {
        return '<span><i class="seg-' + k.toLowerCase() + '"></i>' + k.charAt(0) + k.slice(1).toLowerCase() + ' <b>' + sev[k] + '</b> (' + Math.round(sev[k] / sum * 100) + '%)</span>';
      }).join('') : '<span>No events recorded yet.</span>';
    }
    /* link & device */
    var rows = [];
    if (s) {
      if (dg) rows.push(['Station state', staTag(dg.staState) + (dg.staConnectedForSec >= 0 ? '<span class="kv-sub">up ' + esc(fmtDur(dg.staConnectedForSec)) + '</span>' : '')]);
      rows.push(kvRow('Mode', s.staConnected ? 'Station + setup AP' : 'Setup AP only'));
      rows.push(kvRow('Access point', s.apSsid + ' - ' + s.apIp, true));
      rows.push(kvRow('Station IP', s.staConnected ? (s.staIp || 'connected') : 'Not connected', true));
      if (dg) {
        rows.push(kvRow('Gateway', dg.connected ? (dg.gateway || '-') : 'Not connected', true));
        rows.push(kvRow('Wi-Fi link', dg.connected ? (dg.rssi + ' dBm - channel ' + dg.channel) : 'Not connected'));
        rows.push(kvRow('AP clients', dg.apClients));
        rows.push(kvRow('Station MAC', dg.mac || '-', true));
      }
      rows.push(kvRow('Firmware', s.name + ' v' + s.version + ' - ' + s.chip));
      rows.push(kvRow('Flash', s.flashMb + ' MB'));
    }
    var info = $('#linkInfo'); if (info) info.innerHTML = kvHtml(rows);
    var lt = $('#linkTag');
    if (lt) {
      if (dg) { lt.textContent = dg.connected ? 'Router link up' : 'No router link'; lt.className = 'tag' + (dg.connected ? ' ok' : ' warn'); }
      else { lt.textContent = '--'; lt.className = 'tag'; }
    }
    renderTopo();
    renderReach();
  }
  function renderTopo() {
    var box = $('#topoBox'), s = state.status, dg = state.diag;
    if (!box || !s || !dg) return;
    var cks = dg.checks || {};
    var cGw = cks.gateway || null, cNet = cks.internet || null;
    var connected = !!dg.connected;
    function node(iconName, title, val, sub, tagHtml, tone) {
      return '<div class="topo-node" data-tone="' + esc(tone || '') + '"><span class="tn-ico">' + icon(iconName) + '</span><b>' + esc(title) + '</b>'
        + '<span class="tn-val">' + esc(val) + '</span><span class="tn-sub">' + esc(sub) + '</span>' + tagHtml + '</div>';
    }
    function link(on, label, iconName) {
      return '<div class="topo-link ' + (on === true ? 'on' : on === false ? 'off' : '') + '">' + icon(iconName || 'arrow') + '<span>' + esc(label) + '</span></div>';
    }
    var netOk = cNet && cNet.status === 'ok', netFail = cNet && cNet.status === 'fail';
    var html = '';
    html += node('globe', 'Internet', netOk ? 'Reachable' : (netFail ? 'Unreachable' : 'Not checked yet'),
      netOk ? ((cNet.target || 'target') + ' - ' + cNet.latencyMs + ' ms') : (netFail && cNet.detail ? cNet.detail : 'Tested directly from SENTINEL'),
      checkTag(cNet, 'Reachable', 'Unreachable'), checkTone(cNet));
    html += link(connected ? (netOk ? true : (netFail ? false : null)) : false, connected ? 'WAN' : 'no WAN', 'route');
    html += node('router', 'Router / gateway', connected ? (dg.gateway || '-') : 'Not on the router network',
      connected ? ('Management IP - no login used') : ('Station: ' + staText(dg.staState).toLowerCase()),
      connected ? checkTag(cGw, 'Reachable', 'Unreachable') : '<span class="tag">No link</span>', connected ? checkTone(cGw) : '');
    html += link(connected ? true : false, connected ? ('Wi-Fi ch ' + dg.channel + ' - ' + dg.rssi + ' dBm') : 'not associated', 'wifi');
    html += node('device', 'SENTINEL station', dg.localIp || 'No station IP',
      connected ? ('Link up ' + fmtDur(dg.staConnectedForSec >= 0 ? dg.staConnectedForSec : 0)) : 'Station link down',
      staTag(dg.staState), connected ? 'ok' : (STA_TONE[dg.staState] || ''));
    html += link(true, 'same radio', 'layers');
    html += node('wifi', 'SENTINEL setup AP', (s.apSsid || '-') + ' - ' + s.apIp,
      dg.apClients + ' client' + (dg.apClients === 1 ? '' : 's') + ' joined - always on',
      '<span class="tag ok">Active</span>', 'ok');
    html += link(dg.apClients > 0 ? true : null, 'setup AP', 'arrow');
    var devN = state.devices ? state.devices.length : 0;
    html += node('layers', 'Local observations', dg.apClients + ' AP client' + (dg.apClients === 1 ? '' : 's'),
      devN + ' device record' + (devN === 1 ? '' : 's') + ' - not the router client list', '<span class="tag">Local only</span>', '');
    box.innerHTML = html;
    var tag = $('#topoTag');
    if (tag) {
      if (!connected) { tag.textContent = 'No router link'; tag.className = 'tag warn'; }
      else if (cGw && cGw.status === 'fail') { tag.textContent = 'Router unreachable'; tag.className = 'tag bad'; }
      else if (netOk) { tag.textContent = 'Internet reachable'; tag.className = 'tag ok'; }
      else if (netFail) { tag.textContent = 'Internet unreachable'; tag.className = 'tag bad'; }
      else { tag.textContent = 'Link up'; tag.className = 'tag ok'; }
    }
  }
  function renderReach() {
    var s = state.status, dg = state.diag, el = $('#reachInfo');
    if (!el) return;
    var cks = (dg && dg.checks) ? dg.checks : null;
    var rows = [];
    if (s && dg) {
      rows.push(['Station state', staTag(dg.staState) + (dg.staLastError ? '<span class="kv-sub">' + esc(dg.staLastError) + '</span>' : '')]);
      if (cks) {
        ['gateway', 'internet', 'dns'].forEach(function (k) {
          var c = cks[k]; if (!c) return;
          var label = k === 'gateway' ? 'Router reachable' : k === 'internet' ? 'Internet reachable' : 'DNS resolving';
          var okL = k === 'dns' ? 'Resolves' : 'Reachable';
          var failL = k === 'dns' ? 'Failing' : 'Unreachable';
          var sub;
          if (c.status === 'ok') sub = k === 'dns' ? (c.detail || '') : (c.latencyMs + ' ms - checked ' + agoText(c.checkedAgoSec));
          else if (c.status === 'fail') sub = c.detail || ('checked ' + agoText(c.checkedAgoSec));
          else if (c.status === 'running') sub = 'probe in progress';
          else sub = 'not checked yet';
          rows.push([label, checkTag(c, okL, failL) + '<span class="kv-sub">' + esc(sub) + '</span>']);
        });
        rows.push(kvRow('Last check cycle', dg.lastCycleAgoSec >= 0 ? agoText(dg.lastCycleAgoSec) : 'never'));
        rows.push(kvRow('Next check cycle', dg.connected ? (dg.checksRunning ? 'running now' : 'in ' + dg.nextCycleSec + ' s') : 'paused - no station link'));
      } else {
        rows.push(kvRow('Checks', 'No check data reported by /api/diagnostics'));
      }
      rows.push(kvRow('Observation scope', 'Own link and active checks only - no router-wide visibility'));
    }
    el.innerHTML = kvHtml(rows);
    var rt = $('#reachTag');
    if (rt) {
      if (!dg) { rt.textContent = '--'; rt.className = 'tag'; }
      else if (!dg.connected) { rt.textContent = 'No router link'; rt.className = 'tag warn'; }
      else if (cks && ((cks.internet && cks.internet.status === 'fail') || (cks.dns && cks.dns.status === 'fail') || (cks.gateway && cks.gateway.status === 'fail'))) { rt.textContent = 'Degraded'; rt.className = 'tag bad'; }
      else if (cks && cks.internet && cks.internet.status === 'ok' && cks.dns && cks.dns.status === 'ok') { rt.textContent = 'Online'; rt.className = 'tag ok'; }
      else { rt.textContent = 'Link up'; rt.className = 'tag ok'; }
    }
  }

  /* ---------- events ---------- */
  function renderEvents() {
    var all = state.events || [];
    var counts = { INFO: 0, WARN: 0, HIGH: 0 };
    all.forEach(function (e) { var k = String(e.severity || 'INFO').toUpperCase(); if (counts[k] != null) counts[k]++; });
    setText('#cntAll', all.length); setText('#cntInfo', counts.INFO); setText('#cntWarn', counts.WARN); setText('#cntHigh', counts.HIGH);
    setText('#eventsCount', all.length + ' of 60 stored');
    $$('#eventFilters .filter').forEach(function (b) {
      var on = b.getAttribute('data-filter') === state.eventFilter;
      b.classList.toggle('active', on); b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    var st = $('#eventsState'), list = $('#eventsList');
    if (!list) return;
    if (state.loading && !state.events) {
      if (st) { st.hidden = false; st.className = 'inline-state'; st.innerHTML = '<span class="spinner"></span><span>Waiting for the device API. Make sure you are connected to the SENTINEL access point.</span>'; }
      list.innerHTML = '';
      return;
    }
    if (st) { st.hidden = true; st.innerHTML = ''; }
    if (state.error && !state.events) {
      list.innerHTML = '<li class="empty-box"><b>No event data yet</b>The device API is unreachable. Use Retry above.</li>';
      return;
    }
    var q = state.eventQuery.trim().toLowerCase(), f = state.eventFilter;
    var filtered = all.filter(function (e) {
      var k = String(e.severity || 'INFO').toUpperCase();
      if (f !== 'all' && k !== f) return false;
      if (!q) return true;
      return (String(e.type || '') + ' ' + String(e.source || '') + ' ' + String(e.detail || '') + ' ' + k).toLowerCase().indexOf(q) >= 0;
    }).slice().reverse();
    if (!all.length) {
      list.innerHTML = '<li class="empty-box"><b>No events recorded yet</b>Decoy hits, DNS queries, station events and configuration changes will appear here as the device logs them.</li>';
      return;
    }
    if (!filtered.length) {
      list.innerHTML = '<li class="empty-box"><b>No events match the current filters</b>Try a different search term or severity.<br><button class="btn tiny" type="button" data-clear-filters>Clear filters</button></li>';
      return;
    }
    list.innerHTML = filtered.map(function (e) {
      var id = String(e.id);
      var sev = String(e.severity || 'INFO').toUpperCase();
      var cls = sev === 'HIGH' ? 'high' : sev === 'WARN' ? 'warn' : 'info';
      var tagCls = cls === 'high' ? 'bad' : cls === 'warn' ? 'warn' : 'info';
      var open = !!state.expanded[id];
      var sub = String(e.time || '') + ' - ' + String(e.source || '') + ' - ' + trunc(e.detail || '', 110);
      return '<li class="timeline-item sev-' + cls + (open ? ' open' : '') + '" data-id="' + esc(id) + '">'
        + '<button class="ti-head" type="button" data-id="' + esc(id) + '" aria-expanded="' + (open ? 'true' : 'false') + '">'
        + '<span class="ti-dot"></span>'
        + '<span class="ti-main"><span class="ti-title">' + esc(e.type || 'event') + '</span><span class="ti-sub">' + esc(sub) + '</span></span>'
        + '<span class="tag ' + tagCls + '">' + esc(sev) + '</span>'
        + icon('chev', 'ti-chev')
        + '</button>'
        + (open ? '<div class="ti-body"><pre class="ti-result">' + esc(e.detail || '') + '</pre>'
          + '<div class="ti-actions">'
          + '<button class="btn tiny" type="button" data-copy="' + esc(id) + '">' + icon('copy') + 'Copy JSON</button>'
          + '<span class="tag src">source: ' + esc(e.source || '-') + '</span>'
          + '<span class="tag src">id: ' + esc(id) + '</span>'
          + '<span class="tag src">time: ' + esc(e.time || '-') + '</span>'
          + (e.atSec != null ? '<span class="tag src">uptime: ' + esc(fmtDur(e.atSec)) + '</span>' : '')
          + '</div></div>' : '')
        + '</li>';
    }).join('');
  }

  /* ---------- dns ---------- */
  function renderDns() {
    var d = state.dns; if (!d) return;
    var mode = d.mode === 'forward' ? 'forward' : 'sinkhole';
    var st = d.state || (d.enabled ? mode : 'disabled');
    var lt = $('#dnsListener');
    if (lt) {
      lt.textContent = st === 'disabled' ? 'Disabled' : st === 'error' ? 'Bind error' : (st === 'forward' ? 'Forwarding' : 'Sinkhole');
      lt.style.color = st === 'disabled' ? 'var(--warn)' : st === 'error' ? 'var(--err)' : 'var(--ok)';
    }
    setText('#dnsListenerLabel', st === 'forward' ? 'DNS forwarding proxy' : 'DNS sinkhole listener');
    setText('#dnsListenerSub', st === 'disabled' ? 'Off by default - safe router-monitor mode'
      : st === 'error' ? ('Listener not bound' + (d.bindError ? ': ' + d.bindError : ''))
        : st === 'forward' ? 'DNS proxy on UDP/53 - forwards to upstream' : 'NXDOMAIN sinkhole on UDP/53');
    setText('#dnsTotal', d.total);
    setText('#dnsRate', d.ratePerMin + ' /min');
    var rateSub = 'Peak ' + d.peakPerMin + '/min - burst at ' + d.burstThreshold + '/min';
    if (d.burstActive) rateSub = 'BURST ACTIVE - ' + rateSub + (d.lastBurstAgoSec >= 0 ? ' - last ' + agoText(d.lastBurstAgoSec) : '');
    setText('#dnsRateSub', rateSub);
    setText('#dnsAllowed', d.allowed);
    setText('#dnsAllowedSub', 'Forwarded ' + d.forwarded + ' - forward failed ' + d.forwardFailed);
    setText('#dnsBlocked', d.blocked);
    setText('#dnsBlockedLabel', mode === 'forward' ? 'Sinkholed queries (forward mode)' : 'Sinkholed queries');
    setText('#dnsBlockedSub', 'NXDOMAIN replies sent');
    setText('#dnsMalformed', d.malformed);
    setText('#dnsMalformedSub', d.malformed ? 'Could not be parsed as DNS' : 'No malformed packets seen');
    var doms = (Array.isArray(d.domains) ? d.domains : []).slice().sort(function (a, b) { return (Number(b.count) || 0) - (Number(a.count) || 0); });
    var max = 1; doms.forEach(function (x) { if (Number(x.count) > max) max = Number(x.count); });
    var box = $('#dnsDomains');
    if (box) {
      box.innerHTML = doms.length ? doms.map(function (x) {
        var c = Number(x.count) || 0;
        var pct = Math.max(4, Math.round(c / max * 100));
        return '<div class="dom-row"><span class="dom-name" title="' + esc(x.domain) + '">' + esc(x.domain) + '</span><span class="dom-bar"><i style="width:' + pct + '%"></i></span><b class="dom-count">' + esc(c) + '</b></div>';
      }).join('') : '<div class="empty-box"><b>No domains recorded yet</b>No DNS query has reached the SENTINEL listener so far.</div>';
    }
    setText('#dnsDomainsTag', doms.length + ' domain' + (doms.length === 1 ? '' : 's'));
    /* settings form: only sync when the operator is not editing */
    if (!state.dnsDirty) {
      var en = $('#dnsEnabledInput'); if (en) en.checked = !!d.enabled;
      $$('.seg input[name="dnsmode"]').forEach(function (r) { r.checked = r.value === mode; if (r.parentElement) r.parentElement.classList.toggle('on', r.checked); });
      var up = $('#dnsUpstream'); if (up && document.activeElement !== up) up.value = d.upstream || '';
    }
    var info = $('#dnsInfo');
    if (info) {
      var rows = [];
      rows.push(kvRow('Listener state', st === 'disabled' ? 'Disabled' : st === 'error' ? ('Bind error: ' + (d.bindError || 'unknown')) : (st === 'forward' ? 'Forwarding to upstream' : 'Sinkhole (NXDOMAIN)')));
      rows.push(kvRow('Mode setting', mode === 'forward' ? 'Forward (DNS proxy)' : 'Sinkhole (NXDOMAIN)', true));
      rows.push(kvRow('Configured upstream', d.upstream ? d.upstream : 'Not set (use DHCP DNS)', true));
      rows.push(kvRow('Effective upstream', (d.effectiveUpstream || 'none') + ' (' + (d.upstreamSource || 'none') + ')', true));
      rows.push(kvRow('Burst rule', d.burstThreshold + ' queries in ' + d.windowSec + ' s'));
      info.innerHTML = kvHtml(rows);
    }
    /* recent timestamped queries */
    var rec = Array.isArray(d.recent) ? d.recent : [];
    setText('#dnsRecentTag', rec.length + ' recent');
    var rbox = $('#dnsRecent');
    if (rbox) {
      rbox.innerHTML = rec.length ? rec.map(function (x) {
        var when = 'uptime ' + fmtDur(x.atSec) + ' - ' + fmtDur(x.agoSec) + ' ago';
        var tag = x.malformed ? '<span class="tag bad">Malformed</span>' : '<span class="tag info">Query</span>';
        var dom = x.malformed ? (x.domain ? x.domain + ' (malformed)' : '(unparseable packet)') : (x.domain || '(empty)');
        return '<div class="recent-row"><span class="rr-when">' + esc(when) + '</span><span class="rr-dom">' + esc(dom) + '</span>' + tag
          + '<span class="rr-src">Source ' + esc(x.source || '-') + '</span></div>';
      }).join('') : '<div class="empty-box"><b>No DNS queries yet</b>Queries sent to the SENTINEL DNS listener appear here, newest first.</div>';
    }
  }

  /* ---------- devices ---------- */
  function renderDevices() {
    var dv = state.devices; if (!dv) return;
    var info = state.deviceInfo || {};
    var scope = $('#devicesScope');
    if (scope) {
      var note = info.note ? String(info.note) : 'SENTINEL lists only devices it genuinely observed itself. This is not the router client list.';
      scope.innerHTML = icon('alert') + '<span><b>Local observations only - not the router\'s client list.</b> ' + esc(note) + ' Router client-list integration: ' + esc(info.routerClientList || 'unavailable') + '.</span>';
    }
    setText('#devicesRules', 'Records: max ' + (info.maxRecords != null ? info.maxRecords : 16)
      + ' - active = seen within ' + fmtDur(info.activeWindowSec != null ? info.activeWindowSec : 300)
      + ' - idle records expire after ' + fmtDur(info.expireSec != null ? info.expireSec : 1800)
      + '. Methods: ARP = ESP32 ARP table, DNS = query to the SENTINEL listener, DECOY = decoy port hit, AP = client joined the SENTINEL setup AP.');
    var list = dv.slice().sort(function (a, b) { return (Number(b.lastSeenSec) || 0) - (Number(a.lastSeenSec) || 0); });
    setText('#devicesCount', list.length + ' observed');
    var box = $('#devicesList'); if (!box) return;
    if (!list.length) {
      box.innerHTML = '<div class="empty-box"><b>No devices observed yet</b>When a client talks to a decoy port, queries the DNS listener, appears in the ESP32 ARP table or joins the setup AP, it is listed here.</div>';
      return;
    }
    box.innerHTML = '<div class="table-wrap"><table class="tbl wide"><thead><tr><th>Device</th><th>MAC</th><th>Methods</th><th>DNS</th><th>Decoy</th><th>First seen</th><th>Last seen</th><th>Status</th><th></th></tr></thead><tbody>'
      + list.map(function (x) {
        var last = Number(x.lastSeenSec) || 0;
        var ip = String(x.ip || '');
        var mac = String(x.mac || '');
        var methods = Array.isArray(x.methods) ? x.methods : [];
        var mHtml = methods.length ? '<span class="method-tags">' + methods.map(function (m) { return '<span class="tag src">' + esc(m) + '</span>'; }).join('') + '</span>' : '<small>none recorded</small>';
        var ipHtml = ip ? '<b>' + esc(ip) + '</b>' + (x.role === 'gateway' ? ' <span class="tag info">Router</span>' : '') : '<small>no IP observed (AP client)</small>';
        var macHtml = mac ? '<b>' + esc(mac) + '</b>' : '<small>not obtained</small>';
        var statusTag = x.status === 'active' ? '<span class="tag ok">Active</span>' : '<span class="tag">Idle</span>';
        var act = ip ? '<button class="btn tiny" type="button" data-portcheck="' + esc(ip) + '">' + icon('radar') + 'Check ports</button>' : '';
        return '<tr><td>' + ipHtml + '</td><td>' + macHtml + '</td><td>' + mHtml + '</td><td>' + esc(x.dnsQueries) + '</td><td>' + esc(x.connections) + '</td>'
          + '<td>' + esc(fmtDur(x.firstSeenSec)) + ' <small>uptime</small></td>'
          + '<td>' + esc(fmtDur(last)) + ' <small>uptime</small>' + (x.lastSeenAgoSec != null ? '<small>' + esc(fmtDur(x.lastSeenAgoSec)) + ' ago</small>' : '') + '</td>'
          + '<td>' + statusTag + '</td><td>' + act + '</td></tr>';
      }).join('') + '</tbody></table></div>';
  }

  /* ---------- decoys ---------- */
  function renderDecoys() {
    var svcs = (state.status && Array.isArray(state.status.services)) ? state.status.services : null;
    var box = $('#decoysList'); if (!box) return;
    if (!svcs) {
      setText('#decoysSummary', 'waiting');
      return;
    }
    var on = svcs.filter(function (x) { return x.enabled; }).length;
    setText('#decoysSummary', on + ' of ' + svcs.length + ' active');
    box.innerHTML = svcs.map(function (svc) {
      var idx = Number(svc.index);
      var busy = !!state.busyService[idx];
      var lastHit = (svc.lastHitAgoSec != null && svc.lastHitAgoSec >= 0) ? (fmtDur(svc.lastHitAgoSec) + ' ago') : 'never';
      return '<article class="decoy' + (svc.enabled ? ' on' : '') + '">'
        + '<div class="decoy-top"><div><h3>' + esc(svc.name) + '</h3><p>Port ' + esc(svc.port) + '</p></div>'
        + '<span class="tag ' + (svc.enabled ? 'ok' : '') + '">' + (svc.enabled ? 'Active' : 'Disabled') + '</span></div>'
        + '<div class="decoy-stats"><div><span>Hits</span><b>' + esc(svc.hits) + '</b></div><div><span>Index</span><b>' + esc(svc.index) + '</b></div><div><span>Last hit</span><b class="decoy-last">' + esc(lastHit) + '</b></div></div>'
        + '<button class="btn ' + (svc.enabled ? 'danger' : 'primary') + '" type="button" data-toggle="' + idx + '" data-enable="' + (svc.enabled ? '0' : '1') + '"' + (busy ? ' disabled' : '') + '>'
        + (busy ? '<span class="spinner"></span>Applying...' : (svc.enabled ? 'Disable service' : 'Enable service'))
        + '</button></article>';
    }).join('');
  }

  /* ---------- network ---------- */
  function renderNetwork() {
    var dg = state.diag, s = state.status;
    var rows = [];
    if (dg && s) {
      rows.push(['Station state', staTag(dg.staState) + (dg.staLastError ? '<span class="kv-sub">' + esc(dg.staLastError) + '</span>' : '')]);
      rows.push(kvRow('Link state', dg.connected ? 'Station connected to router' : 'Not connected - setup AP only'));
      rows.push(kvRow('Router gateway', dg.connected ? (dg.gateway || '-') : '-', true));
      rows.push(kvRow('Router IP (gateway)', dg.routerIp || '-', true));
      rows.push(kvRow('Station local IP', dg.localIp || (s.staIp || '-'), true));
      rows.push(kvRow('Subnet mask', dg.connected ? (dg.subnet || '-') : '-', true));
      rows.push(kvRow('DNS server', dg.connected ? (dg.dns || '-') : '-', true));
      rows.push(kvRow('Wi-Fi RSSI', dg.connected ? (dg.rssi + ' dBm') : 'No router link'));
      rows.push(kvRow('Channel', dg.connected ? String(dg.channel) : '-'));
      rows.push(kvRow('Connected for', dg.connected && dg.staConnectedForSec >= 0 ? fmtDur(dg.staConnectedForSec) : '-'));
      rows.push(kvRow('AP clients', dg.apClients));
      rows.push(kvRow('Station MAC', dg.mac || '-', true));
      rows.push(kvRow('Access point', s.apSsid + ' - ' + s.apIp, true));
    }
    var dl = $('#diagList'); if (dl) dl.innerHTML = kvHtml(rows);
    var tag = $('#diagTag');
    if (tag) {
      if (dg) { tag.textContent = dg.connected ? 'Link up' : 'No link'; tag.className = 'tag' + (dg.connected ? ' ok' : ' warn'); }
      else { tag.textContent = '--'; tag.className = 'tag'; }
    }
    renderChecks(); renderRssi(); renderPortScan(); renderDiagHist(); renderRouter(); renderScan();
  }
  function renderChecks() {
    var dg = state.diag, box = $('#checksBox');
    if (!box) return;
    var tag = $('#checksTag'), meta = $('#checksMeta'), btn = $('#runChecksBtn');
    if (!dg || !dg.checks) {
      box.innerHTML = '<div class="empty-box"><b>Waiting for device</b>Check results appear after the first refresh.</div>';
      return;
    }
    function card(key, title, iconName, okLabel, failLabel, targetText) {
      var c = dg.checks[key] || null;
      var tone = checkTone(c);
      var val = c ? (c.status === 'running' ? 'Checking...' : (c.detail || (c.status === 'unknown' ? 'Not checked yet' : 'No detail reported'))) : 'No data';
      var lat = (c && (c.status === 'ok' || c.status === 'fail')) ? (c.latencyMs + ' ms') : '-';
      var chk = c ? ((c.status === 'ok' || c.status === 'fail') ? ('checked ' + agoText(c.checkedAgoSec)) : (c.status === 'skipped' ? 'skipped' : (c.status === 'running' ? 'running' : 'not run'))) : 'not run';
      return '<article class="chk" data-tone="' + esc(tone) + '" data-check="' + esc(key) + '">'
        + '<div class="chk-head"><span class="chk-ico">' + icon(iconName) + '</span><span class="chk-title">' + esc(title) + '</span>' + checkTag(c, okLabel, failLabel) + '</div>'
        + '<div class="chk-val">' + esc(val) + '</div>'
        + '<div class="chk-meta"><span><b>' + esc(chk) + '</b></span><span>Latency <b>' + esc(lat) + '</b></span><span>OK <b>' + esc(c ? c.okCount : 0) + '</b> / Fail <b>' + esc(c ? c.failCount : 0) + '</b></span><span>Target <b>' + esc((c && c.target) || targetText) + '</b></span></div>'
        + '</article>';
    }
    box.innerHTML = card('gateway', 'Router gateway reachable', 'router', 'Reachable', 'Unreachable', 'gateway IP')
      + card('internet', 'Internet reachable', 'globe', 'Reachable', 'Unreachable', '1.1.1.1:443, 8.8.8.8:53, 9.9.9.9:53')
      + card('dns', 'DNS resolution', 'route', 'Resolves', 'Failing', 'dns.google via DHCP DNS');
    var cks = dg.checks;
    var running = !!dg.checksRunning || (cks.gateway && cks.gateway.status === 'running') || (cks.internet && cks.internet.status === 'running') || (cks.dns && cks.dns.status === 'running');
    if (tag) {
      if (!dg.connected) { tag.textContent = 'Paused'; tag.className = 'tag warn'; }
      else if (running) { tag.textContent = 'Running'; tag.className = 'tag warn'; }
      else {
        var okN = 0, failN = 0, known = 0;
        ['gateway', 'internet', 'dns'].forEach(function (k) { var c = cks[k]; if (!c) return; if (c.status === 'ok') { okN++; known++; } else if (c.status === 'fail') { failN++; known++; } });
        if (failN > 0) { tag.textContent = failN + ' failing'; tag.className = 'tag bad'; }
        else if (known === 3) { tag.textContent = 'All OK'; tag.className = 'tag ok'; }
        else { tag.textContent = known ? (okN + ' of 3 OK') : 'Not run yet'; tag.className = 'tag'; }
      }
    }
    if (meta) {
      if (!dg.connected) meta.textContent = 'Station not connected - automatic checks are paused';
      else if (running) meta.textContent = 'Checks in progress...';
      else meta.textContent = 'Every ' + dg.checkIntervalSec + ' s - next in ' + dg.nextCycleSec + ' s - last cycle ' + (dg.lastCycleAgoSec >= 0 ? agoText(dg.lastCycleAgoSec) : 'never');
    }
    if (btn) {
      btn.disabled = !!state.diagBusy || running || !dg.connected;
      btn.classList.toggle('busy', !!state.diagBusy);
    }
  }
  function renderRssi() {
    var dg = state.diag, box = $('#rssiBox'), tag = $('#rssiTag');
    if (!box || !dg) return;
    var st = dg.rssiStats;
    if (!st || !st.samples) {
      if (tag) { tag.textContent = 'no samples'; tag.className = 'tag'; }
      box.innerHTML = '<div class="empty-box"><b>No samples yet</b>RSSI history appears once the station link is up (sample every ' + (st && st.sampleSec ? st.sampleSec : 15) + ' s).</div>';
      return;
    }
    var hist = Array.isArray(st.history) ? st.history : [];
    var bars = hist.map(function (v, i) {
      var n = Number(v) || -100;
      var pct = Math.max(6, Math.min(100, Math.round((n + 95) / 65 * 100)));
      return '<i style="height:' + pct + '%" title="Sample ' + (i + 1) + ' of ' + hist.length + ': ' + n + ' dBm"></i>';
    }).join('');
    if (tag) { tag.textContent = dg.connected ? (st.current + ' dBm') : 'link down'; tag.className = 'tag' + (dg.connected ? ' ok' : ''); }
    box.innerHTML = '<div class="spark" role="img" aria-label="RSSI history, ' + hist.length + ' samples">' + bars + '</div>'
      + '<div class="spark-cap"><span>oldest</span><span>' + hist.length + ' samples - every ' + esc(st.sampleSec) + ' s</span><span>newest</span></div>'
      + '<dl class="kv" style="margin-top:8px">'
      + kvHtml([
        ['Current', esc(dg.connected ? (st.current + ' dBm') : (st.current + ' dBm (last sample)'))],
        ['Average', esc(st.avg + ' dBm')],
        ['Min / Max', esc(st.min + ' dBm / ' + st.max + ' dBm')],
        ['Last sample', esc(st.lastSampleAgoSec >= 0 ? agoText(st.lastSampleAgoSec) : 'never')]
      ]) + '</dl>';
  }
  function renderPortScan() {
    var box = $('#portScanRes'), tag = $('#portScanTag'), btn = $('#portScanBtn');
    if (!box) return;
    var dg = state.diag;
    var ipEl = $('#portIp');
    if (ipEl && !state.portFormTouched && dg && dg.connected && dg.gateway && !ipEl.value) ipEl.value = dg.gateway;
    var j = state.portScan;
    var running = !!(j && j.state === 'running');
    var busy = !!state.portBusy || running;
    if (tag) {
      if (running) { tag.textContent = 'running'; tag.className = 'tag warn'; }
      else if (j && j.state === 'done' && j.error) { tag.textContent = 'failed'; tag.className = 'tag bad'; }
      else if (j && j.state === 'done') { tag.textContent = 'done'; tag.className = 'tag ok'; }
      else { tag.textContent = 'idle'; tag.className = 'tag'; }
    }
    if (btn) {
      btn.disabled = busy;
      btn.classList.toggle('busy', busy);
      var sp = btn.querySelector('span'); if (sp) sp.textContent = busy ? 'Checking...' : 'Check ports';
    }
    if (!j || j.state === 'idle') {
      if (box.dataset.idle !== '1') { box.innerHTML = '<div class="empty-box"><b>No port check yet</b>Enter a local IPv4 address and up to 5 TCP ports.</div>'; box.dataset.idle = '1'; }
      return;
    }
    delete box.dataset.idle;
    var stateTag = { pending: '<span class="tag">Pending</span>', open: '<span class="tag ok">Open</span>', closed: '<span class="tag">Closed</span>', timeout: '<span class="tag warn">Timeout</span>', error: '<span class="tag bad">Error</span>' };
    var res = Array.isArray(j.results) ? j.results : [];
    var html = '';
    if (j.error) html += '<p class="field-note err">' + esc(j.error) + '</p>';
    if (res.length) {
      html += '<div class="table-wrap"><table class="tbl" style="min-width:0"><thead><tr><th>Port</th><th>State</th><th>Latency</th></tr></thead><tbody>'
        + res.map(function (r) {
          var sn = String(r.state || 'pending');
          return '<tr><td><b>' + esc(r.port) + '</b></td><td>' + (stateTag[sn] || '<span class="tag">' + esc(sn) + '</span>') + '</td><td>' + (r.latencyMs ? esc(r.latencyMs) + ' ms' : '-') + '</td></tr>';
        }).join('') + '</tbody></table></div>';
    }
    var meta = 'Target ' + (j.ip || '-');
    if (j.state === 'running') meta += ' - started ' + (j.startedAgoSec >= 0 ? agoText(j.startedAgoSec) : 'just now') + ' - results update as each probe finishes';
    else if (j.finishedAgoSec >= 0) meta += ' - finished ' + agoText(j.finishedAgoSec);
    html += '<p class="note-line" style="margin-top:10px">' + icon('info') + '<span>' + esc(meta) + '</span></p>';
    box.innerHTML = html;
  }
  function renderDiagHist() {
    var dg = state.diag, box = $('#diagHist'), tag = $('#diagHistTag');
    if (!box || !dg) return;
    var hist = Array.isArray(dg.history) ? dg.history : [];
    if (tag) { tag.textContent = hist.length + ' entr' + (hist.length === 1 ? 'y' : 'ies'); tag.className = 'tag' + (hist.length ? '' : ''); }
    box.innerHTML = hist.length ? hist.map(function (x) {
      return '<div class="recent-row"><span class="rr-when">' + esc(agoText(x.agoSec)) + '</span><span class="rr-dom">' + esc(x.check) + ' check</span>'
        + (x.ok ? '<span class="tag ok">Recovered</span>' : '<span class="tag bad">Failed</span>')
        + '<span class="rr-src">' + esc(x.detail || '') + '</span></div>';
    }).join('') : '<div class="empty-box"><b>No failures recorded</b>History entries are added when a check fails or recovers.</div>';
  }
  function renderRouter() {
    var r = state.router;
    var info = $('#routerInfo'), tag = $('#routerTag'), body = $('#routerBody'), note = $('#routerNote');
    if (!info) return;
    if (!r) { info.innerHTML = kvHtml([]); return; }
    if (note && r.note) note.textContent = r.note;
    if (!state.routerDirty) {
      var en = $('#routerEnabled'); if (en) en.checked = !!r.enabled;
      var u = $('#routerUrl'); if (u && document.activeElement !== u) u.value = r.url || '';
      var un = $('#routerUser'); if (un && document.activeElement !== un) un.value = r.username || '';
    }
    var pw = $('#routerPass');
    if (pw) pw.placeholder = r.authConfigured ? 'Saved - leave blank to keep' : 'Optional - leave blank for no auth';
    var st = String(r.state || 'disabled');
    var tone = st === 'ok' ? 'ok' : (st === 'idle') ? '' : (st === 'disabled' || st === 'waiting_link') ? 'warn' : 'bad';
    var label = st === 'disabled' ? 'disabled' : st.replace('_', ' ');
    if (tag) { tag.textContent = st === 'waiting_link' ? 'waiting for link' : label; tag.className = 'tag' + (tone ? ' ' + tone : ''); }
    var rows = [];
    rows.push(['Integration', r.enabled ? 'Enabled' : 'Disabled']);
    rows.push(['State', '<span class="tag' + (tone ? ' ' + tone : '') + '">' + esc(label) + '</span>']);
    rows.push(kvRow('Read-only', r.readOnly ? 'Yes - single HTTP GET only' : 'Unknown'));
    rows.push(kvRow('Configured URL', r.url ? r.url : 'Not set', true));
    if (r.enabled || r.url) {
      rows.push(kvRow('Config valid', r.configured ? 'Yes' : 'No'));
      if (r.configError) rows.push(['Config error', '<span style="color:var(--err)">' + esc(r.configError) + '</span>']);
    } else {
      rows.push(kvRow('Config valid', 'Not configured - integration disabled'));
    }
    rows.push(kvRow('HTTP status', r.httpStatus ? String(r.httpStatus) : 'No response yet', true));
    rows.push(kvRow('Last attempt', agoText(r.lastAttemptAgoSec)));
    rows.push(kvRow('Last success', agoText(r.lastSuccessAgoSec)));
    rows.push(kvRow('Poll interval', r.pollSec + ' s'));
    rows.push(kvRow('Next attempt', r.enabled ? (r.nextInSec > 0 ? 'in ' + r.nextInSec + ' s' : 'due now') : '-'));
    rows.push(kvRow('Credentials', r.authConfigured ? 'Saved on device (never shown)' : 'None'));
    if (r.error) rows.push(['Last error', '<span style="color:var(--err)">' + esc(r.error) + '</span>']);
    info.innerHTML = kvHtml(rows);
    if (body) {
      if (r.body) { body.hidden = false; body.textContent = r.body + (r.bodyTruncated ? '\n[truncated to 1024 bytes by SENTINEL]' : ''); }
      else { body.hidden = true; body.textContent = ''; }
    }
  }
  function renderScan() {
    var box = $('#wifiScan'); if (!box) return;
    var tag = $('#wifiScanTag');
    var btn = $('#scanWifiBtn');
    if (btn) {
      btn.disabled = !!state.scanBusy;
      btn.classList.toggle('busy', !!state.scanBusy);
      var sp = btn.querySelector('span'); if (sp) sp.textContent = state.scanBusy ? 'Scanning...' : 'Scan nearby Wi-Fi';
    }
    var sc = state.scan;
    if (!sc) return;
    if (sc.error && sc.state !== 'running') {
      if (tag) { tag.textContent = 'scan failed'; tag.className = 'tag bad'; }
      box.innerHTML = '<div class="empty-box"><b>Scan failed</b>' + esc(sc.error) + '</div>';
      return;
    }
    if (sc.state === 'running') {
      if (tag) { tag.textContent = 'scanning...'; tag.className = 'tag warn'; }
      box.innerHTML = '<div class="inline-state" style="margin-bottom:0"><span class="spinner"></span><span>Scan in progress on the ESP32 radio' + (sc.startedAgoSec != null && sc.startedAgoSec >= 0 ? ' (started ' + esc(fmtDur(sc.startedAgoSec)) + ' ago)' : '') + '. This panel updates when the scan finishes.</span></div>';
      return;
    }
    if (sc.state === 'failed') {
      if (tag) { tag.textContent = 'scan failed'; tag.className = 'tag bad'; }
      box.innerHTML = '<div class="empty-box"><b>Scan failed</b>The radio scan did not complete on the device. Try again in a few seconds.</div>';
      return;
    }
    if (!sc.state || sc.state === 'idle') {
      if (tag) { tag.textContent = 'no scan yet'; tag.className = 'tag'; }
      box.innerHTML = '<div class="empty-box"><b>No scan yet</b>The scan runs only when you press the button.</div>';
      return;
    }
    var nets = Array.isArray(sc.networks) ? sc.networks : [];
    if (tag) { tag.textContent = nets.length + ' of ' + (sc.totalFound != null ? sc.totalFound : nets.length) + ' networks - ' + (sc.finishedAgoSec >= 0 ? agoText(sc.finishedAgoSec) : 'done'); tag.className = 'tag'; }
    if (!nets.length) {
      box.innerHTML = '<div class="empty-box"><b>No networks found</b>The radio did not report any nearby access points.</div>';
      return;
    }
    box.innerHTML = (sc.count != null && sc.maxResults != null && sc.count >= sc.maxResults ? '<p class="note-line" style="margin:0 0 8px">' + icon('info') + '<span>Showing the first ' + esc(sc.maxResults) + ' of ' + esc(sc.totalFound) + ' networks found.</span></p>' : '')
      + nets.map(function (n) {
        var rssi = Number(n.rssi) || -100;
        var q = Math.max(0, Math.min(100, 2 * (rssi + 100)));
        var sec = String(n.security || '');
        var secured = sec.toLowerCase() !== 'open';
        return '<div class="ap-row"><b title="' + esc(n.ssid) + '">' + esc(n.ssid || '(hidden SSID)') + '</b>'
          + '<span class="tag ' + (secured ? 'ok' : 'warn') + '">' + esc(sec || 'unknown') + '</span>'
          + '<div class="ap-meta"><span>' + esc(rssi) + ' dBm</span><span>ch ' + esc(n.channel) + '</span><span class="sig"><i style="width:' + q + '%"></i></span><span>' + q + '%</span></div></div>';
      }).join('');
  }

  /* ---------- wifi ---------- */
  function renderWifi() {
    var s = state.status, dg = state.diag;
    var rows = [];
    if (s) {
      rows.push(kvRow('Access point', s.apSsid, true));
      rows.push(kvRow('AP address', s.apIp, true));
      if (dg) rows.push(kvRow('AP clients', dg.apClients));
      rows.push(['Station link', s.staConnected ? '<span class="tag ok">Connected</span>' : staTag(s.staState || (dg && dg.staState))]);
      rows.push(kvRow('Station IP', s.staConnected ? (s.staIp || '-') : '-', true));
      if (dg) rows.push(kvRow('Router RSSI', dg.connected ? (dg.rssi + ' dBm - channel ' + dg.channel) : 'No router link'));
    }
    var el = $('#wifiLink'); if (el) el.innerHTML = kvHtml(rows);
    var st = $('#staInfo'), stag = $('#staStateTag');
    if (st) {
      if (!dg) { st.innerHTML = kvHtml([]); if (stag) { stag.textContent = '--'; stag.className = 'tag'; } }
      else {
        var sn = dg.staState || 'unknown';
        if (stag) { stag.textContent = staText(sn); stag.className = 'tag' + (STA_TONE[sn] ? ' ' + STA_TONE[sn] : ''); }
        var r2 = [];
        r2.push(['State', staTag(sn) + '<span class="kv-sub">for ' + esc(fmtDur(dg.staStateForSec)) + '</span>']);
        r2.push(kvRow('Configured network', dg.staConfigured ? (dg.staSsid || '(not set)') : 'None - station mode idle', true));
        r2.push(kvRow('Connection attempts', dg.staAttempts + ' of ' + dg.staMaxAttempts + ' used this cycle'));
        if (sn === 'retry_wait' || sn === 'disconnected') r2.push(kvRow('Next attempt', dg.staRetryInSec > 0 ? 'in ' + dg.staRetryInSec + ' s' : 'now'));
        r2.push(kvRow('Backoff', dg.staBackoffSec > 0 ? dg.staBackoffSec + ' s' : '-'));
        r2.push(kvRow('Connected for', dg.connected && dg.staConnectedForSec >= 0 ? fmtDur(dg.staConnectedForSec) : '-'));
        r2.push(kvRow('Last error', dg.staLastError ? dg.staLastError : 'None'));
        r2.push(kvRow('Reconnect policy', '15 s attempt timeout - backoff 2 to 16 s - max ' + dg.staMaxAttempts + ' attempts, then waits for admin action'));
        st.innerHTML = kvHtml(r2);
      }
    }
    var rb = $('#wifiReconnectBtn');
    if (rb) { rb.disabled = !!state.reconnectBusy; rb.classList.toggle('busy', !!state.reconnectBusy); }
  }

  /* ---------- system ---------- */
  function renderSystem() {
    var s = state.status, dg = state.diag;
    var rows = [];
    if (s) {
      rows.push(kvRow('Firmware', s.name + ' v' + s.version));
      rows.push(kvRow('Chip', s.chip + (s.cpuMhz ? ' - ' + s.cpuMhz + ' MHz' : '')));
      rows.push(kvRow('Flash', s.flashMb + ' MB'));
      rows.push(kvRow('Free heap', (Math.round(Number(s.freeHeap) / 102.4) / 10) + ' KB'));
      rows.push(kvRow('Uptime', s.uptime, true));
      rows.push(kvRow('Access point', s.apSsid + ' - ' + s.apIp, true));
      rows.push(kvRow('Station IP', s.staConnected ? (s.staIp || 'connected') : 'Not connected', true));
      if (dg) rows.push(kvRow('Station MAC', dg.mac || '-', true));
      rows.push(kvRow('Honeypot connections', String(s.connections)));
      rows.push(kvRow('DNS queries', String(s.dnsQueries)));
    }
    var el = $('#sysInfo'); if (el) el.innerHTML = kvHtml(rows);
    var h = $('#healthInfo');
    if (!h) return;
    if (!s) { h.innerHTML = kvHtml([]); return; }
    var hr = [];
    hr.push(kvRow('Free heap', (Math.round(Number(s.freeHeap) / 102.4) / 10) + ' KB of internal RAM'));
    hr.push(kvRow('Lowest free heap', s.minFreeHeap != null ? ((Math.round(Number(s.minFreeHeap) / 102.4) / 10) + ' KB since boot') : 'Not reported'));
    hr.push(kvRow('PSRAM', (s.psramMb ? ((s.psramFree != null && Number(s.psramFree) > 0) ? (Math.round(Number(s.psramFree) / 1024) + ' KB free of ' + s.psramMb + ' MB') : ('Not in use - ' + s.psramMb + ' MB available')) : 'Not reported')));
    hr.push(kvRow('CPU', s.cpuMhz ? (s.cpuMhz + ' MHz') : 'Not reported'));
    hr.push(kvRow('Uptime', s.uptime, true));
    hr.push(kvRow('Flash', s.flashMb + ' MB'));
    hr.push(kvRow('Station state', staTag(s.staState || (dg && dg.staState))));
    hr.push(kvRow('AP clients', dg ? String(dg.apClients) : '-'));
    hr.push(kvRow('Device records', state.devices ? (state.devices.length + ' of ' + ((state.deviceInfo && state.deviceInfo.maxRecords) || 16) + ' slots used') : '-'));
    hr.push(kvRow('Events stored', (state.events ? state.events.length : 0) + ' of 60'));
    hr.push(kvRow('DNS listener', s.dnsEnabled ? ('Enabled - ' + (s.dnsMode === 'forward' ? 'forward' : 'sinkhole')) : 'Disabled'));
    hr.push(kvRow('Security alerts', String(s.alerts)));
    h.innerHTML = kvHtml(hr);
  }
  function renderDockBadges() {
    var ev = state.events ? state.events.length : 0;
    var alerts = state.status ? Number(state.status.alerts) || 0 : 0;
    var svcs = (state.status && Array.isArray(state.status.services)) ? state.status.services : [];
    var on = svcs.filter(function (x) { return x.enabled; }).length;
    function badge(sel, n, bad) {
      var el = $(sel); if (!el) return;
      el.hidden = !(n > 0);
      el.textContent = n > 99 ? '99+' : String(n);
      el.classList.toggle('bad', !!bad);
    }
    badge('#dockAlerts', alerts, true);
    badge('#dockEvents', ev, false);
    badge('#dockDecoys', on, false);
    badge('#dockSensors', state.sensors ? Number(state.sensors.activeAlerts || 0) : 0, true);
    var hb = $('#dockHealth');
    if (hb) {
      var hd = state.sysdiag && state.sysdiag.health ? String(state.sysdiag.health.overall || '') : '';
      hb.hidden = !(hd === 'WARNING' || hd === 'CRITICAL' || hd === 'DEGRADED');
      hb.textContent = hd === 'CRITICAL' ? '!!' : '!';
      hb.classList.toggle('bad', hd === 'CRITICAL');
    }
  }

  /* ---------- v2.3 physical security ---------- */
  var TEST_ICONS = { controller: 'cpu', memory: 'spark', wifi_ap: 'wifi', wifi_sta: 'router', http: 'globe', dns: 'route', tcp: 'layers', i2c: 'route', mpu_a: 'motion', mpu_b: 'motion', ir: 'eye', events: 'pulse', config: 'shield' };
  var TEST_TONE = { pass: 'ok', fail: 'bad', warn: 'warn', unknown: '', not_tested: '' };
  var HEALTH_TONE = { HEALTHY: 'ok', DEGRADED: 'warn', WARNING: 'warn', CRITICAL: 'bad', UNKNOWN: '' };
  function hTone(v) { return HEALTH_TONE[String(v || 'UNKNOWN').toUpperCase()] || ''; }
  function srHtml(label, value) { return '<div class="sr"><span>' + esc(label) + '</span><b>' + esc(value) + '</b></div>'; }
  function flagTag(text, tone) { return '<span class="tag' + (tone ? ' ' + tone : '') + '">' + esc(text) + '</span>'; }
  function setVal(sel, v) { var el = $(sel); if (el && document.activeElement !== el) el.value = v; }
  function mpuCardHtml(m) {
    if (!m) return '';
    var flags = [];
    if (m.moved) flags.push(flagTag('Movement', 'warn'));
    if (m.vibrating) flags.push(flagTag('Vibration', 'warn'));
    if (m.tilted) flags.push(flagTag('Tilted', 'warn'));
    if (!m.online) flags.push(flagTag('Offline', 'bad'));
    var a = m.accelG || {}, g = m.gyroDps || {};
    var tone = !m.online ? 'bad' : (flags.length ? 'warn' : 'ok');
    return '<article class="sensor-card" data-tone="' + tone + '">'
      + '<div class="sensor-head"><span class="chk-ico">' + icon('motion') + '</span><span class="sensor-title">MPU6050 ' + esc(m.id) + '</span>' + flagTag(m.online ? 'Online' : 'Offline', m.online ? 'ok' : 'bad') + '</div>'
      + '<div class="sensor-sub">' + esc(String(m.address || '0x??')) + ' &middot; WHO_AM_I 0x' + esc(Number(m.whoAmI || 0).toString(16).toUpperCase()) + ' &middot; ' + esc(m.samples || 0) + ' samples</div>'
      + '<div class="sensor-rows">'
      + srHtml('Accel x/y/z (g)', Number(a.x || 0).toFixed(2) + ' / ' + Number(a.y || 0).toFixed(2) + ' / ' + Number(a.z || 0).toFixed(2))
      + srHtml('|a| (g)', Number(a.magnitude || 0).toFixed(3))
      + srHtml('Gyro x/y/z (dps)', Number(g.x || 0).toFixed(0) + ' / ' + Number(g.y || 0).toFixed(0) + ' / ' + Number(g.z || 0).toFixed(0))
      + srHtml('Tilt', Number(m.tiltDeg || 0).toFixed(1) + ' deg')
      + srHtml('Orientation', m.orientation || 'unknown')
      + srHtml('Temperature', Number(m.temperatureC || 0).toFixed(1) + ' C')
      + srHtml('Read errors', String(m.readErrors || 0))
      + srHtml('Last sample', agoText(m.lastOkAgoSec))
      + '</div>'
      + '<div class="sensor-flags">' + (flags.length ? flags.join('') : flagTag('Quiet', 'ok')) + '</div>'
      + '</article>';
  }
  function irCardHtml(x) {
    if (!x) return '';
    var flags = [];
    if (x.detected) flags.push(flagTag('Object detected', 'warn'));
    if (x.health === 'held') flags.push(flagTag('Held > 2 min', 'warn'));
    if (x.health === 'unstable') flags.push(flagTag('Polarity unstable', 'warn'));
    var tone = (!x.detected && x.health === 'ok') ? 'ok' : 'warn';
    return '<article class="sensor-card" data-tone="' + tone + '">'
      + '<div class="sensor-head"><span class="chk-ico">' + icon('eye') + '</span><span class="sensor-title">HW-201 IR</span>' + flagTag(x.detected ? 'Detected' : 'Clear', x.detected ? 'warn' : 'ok') + '</div>'
      + '<div class="sensor-sub">GPIO ' + esc(x.pin) + ' &middot; active-' + esc(x.activeLevel || 'low') + ' &middot; polarity ' + esc(String(x.polarityMode || 'auto').replace('_', '-')) + '</div>'
      + '<div class="sensor-rows">'
      + srHtml('Detections', String(x.detections || 0))
      + srHtml('Clears', String(x.clears || 0))
      + srHtml('Last detection', agoText(x.lastDetectAgoSec))
      + srHtml('Held for', x.heldSec ? fmtDur(x.heldSec) : '-')
      + srHtml('Raw pin level', x.raw || '-')
      + srHtml('Alert cooldown', String(x.cooldownSec || 0) + ' s')
      + '</div>'
      + '<div class="sensor-flags">' + (flags.length ? flags.join('') : flagTag('No presence', 'ok')) + '</div>'
      + '</article>';
  }
  function renderSensors() {
    var s = state.sensors, grid = $('#sensorGrid'), tag = $('#sensorTag');
    var form = $('#sensorForm');
    if (!grid) return;
    if (!s) {
      grid.innerHTML = '<div class="empty-box"><b>Waiting for device</b>Sensor readings appear after the first refresh.</div>';
      return;
    }
    var mpus = Array.isArray(s.mpu) ? s.mpu : [];
    grid.innerHTML = mpuCardHtml(mpus[0]) + mpuCardHtml(mpus[1]) + irCardHtml(s.ir);
    if (tag) {
      var online = Number(s.online || 0), total = Number(s.total || (mpus.length + 1));
      tag.textContent = online + ' of ' + total + ' online';
      tag.className = 'tag' + (online >= total ? ' ok' : (online > 0 ? ' warn' : ' bad'));
    }
    var notice = $('#sensorNotice');
    if (notice) {
      var missing = [];
      mpus.forEach(function (m) { if (m && !m.online) missing.push('MPU6050 ' + m.id); });
      if (missing.length) {
        notice.className = 'inline-state warn';
        $('#sensorNoticeText').textContent = missing.join(', ') + ' not responding. The firmware retries the IMU every 5 s and keeps the other sensors running. Check 3V3, GND, SDA (GPIO 4), SCL (GPIO 5) and the AD0 address strap.';
      } else {
        notice.className = 'inline-state';
        $('#sensorNoticeText').textContent = 'Motion, tilt, vibration and infrared presence are sampled from the board\'s own sensors. The loop polls the IMUs at 10 Hz and the IR pin every 10 ms without adding a task or blocking the web server.';
      }
    }
    var cfg = s.config || {};
    if (form && !state.sensorFormTouched) {
      setVal('#cfgMove', Number(cfg.movementG != null ? cfg.movementG : 0.08).toFixed(2));
      setVal('#cfgVib', Number(cfg.vibrationG != null ? cfg.vibrationG : 0.25).toFixed(2));
      setVal('#cfgTilt', String(cfg.tiltDeg != null ? cfg.tiltDeg : 25));
      setVal('#cfgIrCd', String(cfg.irCooldownSec != null ? cfg.irCooldownSec : 30));
      setVal('#cfgIrPol', String(cfg.irPolarityMode != null ? cfg.irPolarityMode : -1));
    }
    var cfgTag = $('#sensorCfgTag');
    if (cfgTag) { cfgTag.textContent = 'saved on device'; cfgTag.className = 'tag'; }
    /* recent SENSOR events from the shared event log */
    var box = $('#sensorEvents'), evTag = $('#sensorEvTag');
    var evs = (state.events || []).filter(function (e) { return e && (e.type === 'SENSOR' || e.type === 'SENSOR_CONFIG'); }).slice().reverse();
    if (evTag) evTag.textContent = evs.length + ' shown';
    if (box) {
      if (!evs.length) box.innerHTML = '<div class="empty-box"><b>No sensor events yet</b>Events appear when a sensor detects motion, tilt, vibration or presence.</div>';
      else {
        box.innerHTML = evs.slice(0, 8).map(function (e) {
          var sev = String(e.severity || 'INFO').toUpperCase();
          var t = sev === 'WARN' ? 'warn' : (sev === 'HIGH' ? 'bad' : '');
          return '<div class="recent-row"><span class="tag' + (t ? ' ' + t : '') + '">' + esc(sev) + '</span><span class="rr-dom">' + esc(e.detail || '') + '</span><span class="rr-when">' + esc(e.time || '') + '</span><span class="rr-src">' + esc(String(e.source || '') + ' - ' + String(e.type || '')) + '</span></div>';
        }).join('');
      }
    }
  }
  function saveSensor(e) {
    if (e) e.preventDefault();
    if (state.sensorSaving) return;
    var move = parseFloat(($('#cfgMove') || {}).value), vib = parseFloat(($('#cfgVib') || {}).value);
    var tilt = parseInt(($('#cfgTilt') || {}).value, 10), cd = parseInt(($('#cfgIrCd') || {}).value, 10), pol = parseInt(($('#cfgIrPol') || {}).value, 10);
    if (!(move >= 0.03 && move <= 1)) { setMsg('#sensorFormMsg', 'Movement must be between 0.03 and 1 g.', 'err'); showToast('Movement must be between 0.03 and 1 g.', 'warn', 'Check the form'); return; }
    if (!(vib >= 0.05 && vib <= 2)) { setMsg('#sensorFormMsg', 'Vibration must be between 0.05 and 2 g.', 'err'); showToast('Vibration must be between 0.05 and 2 g.', 'warn', 'Check the form'); return; }
    if (!(tilt >= 5 && tilt <= 80)) { setMsg('#sensorFormMsg', 'Tilt must be between 5 and 80 degrees.', 'err'); showToast('Tilt must be between 5 and 80 degrees.', 'warn', 'Check the form'); return; }
    if (!(cd >= 1 && cd <= 3600)) { setMsg('#sensorFormMsg', 'IR cooldown must be between 1 and 3600 seconds.', 'err'); showToast('IR cooldown must be between 1 and 3600 seconds.', 'warn', 'Check the form'); return; }
    state.sensorSaving = true;
    var btn = $('#saveSensorBtn'); if (btn) { btn.disabled = true; btn.classList.add('busy'); }
    api('/api/sensors/config', { method: 'POST', auth: true, body: JSON.stringify({ movementG: move, vibrationG: vib, tiltDeg: tilt, irCooldownSec: cd, irPolarityMode: pol }) })
      .then(function (data) {
        state.sensors = data; state.sensorsFetched = true; state.sensorFormTouched = false;
        setMsg('#sensorFormMsg', 'Thresholds saved to NVS and applied.', '');
        showToast('Sensor thresholds saved and applied.', 'success', 'Physical security');
        renderSensors();
        return refresh({ force: true });
      }, function (err) {
        var msg = apiMsg(err);
        setMsg('#sensorFormMsg', msg, 'err');
        showToast(msg, 'error', 'Could not save thresholds');
      }).then(function () {
        state.sensorSaving = false;
        if (btn) { btn.disabled = false; btn.classList.remove('busy'); }
      });
  }

  /* ---------- v2.3 system diagnostics ---------- */
  function renderSysDiag() {
    var d = state.sysdiag, grid = $('#healthGrid'), list = $('#testList');
    if (!grid || !list) return;
    if (!d) {
      grid.innerHTML = '<div class="empty-box"><b>Waiting for device</b>Health summary appears after the first refresh.</div>';
      list.innerHTML = '<div class="empty-box"><b>Waiting for device</b>Test results appear after the first refresh.</div>';
      return;
    }
    var hs = d.health || {};
    var overTag = $('#sysOverallTag');
    if (overTag) { overTag.textContent = hs.overall || 'UNKNOWN'; overTag.className = 'tag ' + hTone(hs.overall); }
    var cells = [['controller', 'Controller'], ['memory', 'Memory'], ['wifi', 'Wi-Fi'], ['http', 'HTTP / API'], ['network', 'Network'], ['tcp', 'TCP decoys'], ['sensors', 'Sensors'], ['storage', 'Storage']];
    grid.innerHTML = cells.map(function (c) {
      var v = String(hs[c[0]] || 'UNKNOWN').toUpperCase();
      return '<div class="health-cell" data-tone="' + hTone(v) + '"><em>' + esc(c[1]) + '</em><b>' + esc(v) + '</b></div>';
    }).join('');
    var tests = Array.isArray(d.tests) ? d.tests : [];
    var counts = { pass: 0, fail: 0, warn: 0, unknown: 0, not_tested: 0 };
    list.innerHTML = tests.map(function (t) {
      var r = String(t.result || 'not_tested');
      if (counts[r] != null) counts[r]++;
      var when = t.agoSec >= 0 ? agoText(t.agoSec) : 'never';
      return '<div class="test-row" data-tone="' + (TEST_TONE[r] || '') + '">'
        + '<span class="test-ico">' + icon(TEST_ICONS[t.key] || 'check') + '</span>'
        + '<span class="test-name">' + esc(t.name || t.key) + '</span>'
        + '<span class="test-when">' + esc(when) + '</span>'
        + '<span class="test-detail">' + esc(t.detail || '') + '</span>'
        + '</div>';
    }).join('');
    var tt = $('#sysTestsTag');
    if (tt) {
      var parts = [];
      if (counts.pass) parts.push(counts.pass + ' pass');
      if (counts.warn) parts.push(counts.warn + ' warn');
      if (counts.fail) parts.push(counts.fail + ' fail');
      if (!counts.pass && !counts.warn && !counts.fail) { tt.textContent = 'not run yet'; tt.className = 'tag'; }
      else { tt.textContent = parts.join(' - '); tt.className = 'tag' + (counts.fail ? ' bad' : (counts.warn ? ' warn' : ' ok')); }
    }
    var msg = $('#sysDiagMsg');
    if (msg) {
      var last = d.testsRunAgoSec >= 0 ? ('Last suite: ' + agoText(d.testsRunAgoSec) + '. ') : 'No test suite has run yet. ';
      msg.textContent = last + 'Startup runs controller, memory, Wi-Fi AP, HTTP, I2C, both IMUs, IR, event and configuration checks. "Run all tests" also covers station link, DNS and decoy listeners; it requires the administrator login and never writes configuration or restarts the device.';
    }
    var btn = $('#runSysDiagBtn');
    if (btn) { btn.disabled = !!state.sysdiagBusy; btn.classList.toggle('busy', !!state.sysdiagBusy); }
    var ct = $('#sysCounters'); var c = d.http || {}, ev = d.events || {}, st = d.storage || {}, se = d.sensors || {}, wf = d.wifi || {};
    if (ct) {
      ct.innerHTML = kvHtml([
        kvRow('HTTP requests', String(c.requests != null ? c.requests : 0)),
        kvRow('HTTP failures', (c.failures != null ? c.failures : 0) + ' (' + (c.failurePct != null ? c.failurePct : 0) + '%)'),
        kvRow('Not found (404)', String(c.notFound != null ? c.notFound : 0)),
        kvRow('Events stored', (ev.stored != null ? ev.stored : 0) + ' of ' + (ev.capacity != null ? ev.capacity : 60)),
        kvRow('Events WARN / HIGH', (ev.warn != null ? ev.warn : 0) + ' / ' + (ev.errors != null ? ev.errors : 0)),
        kvRow('Event overwrites', String(ev.overwrites != null ? ev.overwrites : 0)),
        kvRow('Station reconnects', String(wf.reconnects != null ? wf.reconnects : 0)),
        kvRow('Failed station attempts', String(wf.failedAttempts != null ? wf.failedAttempts : 0)),
        kvRow('I2C / sensor read errors', (se.i2cErrors != null ? se.i2cErrors : 0) + ' / ' + (se.readFailures != null ? se.readFailures : 0)),
        kvRow('Sensor init failures', String(se.initFailures != null ? se.initFailures : 0)),
        kvRow('NVS loads / saves', (st.loads != null ? st.loads : 0) + ' / ' + (st.saves != null ? st.saves : 0)),
        kvRow('NVS errors', String(st.errors != null ? st.errors : 0)),
        kvRow('Last NVS save', agoText(st.lastSaveAgoSec))
      ]);
    }
    var ctl = d.controller || {};
    var hw = $('#sysHw');
    if (hw) {
      hw.innerHTML = kvHtml([
        kvRow('Firmware', ctl.firmware || ('SENTINEL v' + (d.version || '?'))),
        kvRow('Chip', (ctl.chip || '-') + ' rev ' + (ctl.revision != null ? ctl.revision : '?') + ' - ' + (ctl.cores != null ? ctl.cores : '?') + ' core(s)'),
        kvRow('CPU clock', (ctl.cpuMhz != null ? ctl.cpuMhz : '-') + ' MHz'),
        kvRow('Flash / PSRAM', (ctl.flashMb != null ? ctl.flashMb : '-') + ' MB / ' + (ctl.psramMb ? (ctl.psramMb + ' MB') : 'not active')),
        kvRow('Heap free', Math.round(Number(ctl.heapFree || 0) / 102.4) / 10 + ' KB'),
        kvRow('Heap largest block', Math.round(Number(ctl.heapLargest || 0) / 102.4) / 10 + ' KB'),
        kvRow('Heap lowest since boot', Math.round(Number(ctl.heapMinFree || 0) / 102.4) / 10 + ' KB'),
        kvRow('Reset reason', ctl.resetReason || '-'),
        kvRow('Uptime', fmtDur(d.uptimeSec || 0))
      ]);
    }
    var cTag = $('#sysCountersTag'); if (cTag) { cTag.textContent = 'since boot'; cTag.className = 'tag'; }
    var hTag = $('#sysHwTag'); if (hTag) { hTag.textContent = (d.version ? 'v' + d.version : '--'); hTag.className = 'tag'; }
  }
  function runSysDiag() {
    if (state.sysdiagBusy) return;
    state.sysdiagBusy = true;
    renderSysDiag();
    api('/api/sysdiag/run', { method: 'POST', auth: true, body: '{}' })
      .then(function (data) {
        state.sysdiag = data; state.sysdiagFetched = true;
        showToast('Diagnostic tests finished.', 'success', 'System diagnostics');
        renderSysDiag();
      }, function (err) {
        showToast(apiMsg(err), 'error', 'Diagnostic run failed');
      }).then(function () {
        state.sysdiagBusy = false;
        renderSysDiag();
      });
  }
  function ensureViewData() {
    if (state.status) refresh({ force: true });
  }

  /* ---------- actions ---------- */
  function errText(e) { return String(e && e.message ? e.message : e); }
  function apiMsg(e, fallback) {
    if (e && e.data && typeof e.data === 'object' && e.data.error) return String(e.data.error);
    return errText(e || fallback);
  }
  function toggleService(index, enable) {
    if (state.busyService[index]) return;
    var svcs = (state.status && Array.isArray(state.status.services)) ? state.status.services : [];
    var svc = null;
    svcs.forEach(function (x) { if (Number(x.index) === index) svc = x; });
    var name = svc ? svc.name : ('Service #' + index);
    state.busyService[index] = true; renderDecoys();
    api('/api/services', { method: 'POST', auth: true, body: JSON.stringify({ index: index, enabled: !!enable }) })
      .then(function () {
        showToast(name + (enable ? ' enabled' : ' disabled') + (svc ? ' on port ' + svc.port : '') + '.', 'success', 'Decoy updated');
        return refresh({ force: true });
      }, function (err) {
        showToast(errText(err), 'error', 'Decoy update failed');
      })
      .then(function () { state.busyService[index] = false; renderDecoys(); });
  }
  function saveWifi(e) {
    if (e) e.preventDefault();
    if (state.saving) return;
    var ssidEl = $('#ssid'), passEl = $('#pass');
    var ssid = ssidEl.value.trim(), pass = passEl.value;
    ssidEl.value = ssid;
    if (ssid.length > 32 || pass.length > 63 || (ssid.length > 0 && pass.length > 0 && pass.length < 8)) {
      setMsg('#saveMsg', 'SSID max 32; password must be empty or 8-63 characters.', 'err');
      showToast('SSID max 32; password must be empty or 8-63 characters.', 'warn', 'Check the form');
      return;
    }
    var btn = $('#saveWifiBtn');
    state.saving = true;
    if (btn) { btn.disabled = true; btn.classList.add('busy'); }
    api('/api/config', { method: 'POST', auth: true, body: JSON.stringify({ ssid: ssid, password: pass }) })
      .then(function () {
        passEl.value = '';
        setMsg('#saveMsg', 'Saved. The station state machine is reconnecting' + (ssid ? ' to "' + ssid + '"' : ' (station mode cleared)') + '.', 'ok');
        showToast('Wi-Fi settings saved; the station is reconnecting.', 'success', 'Saved');
        return refresh({ force: true });
      }, function (err) {
        var m = errText(err);
        setMsg('#saveMsg', 'Save failed: ' + m, 'err');
        showToast(m, 'error', 'Save failed');
      })
      .then(function () { state.saving = false; if (btn) { btn.disabled = false; btn.classList.remove('busy'); } });
  }
  function reconnectStation() {
    if (state.reconnectBusy) return;
    state.reconnectBusy = true; renderWifi();
    api('/api/wifi/reconnect', { method: 'POST', auth: true, body: '{}' }).then(function (r) {
      var t = 'Reconnect scheduled' + (r && r.state ? ' (state: ' + staText(r.state).toLowerCase() + ')' : '') + '. The state machine retries the saved network with bounded backoff.';
      setMsg('#wifiReconnectMsg', t, 'ok');
      showToast(t, 'success', 'Station reconnect');
      return refresh({ force: true });
    }, function (err) {
      var m = apiMsg(err);
      setMsg('#wifiReconnectMsg', 'Reconnect failed: ' + m, 'err');
      showToast(m, 'error', 'Station reconnect');
    }).then(function () { state.reconnectBusy = false; renderWifi(); });
  }
  function runChecks() {
    if (state.diagBusy) return;
    state.diagBusy = true; renderChecks();
    setMsg('#checksMsg', 'Requesting a manual check cycle...', '');
    api('/api/diagnostics/run', { method: 'POST', body: '{}' }).then(function (r) {
      if (r && r.started) { setMsg('#checksMsg', 'Check cycle started on the device; results update on the next refresh.', 'ok'); showToast('Connectivity checks started.', 'success', 'Checks'); }
      else if (r && r.reason === 'already_running') { setMsg('#checksMsg', 'Checks are already running.', ''); }
      else if (r && r.reason === 'wifi_scan_running') { setMsg('#checksMsg', 'A Wi-Fi scan is running on the radio; checks start once it finishes.', 'err'); showToast('A Wi-Fi scan is running - try again when it finishes.', 'warn', 'Checks'); }
      else if (r && r.reason === 'station_not_connected') { setMsg('#checksMsg', 'Station is not connected to the router, so there is nothing to check yet.', 'err'); showToast('Station is not connected - nothing to check yet.', 'warn', 'Checks'); }
      else { setMsg('#checksMsg', 'The device did not start the checks.', ''); }
      return refresh({ force: true });
    }, function (err) {
      var m = apiMsg(err);
      if (err && err.status === 429) m = 'Manual checks are rate limited - ' + m.replace(/^HTTP 429 - /, '') + '.';
      setMsg('#checksMsg', m, 'err');
      showToast(m, 'error', 'Checks');
    }).then(function () { state.diagBusy = false; renderChecks(); });
  }
  function parsePorts(str) {
    var raw = String(str || '').trim();
    if (!raw) return { error: 'Enter at least one TCP port (for example 80,443).' };
    var parts = raw.split(/[\s,;]+/).filter(function (s) { return s.length > 0; });
    if (!parts.length) return { error: 'Enter at least one TCP port (for example 80,443).' };
    if (parts.length > 5) return { error: 'At most 5 ports per check.' };
    var out = [];
    for (var i = 0; i < parts.length; i++) {
      if (!/^\d{1,5}$/.test(parts[i])) return { error: 'Port "' + parts[i] + '" is not valid - use a number from 1 to 65535.' };
      var n = Number(parts[i]);
      if (n < 1 || n > 65535) return { error: 'Port ' + n + ' is out of range - use 1 to 65535.' };
      if (out.indexOf(n) < 0) out.push(n);
    }
    return { ports: out };
  }
  function startPortCheck(e) {
    if (e) e.preventDefault();
    if (state.portBusy || (state.portScan && state.portScan.state === 'running')) return;
    var ipEl = $('#portIp'), portsEl = $('#portPorts');
    var ip = String(ipEl ? ipEl.value : '').trim();
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
    var ipOk = !!m && Number(m[1]) <= 255 && Number(m[2]) <= 255 && Number(m[3]) <= 255 && Number(m[4]) <= 255;
    if (!ipOk) { setMsg('#portScanMsg', 'Enter a valid IPv4 address such as 192.168.1.50.', 'err'); showToast('Enter a valid IPv4 address.', 'warn', 'Port check'); return; }
    var pr = parsePorts(portsEl ? portsEl.value : '');
    if (pr.error) { setMsg('#portScanMsg', pr.error, 'err'); showToast(pr.error, 'warn', 'Port check'); return; }
    state.portBusy = true; state.portPollN = 0;
    state.portScan = {
      state: 'running', ip: ip, startedAgoSec: 0, finishedAgoSec: -1, error: '',
      results: pr.ports.map(function (p) { return { port: p, state: 'pending', latencyMs: 0 }; })
    };
    renderPortScan();
    setMsg('#portScanMsg', 'Port check started on the device. Results update automatically.', '');
    api('/api/diagnostics/portscan', { method: 'POST', auth: true, body: JSON.stringify({ ip: ip, ports: pr.ports }) }).then(function (r) {
      if (r && r.state === 'running') { pollPortScan(); return; }
      state.portBusy = false;
      state.portScan = { state: 'done', ip: ip, startedAgoSec: 0, finishedAgoSec: -1, error: 'The device did not start the port check.', results: [] };
      renderPortScan();
      setMsg('#portScanMsg', 'The device did not start the port check.', 'err');
    }, function (err) {
      state.portBusy = false;
      var msg = apiMsg(err);
      state.portScan = { state: 'done', ip: ip, startedAgoSec: 0, finishedAgoSec: -1, error: msg, results: [] };
      renderPortScan();
      setMsg('#portScanMsg', msg, 'err');
      showToast(msg, 'error', 'Port check');
    });
  }
  function pollPortScan() {
    clearTimeout(state.portPoll);
    api('/api/diagnostics/portscan').then(function (j) {
      if (!j) throw new Error('Empty port check response');
      if (j.state === 'running') {
        state.portPollN = (state.portPollN || 0) + 1;
        if (state.portPollN > 75) {
          state.portBusy = false;
          state.portScan = { state: 'done', ip: j.ip || '', startedAgoSec: 0, finishedAgoSec: -1, error: 'The port check did not finish in time.', results: j.results || [] };
          renderPortScan();
          setMsg('#portScanMsg', 'The port check did not finish in time.', 'err');
          return;
        }
        state.portScan = j; state.portBusy = true;
        renderPortScan();
        state.portPoll = setTimeout(pollPortScan, 700);
        return;
      }
      state.portBusy = false;
      state.portScan = j;
      renderPortScan();
      var res = Array.isArray(j.results) ? j.results : [];
      if (j.error) {
        setMsg('#portScanMsg', 'Port check finished with an error: ' + j.error, 'err');
        showToast(j.error, 'error', 'Port check');
      } else {
        var open = res.filter(function (r) { return r.state === 'open'; }).length;
        var t = 'Port check finished: ' + open + ' open of ' + res.length + ' checked on ' + (j.ip || '-') + '.';
        setMsg('#portScanMsg', t, 'ok');
        showToast(t, 'success', 'Port check');
      }
    }, function () {
      state.portPollN = (state.portPollN || 0) + 1;
      if (state.portPollN > 12) {
        state.portBusy = false;
        state.portScan = { state: 'done', ip: '', startedAgoSec: 0, finishedAgoSec: -1, error: 'Lost contact with the device during the port check.', results: [] };
        renderPortScan();
        return;
      }
      state.portPoll = setTimeout(pollPortScan, 1200);
    });
  }
  function fetchPortScan() {
    if (state.portFetched) return;
    state.portFetched = true;
    api('/api/diagnostics/portscan').then(function (j) {
      if (!j) return;
      if (j.state === 'running') { state.portPollN = 0; state.portBusy = true; state.portScan = j; renderPortScan(); pollPortScan(); }
      else if (j.state === 'done' && !state.portScan) { state.portScan = j; renderPortScan(); }
    }, function () { state.portFetched = false; });
  }
  function scanWifi() {
    if (state.scanBusy) return Promise.resolve();
    state.scanBusy = true; state.scanPollN = 0;
    state.scan = { state: 'running', startedAgoSec: 0, finishedAgoSec: -1 };
    renderScan();
    return api('/api/wifi/scan', { method: 'POST', body: '{}' }).then(function () {
      pollScan();
    }, function (err) {
      if (err && err.status === 409) { pollScan(); return; }
      state.scanBusy = false;
      var m;
      if (err && err.status === 429) {
        var ra = err.data && err.data.retryAfterSec != null ? err.data.retryAfterSec : null;
        m = 'Wi-Fi scan rate limited' + (ra != null ? ' - try again in ' + ra + ' s.' : ' - try again in a few seconds.');
      } else m = apiMsg(err);
      state.scan = { state: 'failed', error: m };
      renderScan();
      showToast(m, 'error', 'Wi-Fi scan');
    });
  }
  function pollScan() {
    clearTimeout(state.scanPoll);
    state.scanBusy = true;
    api('/api/wifi/scan').then(function (j) {
      if (!j) throw new Error('Empty scan response');
      if (j.state === 'running') {
        state.scanPollN = (state.scanPollN || 0) + 1;
        if ((j.startedAgoSec != null && j.startedAgoSec > 45) || state.scanPollN > 80) {
          state.scanBusy = false;
          state.scan = { state: 'failed', error: 'The device did not finish the scan in time.' };
          renderScan();
          showToast('Wi-Fi scan timed out.', 'error', 'Wi-Fi scan');
          return;
        }
        state.scan = j; state.scanBusy = true;
        renderScan();
        state.scanPoll = setTimeout(pollScan, 600);
        return;
      }
      state.scanBusy = false;
      state.scan = j;
      if (state.scan.state !== 'failed' && state.scan.state !== 'done') state.scan.state = 'done';
      renderScan();
      if (state.scan.state === 'failed') showToast('The radio scan failed on the device.', 'error', 'Wi-Fi scan');
      else {
        var n = Array.isArray(j.networks) ? j.networks.length : 0;
        showToast('Scan finished: ' + n + ' network' + (n === 1 ? '' : 's') + ' found.', 'success', 'Wi-Fi scan');
      }
    }, function (err) {
      state.scanPollN = (state.scanPollN || 0) + 1;
      if (state.scanPollN > 12) {
        state.scanBusy = false;
        state.scan = { state: 'failed', error: errText(err) };
        renderScan();
        return;
      }
      state.scanPoll = setTimeout(pollScan, 1000);
    });
  }
  function fetchScanState() {
    if (state.scanFetched) return;
    state.scanFetched = true;
    api('/api/wifi/scan').then(function (j) {
      if (!j) return;
      if (j.state === 'running') { state.scanPollN = 0; state.scanBusy = true; state.scan = j; renderScan(); pollScan(); }
      else if ((j.state === 'done' || j.state === 'failed') && !state.scan) { state.scan = j; renderScan(); }
    }, function () { state.scanFetched = false; });
  }
  function ensureAux() {
    if (!state.status) return;
    fetchScanState();
    fetchPortScan();
  }
  function saveDns(e) {
    if (e) e.preventDefault();
    if (state.dnsSaving) return;
    var en = $('#dnsEnabledInput');
    var sel = $('.seg input[name="dnsmode"]:checked');
    var up = $('#dnsUpstream');
    var body = { enabled: !!(en && en.checked), mode: sel ? sel.value : 'sinkhole', upstream: up ? up.value.trim() : '' };
    var mu = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(body.upstream);
    if (body.upstream && (!mu || Number(mu[1]) > 255 || Number(mu[2]) > 255 || Number(mu[3]) > 255 || Number(mu[4]) > 255)) {
      setMsg('#dnsFormMsg', 'Upstream must be an IPv4 address or empty for DHCP DNS.', 'err');
      showToast('Upstream must be an IPv4 address or empty.', 'warn', 'DNS settings');
      return;
    }
    state.dnsSaving = true;
    var btn = $('#saveDnsBtn'); if (btn) { btn.disabled = true; btn.classList.add('busy'); }
    setMsg('#dnsFormMsg', 'Saving DNS settings to the device...', '');
    api('/api/dns/config', { method: 'POST', auth: true, body: JSON.stringify(body) }).then(function (resp) {
      state.dnsDirty = false;
      if (resp && resp.enabled != null) state.dns = resp;
      renderDns();
      var st = state.dns ? state.dns.state : '';
      var text = !body.enabled ? 'Saved - DNS listener disabled.'
        : st === 'error' ? ('Saved, but the listener could not bind: ' + (state.dns.bindError || 'unknown error') + '.')
          : st === 'forward' ? 'Saved - DNS forwarding proxy is active.'
            : 'Saved - DNS sinkhole is active.';
      setMsg('#dnsFormMsg', text, st === 'error' ? 'err' : 'ok');
      showToast(text, st === 'error' ? 'warn' : 'success', 'DNS settings');
      return refresh({ force: true });
    }, function (err) {
      var m = apiMsg(err);
      setMsg('#dnsFormMsg', 'Save failed: ' + m, 'err');
      showToast(m, 'error', 'DNS settings');
    }).then(function () { state.dnsSaving = false; if (btn) { btn.disabled = false; btn.classList.remove('busy'); } });
  }
  function saveRouter(e) {
    if (e) e.preventDefault();
    if (state.routerSaving) return;
    var en = $('#routerEnabled'), urlEl = $('#routerUrl'), userEl = $('#routerUser'), passEl = $('#routerPass');
    var body = { enabled: !!(en && en.checked), url: urlEl ? urlEl.value.trim() : '', username: userEl ? userEl.value.trim() : '' };
    if (passEl && passEl.value.length > 0) body.password = passEl.value;
    state.routerSaving = true;
    var btn = $('#saveRouterBtn'); if (btn) { btn.disabled = true; btn.classList.add('busy'); }
    setMsg('#routerMsg', 'Saving router API settings to the device...', '');
    api('/api/router/config', { method: 'POST', auth: true, body: JSON.stringify(body) }).then(function () {
      state.routerDirty = false;
      if (passEl) passEl.value = '';
      setMsg('#routerMsg', 'Saved. The password is stored on the device and is never shown again.', 'ok');
      showToast('Router API settings saved.', 'success', 'Router API');
      return refresh({ force: true });
    }, function (err) {
      var m = apiMsg(err);
      setMsg('#routerMsg', 'Save failed: ' + m, 'err');
      showToast(m, 'error', 'Router API');
    }).then(function () { state.routerSaving = false; if (btn) { btn.disabled = false; btn.classList.remove('busy'); } });
  }
  function exportEvents() {
    api('/api/events').then(function (d) {
      var blob = new Blob([JSON.stringify(d, null, 2)], { type: 'application/json' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url; a.download = 'sentinel-events.json';
      document.body.append(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
      var n = d && Array.isArray(d.events) ? d.events.length : 0;
      showToast('Exported ' + n + ' event' + (n === 1 ? '' : 's') + ' as sentinel-events.json.', 'success', 'Export ready');
    }, function (err) {
      showToast(errText(err), 'error', 'Export failed');
    });
  }
  function doClearEvents() {
    return api('/api/events/clear', { method: 'POST', auth: true, body: '{}' }).then(function () {
      showToast('Event history cleared on the device.', 'success', 'Events cleared');
      return refresh({ force: true });
    }, function (err) {
      showToast(errText(err), 'error', 'Clear failed');
    });
  }
  function rebootSent() {
    state.rebooting = true;
    setSysNote('Reboot requested. The device is restarting; this page reconnects automatically when it answers again.');
    showToast('Reboot requested. Waiting for the device to come back...', 'info', 'Rebooting');
    renderStatusPill();
    setTimeout(function () { refresh({ force: true }); }, 2500);
  }
  function doReboot() {
    return api('/api/reboot', { method: 'POST', auth: true, body: '{}' }).then(function () {
      rebootSent();
    }, function (err) {
      var m = errText(err);
      if (/cancel/i.test(m) || /^HTTP \d/.test(m)) { showToast(m, 'error', 'Reboot not sent'); }
      else rebootSent();
    });
  }
  function bindConfirm(btn, labelEl, action) {
    if (!btn) return;
    var timer = 0;
    var orig = labelEl ? labelEl.textContent : '';
    function disarm() { clearTimeout(timer); btn.classList.remove('armed'); if (labelEl) labelEl.textContent = orig; }
    btn.addEventListener('click', function () {
      if (btn.classList.contains('armed')) {
        disarm(); btn.disabled = true;
        Promise.resolve(action()).then(function () { btn.disabled = false; }, function () { btn.disabled = false; });
        return;
      }
      btn.classList.add('armed');
      if (labelEl) labelEl.textContent = 'Click again to confirm';
      showToast('Click the button again within a few seconds to confirm.', 'warn', 'Confirm action');
      timer = setTimeout(disarm, 3500);
    });
  }

  /* ---------- settings apply ---------- */
  function applySettings() {
    var root = document.documentElement;
    root.dataset.theme = S.theme;
    root.dataset.motion = motionReduced() ? 'reduce' : 'full';
    root.dataset.water = S.water;
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', S.theme === 'dark' ? '#1A1D46' : '#F4F0EB');
    var tt = $('#themeToggle');
    if (tt) tt.setAttribute('aria-label', S.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
    $$('.seg input[name="theme"]').forEach(function (r) { r.checked = r.value === S.theme; r.parentElement.classList.toggle('on', r.checked); });
    $$('.seg input[name="water"]').forEach(function (r) { r.checked = r.value === S.water; r.parentElement.classList.toggle('on', r.checked); });
    var rm = $('#setReduceMotion'); if (rm) rm.checked = S.reduceMotion;
    Water.refresh();
  }
  function toggleTheme() {
    S.theme = S.theme === 'dark' ? 'light' : 'dark';
    saveSettings(); applySettings();
    showToast('Theme set to ' + S.theme + '.', 'info', 'Interface');
  }
  function cycleWater() {
    var order = ['subtle', 'full', 'off'];
    S.water = order[(order.indexOf(S.water) + 1) % order.length];
    saveSettings(); applySettings();
    showToast('Water layer: ' + S.water + '.', 'info', 'Interface');
  }

  /* ---------- command palette ---------- */
  var paletteEl = null, paletteSel = 0, paletteList = [], paletteInput = null, paletteBoxList = null;
  function paletteItems(q) {
    var items = [];
    function add(group, label, sub, ic, run) { items.push({ group: group, label: label, sub: sub, icon: ic, run: run }); }
    add('Actions', 'Refresh telemetry', 'GET status, events, DNS, devices, diagnostics and router now', 'refresh', function () { refresh({ force: true, notify: true }); });
    add('Actions', 'Run connectivity checks now', 'POST /api/diagnostics/run and opens Link diagnostics', 'play', function () { setView('networkView'); runChecks(); });
    add('Actions', 'Check a device port', 'Local TCP check - opens the port check form', 'radar', function () {
      setView('networkView');
      var el = $('#portIp'); if (el) { el.focus(); try { el.scrollIntoView({ block: 'center' }); } catch (e) {} }
    });
    add('Actions', 'Scan nearby Wi-Fi', 'Starts an async scan (POST /api/wifi/scan) and opens Link diagnostics', 'radar', function () { setView('networkView'); scanWifi(); });
    add('Actions', 'Open read-only router API', 'Optional single HTTP GET integration - disabled by default', 'router', function () {
      setView('networkView');
      var el = $('#routerForm'); if (el) { try { el.scrollIntoView({ block: 'center' }); } catch (e) {} }
    });
    add('Actions', 'Export events', 'Download sentinel-events.json from /api/events', 'download', exportEvents);
    add('Actions', 'Toggle theme', S.theme === 'dark' ? 'Dark -> light' : 'Light -> dark', 'theme', toggleTheme);
    add('Actions', 'Cycle water layer', 'Currently ' + S.water + ' (subtle -> full -> off)', 'drop', cycleWater);
    VIEWS.forEach(function (v) { add('Go to', v.label, '#' + v.hash + '  -  Alt ' + (VIEWS.indexOf(v) + 1), v.icon, function () { setView(v.id); }); });
    if (!q) return items;
    return items.filter(function (a) { return (a.group + ' ' + a.label + ' ' + a.sub).toLowerCase().indexOf(q) >= 0; });
  }
  function renderPalette() {
    if (!paletteBoxList || !paletteInput) return;
    paletteList = paletteItems(paletteInput.value.trim().toLowerCase());
    if (paletteSel >= paletteList.length) paletteSel = Math.max(0, paletteList.length - 1);
    if (!paletteList.length) { paletteBoxList.innerHTML = '<div class="palette-empty">No matching commands.</div>'; return; }
    var html = '', lastGroup = '';
    paletteList.forEach(function (it, i) {
      if (it.group !== lastGroup) { lastGroup = it.group; html += '<div class="palette-group">' + esc(it.group) + '</div>'; }
      var sel = i === paletteSel;
      html += '<button class="palette-item' + (sel ? ' sel' : '') + '" type="button" role="option" data-i="' + i + '" aria-selected="' + (sel ? 'true' : 'false') + '">'
        + '<span class="pi-ico">' + icon(it.icon) + '</span>'
        + '<span class="pi-main"><b>' + esc(it.label) + '</b><small>' + esc(it.sub) + '</small></span>'
        + (sel ? '<kbd>Enter</kbd>' : '') + '</button>';
    });
    paletteBoxList.innerHTML = html;
    var cur = paletteBoxList.querySelector('.palette-item.sel');
    if (cur && cur.scrollIntoView) { try { cur.scrollIntoView({ block: 'nearest' }); } catch (e) {} }
  }
  function closePalette() {
    if (!paletteEl) return;
    paletteEl.remove(); paletteEl = null; paletteInput = null; paletteBoxList = null;
  }
  function runPalette(i) {
    var it = paletteList[i]; if (!it) return;
    closePalette();
    try { it.run(); } catch (e) { showToast(String(e && e.message ? e.message : e), 'error', 'Command failed'); }
  }
  function openPalette() {
    if (paletteEl) return;
    var input = h('input', { id: 'paletteInput', type: 'text', placeholder: 'Search workspaces and actions...', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Command palette' });
    var list = h('div', { class: 'palette-list', id: 'paletteList', role: 'listbox' });
    var foot = h('div', { class: 'palette-foot' },
      h('span', null, h('kbd', { text: 'Up/Down' }), ' navigate'),
      h('span', null, h('kbd', { text: 'Enter' }), ' run'),
      h('span', null, h('kbd', { text: 'Esc' }), ' close'));
    var box = h('div', { class: 'palette', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Command palette' },
      h('div', { class: 'palette-top' }, h('span', { html: icon('search') }), input, h('kbd', { text: 'Esc' })),
      list, foot);
    var bg = h('div', { class: 'overlay', id: 'paletteBg' }, box);
    bg.addEventListener('mousedown', function (e) { if (e.target === bg) closePalette(); });
    document.body.append(bg);
    paletteEl = bg; paletteInput = input; paletteBoxList = list; paletteSel = 0;
    input.addEventListener('input', function () { paletteSel = 0; renderPalette(); });
    input.addEventListener('keydown', function (e) {
      if (e.key === 'ArrowDown') { e.preventDefault(); if (paletteList.length) { paletteSel = (paletteSel + 1) % paletteList.length; renderPalette(); } }
      else if (e.key === 'ArrowUp') { e.preventDefault(); if (paletteList.length) { paletteSel = (paletteSel - 1 + paletteList.length) % paletteList.length; renderPalette(); } }
      else if (e.key === 'Enter') { e.preventDefault(); runPalette(paletteSel); }
      else if (e.key === 'Escape') { e.preventDefault(); closePalette(); }
    });
    list.addEventListener('click', function (e) { var b = e.target.closest('.palette-item'); if (b) runPalette(Number(b.getAttribute('data-i'))); });
    list.addEventListener('mousemove', function (e) {
      var b = e.target.closest('.palette-item'); if (!b) return;
      var i = Number(b.getAttribute('data-i'));
      if (i !== paletteSel) { paletteSel = i; renderPalette(); }
    });
    renderPalette();
    setTimeout(function () { try { input.focus(); } catch (e) {} }, 20);
  }

  /* ---------- clock ---------- */
  function tickClock() {
    var d = new Date();
    var time, date;
    try {
      time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
      date = d.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' });
    } catch (e) { time = d.toTimeString().slice(0, 8); date = d.toDateString().slice(4, 10); }
    setText('#clockTime', time); setText('#clockDate', date);
    updateStamps();
  }

  /* ---------- bindings ---------- */
  function bindUi() {
    $$('[data-refresh]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        if (btn.classList.contains('busy')) return;
        btn.classList.add('busy');
        refresh({ force: true, notify: true }).then(function () { btn.classList.remove('busy'); });
      });
    });
    var ev = $('#exportEvents'); if (ev) ev.addEventListener('click', exportEvents);
    var se = $('#sysExport'); if (se) se.addEventListener('click', exportEvents);
    var sb = $('#scanWifiBtn'); if (sb) sb.addEventListener('click', function () { scanWifi(); });
    var wf = $('#wifiForm'); if (wf) wf.addEventListener('submit', saveWifi);
    var tp = $('#togglePass');
    if (tp) tp.addEventListener('click', function () {
      var p = $('#pass'); var show = p.type === 'password';
      p.type = show ? 'text' : 'password';
      tp.classList.toggle('on', show);
      tp.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      tp.setAttribute('aria-pressed', show ? 'true' : 'false');
    });
    var wr = $('#wifiReconnectBtn'); if (wr) wr.addEventListener('click', reconnectStation);
    var rc = $('#runChecksBtn'); if (rc) rc.addEventListener('click', runChecks);
    var pf = $('#portForm'); if (pf) pf.addEventListener('submit', startPortCheck);
    ['#portIp', '#portPorts'].forEach(function (sel) {
      var el = $(sel); if (el) el.addEventListener('input', function () { state.portFormTouched = true; });
    });
    var dnf = $('#dnsForm');
    if (dnf) {
      dnf.addEventListener('submit', saveDns);
      dnf.addEventListener('input', function () { state.dnsDirty = true; });
      dnf.addEventListener('change', function (e) {
        state.dnsDirty = true;
        var t = e.target;
        if (t && t.name === 'dnsmode') $$('.seg input[name="dnsmode"]').forEach(function (r) { if (r.parentElement) r.parentElement.classList.toggle('on', r.checked); });
      });
    }
    var rtf = $('#routerForm');
    if (rtf) {
      rtf.addEventListener('submit', saveRouter);
      rtf.addEventListener('input', function () { state.routerDirty = true; });
      rtf.addEventListener('change', function () { state.routerDirty = true; });
    }
    var ce = $('#clearEvents'); bindConfirm(ce, ce ? ce.querySelector('span') : null, doClearEvents);
    var rb = $('#rebootBtn'); bindConfirm(rb, rb ? rb.querySelector('span') : null, doReboot);
    var ef = $('#eventFilters');
    if (ef) ef.addEventListener('click', function (e) {
      var b = e.target.closest('[data-filter]'); if (!b) return;
      state.eventFilter = b.getAttribute('data-filter');
      renderEvents();
    });
    var es = $('#eventSearch');
    if (es) es.addEventListener('input', function () { state.eventQuery = es.value; renderEvents(); });
    var el = $('#eventsList');
    if (el) el.addEventListener('click', function (e) {
      var cf = e.target.closest('[data-clear-filters]');
      if (cf) { state.eventFilter = 'all'; state.eventQuery = ''; if (es) es.value = ''; renderEvents(); return; }
      var cp = e.target.closest('[data-copy]');
      if (cp) {
        e.stopPropagation();
        var id = cp.getAttribute('data-copy'), found = null;
        (state.events || []).forEach(function (x) { if (String(x.id) === String(id)) found = x; });
        if (!found) return;
        copyText(JSON.stringify(found, null, 2)).then(function (ok) {
          showToast(ok ? 'Event JSON copied to clipboard.' : 'Clipboard unavailable in this browser.', ok ? 'success' : 'warn', 'Copy');
        });
        return;
      }
      var head = e.target.closest('.ti-head');
      if (head) {
        var hid = head.getAttribute('data-id');
        if (state.expanded[hid]) delete state.expanded[hid]; else state.expanded[hid] = true;
        renderEvents();
      }
    });
    var dl = $('#decoysList');
    if (dl) dl.addEventListener('click', function (e) {
      var b = e.target.closest('[data-toggle]'); if (!b) return;
      toggleService(Number(b.getAttribute('data-toggle')), b.getAttribute('data-enable') === '1');
    });
    var dvl = $('#devicesList');
    if (dvl) dvl.addEventListener('click', function (e) {
      var b = e.target.closest('[data-portcheck]'); if (!b) return;
      var ip = b.getAttribute('data-portcheck');
      var pi = $('#portIp'); if (pi) pi.value = ip;
      state.portFormTouched = true;
      setView('networkView');
      setMsg('#portScanMsg', 'Target set to ' + ip + ' from Observed devices. Press Check ports to start (administrator login required).', '');
      var pp = $('#portPorts') || pi;
      if (pp) { try { pp.focus(); pp.select && pp.select(); } catch (err) {} }
      showToast('Target ' + ip + ' loaded into the port check form.', 'info', 'Port check');
    });
    $$('.seg input[name="theme"]').forEach(function (r) {
      r.addEventListener('change', function () { if (r.checked) { S.theme = r.value; saveSettings(); applySettings(); } });
    });
    $$('.seg input[name="water"]').forEach(function (r) {
      r.addEventListener('change', function () { if (r.checked) { S.water = r.value; saveSettings(); applySettings(); } });
    });
    var rm = $('#setReduceMotion');
    if (rm) rm.addEventListener('change', function () { S.reduceMotion = rm.checked; saveSettings(); applySettings(); });
    var sf = $('#sensorForm');
    if (sf) {
      sf.addEventListener('submit', saveSensor);
      ['#cfgMove', '#cfgVib', '#cfgTilt', '#cfgIrCd', '#cfgIrPol'].forEach(function (sel) {
        var el = $(sel); if (!el) return;
        el.addEventListener('input', function () { state.sensorFormTouched = true; });
        el.addEventListener('change', function () { state.sensorFormTouched = true; });
      });
    }
    var rsd = $('#runSysDiagBtn'); if (rsd) rsd.addEventListener('click', runSysDiag);
    var tt = $('#themeToggle'); if (tt) tt.addEventListener('click', toggleTheme);
    var sbtn = $('#searchButton'); if (sbtn) sbtn.addEventListener('click', openPalette);
    var pill = $('#deviceStatus'); if (pill) pill.addEventListener('click', function () { refresh({ force: true, notify: true }); });
    var bh = $('#brandHome'); if (bh) bh.addEventListener('click', function () { setView('overviewView'); });
    document.addEventListener('click', function (e) {
      var d = e.target.closest('[data-view]'); if (d) { setView(d.getAttribute('data-view')); return; }
      var g = e.target.closest('[data-goto]'); if (g) { setView(g.getAttribute('data-goto')); }
    });
    document.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault();
        if (paletteEl) closePalette(); else openPalette();
        return;
      }
      if (e.key === 'Escape' && paletteEl) { closePalette(); return; }
      if (e.altKey && !e.ctrlKey && !e.metaKey && /^[0-9]$/.test(e.key) && !loginPending) {
        var v = VIEWS[e.key === '0' ? 9 : (Number(e.key) - 1)];
        if (v) { e.preventDefault(); setView(v.id); }
      }
    });
    window.addEventListener('resize', function () { positionDockPill(); });
    window.addEventListener('popstate', function () { var v = viewFromHash(); if (v) setView(v.id, { push: false }); });
    window.addEventListener('hashchange', function () { var v = viewFromHash(); if (v && v.id !== state.view) setView(v.id, { push: false }); });
    if (reduceQ.addEventListener) reduceQ.addEventListener('change', applySettings);
    else if (reduceQ.addListener) reduceQ.addListener(applySettings);
  }

  /* ---------- boot ---------- */
  function boot() {
    applySettings();
    bindUi();
    tickClock();
    setInterval(tickClock, 1000);
    var v = viewFromHash();
    setView(v ? v.id : 'overviewView', { push: false });
    window.requestAnimationFrame(positionDockPill);
    refresh({ force: true });
    state.timer = setInterval(function () { refresh(); }, 3000);
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden) { refresh({ force: true }); tickClock(); }
      Water.refresh();
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
</script>
</body>
</html>
)HTML";

/* ---------------- HELPERS ---------------- */

String jsonEscape(const String &s) {
  String out;
  out.reserve(s.length() + 8);

  const char hex[] = "0123456789ABCDEF";

  for (size_t i = 0; i < s.length(); i++) {
    uint8_t c = (uint8_t)s[i];

    if (c == '"' || c == '\\') {
      out += '\\';
      out += (char)c;
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else if (c == '\t') {
      out += "\\t";
    } else if (c < 0x20) {
      out += "\\u00";
      out += hex[(c >> 4) & 0x0F];
      out += hex[c & 0x0F];
    } else {
      out += (char)c;
    }
  }

  return out;
}

String ipString(const IPAddress &ip) {
  return ip.toString();
}

String uptimeString() {
  uint32_t sec = (millis() - bootMillis) / 1000;
  char b[32];

  snprintf(
    b, sizeof(b),
    "%lu d %02lu:%02lu:%02lu",
    (unsigned long)(sec / 86400),
    (unsigned long)((sec / 3600) % 24),
    (unsigned long)((sec / 60) % 60),
    (unsigned long)(sec % 60)
  );

  return String(b);
}

/* Seconds since a millis() timestamp, or -1 when the timestamp is 0 ("never"). */
static long agoFrom(uint32_t at) {
  if (at == 0) return -1;
  return (long)((uint32_t)(millis() - at) / 1000UL);
}

static uint16_t clampU16(uint32_t v) {
  return v > 65000UL ? 65000 : (uint16_t)v;
}

/* Strict dotted-quad IPv4 parser. */
bool parseIpv4(const String &s, IPAddress &out) {
  if (s.length() < 7 || s.length() > 15) return false;
  uint8_t oct[4];
  int parts = 0;
  int val = -1;
  for (int i = 0; i <= (int)s.length(); i++) {
    char c = (i < (int)s.length()) ? s[i] : '.';
    if (c == '.') {
      if (val < 0 || parts >= 4) return false;
      oct[parts++] = (uint8_t)val;
      val = -1;
    } else if (c >= '0' && c <= '9') {
      if (val < 0) val = 0;
      val = val * 10 + (c - '0');
      if (val > 255) return false;
    } else {
      return false;
    }
  }
  if (parts != 4) return false;
  out = IPAddress(oct[0], oct[1], oct[2], oct[3]);
  return true;
}

String base64Encode(const String &in) {
  static const char *tbl =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  String out;
  int n = (int)in.length();
  out.reserve(((n + 2) / 3) * 4);
  for (int i = 0; i < n; i += 3) {
    uint32_t v = ((uint32_t)(uint8_t)in[i]) << 16;
    if (i + 1 < n) v |= ((uint32_t)(uint8_t)in[i + 1]) << 8;
    if (i + 2 < n) v |= (uint32_t)(uint8_t)in[i + 2];
    out += tbl[(v >> 18) & 63];
    out += tbl[(v >> 12) & 63];
    out += (i + 1 < n) ? tbl[(v >> 6) & 63] : '=';
    out += (i + 2 < n) ? tbl[v & 63] : '=';
  }
  return out;
}

/* ---------------- EVENT SYSTEM ---------------- */

void addEvent(
  const String &type,
  const String &source,
  const String &detail,
  const String &severity = "INFO"
) {
  Event &e = events[eventHead];

  e.id = nextEventId++;
  e.uptime = millis() / 1000;
  e.type = type;
  e.source = source;
  e.detail = detail;
  e.severity = severity;

  if (eventCount >= MAX_EVENTS) {
    sysc.eventOverwrites++;   /* v2.3: the oldest event is being replaced */
  }

  eventHead = (eventHead + 1) % MAX_EVENTS;

  if (eventCount < MAX_EVENTS) {
    eventCount++;
  }

  if (severity == "WARN") {
    sysc.eventWarn++;
  } else if (severity == "HIGH") {
    sysc.eventError++;
  }

  if (severity == "WARN" || severity == "HIGH") {
    totalAlerts++;
  }

  Serial.printf(
    "[EVENT] %lu %s %s %s\n",
    (unsigned long)e.id,
    type.c_str(),
    source.c_str(),
    detail.c_str()
  );
}

/* v2.3: forward declarations so authorized() can answer through the counting
   reply helper defined further down with the HTTP handlers. */
void httpReply(int code, const char *contentType, const String &body);
void httpReply(int code, const char *contentType, const char *body);

/* ---------------- AUTHENTICATION ---------------- */

bool authorized() {
  if (web.authenticate(adminUser.c_str(), adminPassword.c_str())) {
    return true;
  }

  // The dashboard fetches the API with this header and handles the 401 itself.
  // A Basic challenge there would make browsers open their native login dialog
  // on top of the page, so answer with plain JSON instead. Every other client
  // (curl, scripts, direct links) still gets the normal Basic challenge.
  if (web.hasHeader("X-Sentinel-Client")) {
    httpReply(401, "application/json", "{\"error\":\"Login required\"}");
    return false;
  }

  web.requestAuthentication(
    BASIC_AUTH,
    "SENTINEL",
    "Login required"
  );

  return false;
}

/* ---------------- WI-FI STATION STATE MACHINE ---------------- */

/*
 * SENTINEL owns the station link. Arduino's built-in auto-reconnect is turned
 * off (WiFi.setAutoReconnect(false)) because it calls esp_wifi_set_config()
 * from the event task while a connection is already in flight, which is what
 * produced "wifi:sta is connecting, cannot set config" in v2.1.
 *
 * Rules kept by this state machine:
 *  - Only staBeginAttempt() ever calls WiFi.begin(), and only when the driver
 *    has been idle for at least STA_ABORT_SETTLE_MS after an abort.
 *  - Aborts use esp_wifi_disconnect() directly (no reconfiguration).
 *  - WiFi.config() is never called; the IP is always obtained from DHCP.
 *  - The management AP is never touched while the station connects/retries.
 *  - Attempts are bounded (STA_MAX_ATTEMPTS) with exponential backoff.
 */

esp_event_handler_instance_t staEvInst = NULL;
static volatile uint32_t staDiscSeq = 0;
static volatile uint32_t staDiscAt = 0;
static volatile uint16_t staDiscReason = 0;
static uint32_t staDiscSeqAtStart = 0;
static uint32_t staDiscSeqAtConnect = 0;

static void staEventThunk(void *arg, esp_event_base_t base, int32_t id, void *data) {
  if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
    wifi_event_sta_disconnected_t *e = (wifi_event_sta_disconnected_t *)data;
    uint16_t reason = e ? (uint16_t)e->reason : 0;
    if (reason == WIFI_REASON_ASSOC_LEAVE) return;  // local abort, not a failure
    staDiscReason = reason;
    staDiscAt = millis();
    staDiscSeq++;
  }
}

const char *staStateName(uint8_t s) {
  switch (s) {
    case STA_IDLE: return "idle";
    case STA_CONNECTING: return "connecting";
    case STA_CONNECTED: return "connected";
    case STA_DISCONNECTED: return "disconnected";
    case STA_FAILED: return "failed";
    case STA_RETRY_WAIT: return "retry_wait";
  }
  return "unknown";
}

String staReasonText(uint16_t r) {
  switch (r) {
    case WIFI_REASON_NO_AP_FOUND: return "network not found";
    case WIFI_REASON_AUTH_FAIL: return "authentication failed (check the password)";
    case WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT: return "handshake timed out (check the password)";
    case WIFI_REASON_HANDSHAKE_TIMEOUT: return "handshake timed out";
    case WIFI_REASON_MIC_FAILURE: return "MIC failure during handshake";
    case WIFI_REASON_ASSOC_FAIL: return "association failed";
    case WIFI_REASON_CONNECTION_FAIL: return "connection failed";
    case WIFI_REASON_BEACON_TIMEOUT: return "beacon timeout (access point stopped responding)";
    case WIFI_REASON_AUTH_EXPIRE: return "authentication expired";
    case WIFI_REASON_ASSOC_LEAVE: return "left the network";
    default: return String("disconnected (reason ") + String(r) + ")";
  }
}

bool staIsConnected() {
  return WiFi.status() == WL_CONNECTED;
}

void staSetState(uint8_t s) {
  if (staState != s) {
    staState = s;
    staStateSince = millis();
  }
}

static bool staSettleOk(uint32_t now) {
  return staLastAbortAt == 0 || (uint32_t)(now - staLastAbortAt) >= STA_ABORT_SETTLE_MS;
}

/* Abort any in-flight association without touching the driver configuration. */
static void staAbort() {
  uint32_t now = millis();
  if (staState == STA_CONNECTING || WiFi.status() == WL_CONNECTED || WiFi.status() == WL_IDLE_STATUS) {
    esp_wifi_disconnect();
    staLastAbortAt = now;
  }
}

void staFailAttempt(const String &reason) {
  uint32_t now = millis();
  sysc.staFailedAttempts++;
  staLastError = reason;
  bool wasActive = (staState == STA_CONNECTING);
  if (wasActive) {
    esp_wifi_disconnect();
    staLastAbortAt = now;
  }
  if (staAttempts >= STA_MAX_ATTEMPTS) {
    staSetState(STA_FAILED);
    staRetryAt = 0;
    addEvent("NETWORK", "local",
      "Station connection failed after " + String(staAttempts) + " attempts: " + reason, "WARN");
    return;
  }
  uint32_t wait = staBackoffMs;
  if (wait < STA_BACKOFF_MIN_MS) wait = STA_BACKOFF_MIN_MS;
  if (wait > STA_BACKOFF_MAX_MS) wait = STA_BACKOFF_MAX_MS;
  uint32_t next = wait * 2;
  staBackoffMs = (next > STA_BACKOFF_MAX_MS) ? STA_BACKOFF_MAX_MS : next;
  staRetryAt = now + wait;
  staSetState(STA_RETRY_WAIT);
  addEvent("NETWORK", "local",
    "Station attempt " + String(staAttempts) + "/" + String(STA_MAX_ATTEMPTS) +
    " failed (" + reason + "); retry in " + String(wait / 1000) + " s", "WARN");
}

void staBeginAttempt() {
  uint32_t now = millis();
  staAttempts++;
  staAttemptStarted = now;
  staDiscSeqAtStart = staDiscSeq;
  staSetState(STA_CONNECTING);
  addEvent("NETWORK", "local",
    "Station connecting to \"" + staSsid + "\" (attempt " + String(staAttempts) +
    "/" + String(STA_MAX_ATTEMPTS) + ")", "INFO");
  /*
   * Arduino-ESP32 3.x WiFi.begin() returns wl_status_t, not bool.
   * Treat only WL_CONNECT_FAILED as an immediate driver/configuration error;
   * all normal in-progress states are handled by staLoop() and Wi-Fi events.
   */
  wl_status_t beginStatus = WiFi.begin(staSsid.c_str(), staPassword.c_str());
  if (beginStatus == WL_CONNECT_FAILED) {
    staFailAttempt("Wi-Fi driver rejected the station configuration");
  }
}

void staOnConnected() {
  uint32_t now = millis();
  staAttempts = 0;
  staBackoffMs = 0;
  staLastError = "";
  staConnectedSince = now;
  staDiscSeqAtConnect = staDiscSeq;
  staSetState(STA_CONNECTED);
  rssiCount = 0;
  rssiCursor = 0;
  rssiLastSampleAt = 0;
  String via = WiFi.SSID();
  if (!via.length()) via = staSsid;
  addEvent("NETWORK", "local",
    "Station connected: " + ipString(WiFi.localIP()) + " via \"" + via +
    "\" (RSSI " + String(WiFi.RSSI()) + " dBm)", "INFO");
}

void staOnLinkLost() {
  uint32_t now = millis();
  sysc.staReconnects++;
  esp_wifi_disconnect();
  staLastAbortAt = now;
  staAttempts = 0;
  staBackoffMs = 0;
  staLastError = "connection lost";
  staRetryAt = now + STA_BACKOFF_MIN_MS;
  staSetState(STA_DISCONNECTED);
  addEvent("NETWORK", "local",
    "Station link lost; retrying in " + String(STA_BACKOFF_MIN_MS / 1000) + " s", "WARN");
}

/* Called from the loop (never from an HTTP handler) to restart the station link. */
void staRequestRestart(const String &why, const String &source, const String &severity) {
  uint32_t now = millis();
  if (staState == STA_CONNECTING || WiFi.status() == WL_CONNECTED || WiFi.status() == WL_IDLE_STATUS) {
    esp_wifi_disconnect();
    staLastAbortAt = now;
  }
  staAttempts = 0;
  staBackoffMs = 0;
  staLastError = "";
  if (!staEnabled || staSsid.length() == 0) {
    staSetState(STA_IDLE);
    staRetryAt = 0;
    addEvent("NETWORK", source, why + ": station disabled", severity);
    return;
  }
  staRetryAt = now + STA_ABORT_SETTLE_MS;
  staSetState(STA_RETRY_WAIT);
  addEvent("NETWORK", source, why + ": reconnecting to \"" + staSsid + "\"", severity);
}

void staLoop() {
  uint32_t now = millis();

  if (staReconnectRequested) {
    staReconnectRequested = false;
    staRequestRestart("Station settings updated", "local-admin", "WARN");
    return;
  }

  if (WiFi.status() == WL_CONNECTED && staState != STA_CONNECTED) {
    staOnConnected();
    return;
  }

  switch (staState) {
    case STA_IDLE:
      if (staHwReady && staEnabled && staSsid.length() > 0) {
        staAttempts = 0;
        staBackoffMs = 0;
        staRetryAt = now;
        staSetState(STA_RETRY_WAIT);
      }
      break;

    case STA_RETRY_WAIT:
    case STA_DISCONNECTED:
      if (!staEnabled || staSsid.length() == 0) {
        staSetState(STA_IDLE);
        break;
      }
      if (staAttempts >= STA_MAX_ATTEMPTS) {
        staSetState(STA_FAILED);
        break;
      }
      if ((int32_t)(now - staRetryAt) >= 0 && staSettleOk(now)) {
        staBeginAttempt();
      }
      break;

    case STA_CONNECTING:
      if (staDiscSeq != staDiscSeqAtStart) {
        staFailAttempt(staReasonText(staDiscReason));
        break;
      }
      if ((uint32_t)(now - staAttemptStarted) >= STA_CONNECT_TIMEOUT_MS) {
        staFailAttempt("timed out after " + String(STA_CONNECT_TIMEOUT_MS / 1000) + " s");
      }
      break;

    case STA_CONNECTED:
      if (staDiscSeq != staDiscSeqAtConnect || WiFi.status() != WL_CONNECTED) {
        staOnLinkLost();
      }
      break;

    case STA_FAILED:
      break;
  }
}

/* ---------------- NON-BLOCKING TCP PROBE ---------------- */

void tcpProbeClose(TcpProbe &p) {
  if (p.fd >= 0) {
    close(p.fd);
    p.fd = -1;
  }
  p.active = false;
}

void tcpProbeReset(TcpProbe &p) {
  tcpProbeClose(p);
  p.result = PROBE_TIMEOUT;
  p.errCode = 0;
  p.startedAt = 0;
}

/*
 * Starts a non-blocking TCP connect. Returns true when a result (or a pending
 * probe) is available; false only when a socket could not be created.
 * Poll tcpProbePoll() until it returns true.
 */
bool tcpProbeStart(TcpProbe &p, IPAddress ip, uint16_t port, uint32_t timeoutMs) {
  tcpProbeClose(p);
  p.result = PROBE_TIMEOUT;
  p.errCode = 0;
  p.limitMs = timeoutMs;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    p.startedAt = millis();
    p.result = PROBE_ERROR;
    p.errCode = errno;
    return false;
  }
  int flags = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(port);
  sa.sin_addr.s_addr = (uint32_t)ip;
  p.startedAt = millis();
  int r = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
  if (r == 0) {
    close(fd);
    p.fd = -1;
    p.active = false;
    p.result = PROBE_OK;
    return true;
  }
  int e = errno;
  if (e == EINPROGRESS || e == EWOULDBLOCK || e == EAGAIN) {
    p.fd = fd;
    p.active = true;
    return true;
  }
  close(fd);
  p.fd = -1;
  p.active = false;
  p.errCode = e;
  p.result = PROBE_ERROR;
  return true;
}

/* Returns true when the probe finished; result/errCode are then valid. */
bool tcpProbePoll(TcpProbe &p) {
  if (!p.active) return true;
  uint32_t now = millis();
  fd_set wfds, efds;
  FD_ZERO(&wfds);
  FD_ZERO(&efds);
  FD_SET(p.fd, &wfds);
  FD_SET(p.fd, &efds);
  struct timeval tv;
  tv.tv_sec = 0;
  tv.tv_usec = 0;
  int r = select(p.fd + 1, NULL, &wfds, &efds, &tv);
  if (r < 0) {
    tcpProbeClose(p);
    p.result = PROBE_ERROR;
    p.errCode = errno;
    return true;
  }
  if (r > 0) {
    int soerr = 0;
    socklen_t sl = sizeof(soerr);
    int gr = getsockopt(p.fd, SOL_SOCKET, SO_ERROR, &soerr, &sl);
    tcpProbeClose(p);
    if (gr != 0) {
      p.result = PROBE_ERROR;
      p.errCode = errno;
    } else if (soerr == 0) {
      p.result = PROBE_OK;
    } else if (soerr == ECONNREFUSED) {
      p.result = PROBE_REFUSED;
    } else {
      p.result = PROBE_ERROR;
      p.errCode = soerr;
    }
    return true;
  }
  if ((uint32_t)(now - p.startedAt) >= p.limitMs) {
    tcpProbeClose(p);
    p.result = PROBE_TIMEOUT;
    return true;
  }
  return false;
}

/* ---------------- DNS PACKET HELPERS ---------------- */

/* Returns the offset just past the (possibly compressed) name, or 0 if invalid. */
uint16_t dnsSkipName(const uint8_t *p, uint16_t len, uint16_t off) {
  uint16_t pos = off;
  uint16_t end = 0;
  uint8_t steps = 0;
  while (pos < len && steps < 128) {
    steps++;
    uint8_t n = p[pos];
    if (n == 0) return end ? end : (uint16_t)(pos + 1);
    if ((n & 0xC0) == 0xC0) {
      if (pos + 1 >= len) return 0;
      return end ? end : (uint16_t)(pos + 2);
    }
    if (n & 0xC0) return 0;
    if (n > 63 || (uint32_t)pos + 1 + n > len) return 0;
    pos = (uint16_t)(pos + 1 + n);
  }
  return 0;
}

/* Offset just past the question section, or 0 when the packet is malformed. */
uint16_t dnsQuestionEnd(const uint8_t *p, uint16_t len) {
  if (len < 12) return 0;
  uint16_t qd = ((uint16_t)p[4] << 8) | p[5];
  if (qd == 0 || qd > 16) return 0;
  uint16_t pos = 12;
  for (uint16_t i = 0; i < qd; i++) {
    pos = dnsSkipName(p, len, pos);
    if (pos == 0 || (uint32_t)pos + 4 > len) return 0;
    pos = (uint16_t)(pos + 4);
  }
  return pos;
}

/* Builds an error response that echoes the question section. Returns length or 0. */
uint16_t dnsBuildError(const uint8_t *q, uint16_t qLen, uint8_t *out, uint8_t rcode) {
  uint16_t qEnd = dnsQuestionEnd(q, qLen);
  if (qEnd == 0 || qEnd > 512) return 0;
  memcpy(out, q, qEnd);
  out[2] = (uint8_t)((q[2] & 0x01) | 0x80);   /* QR = 1, preserve RD */
  out[3] = (uint8_t)(0x80 | (rcode & 0x0F));  /* RA = 1, RCODE */
  out[4] = 0; out[5] = 1;                     /* QDCOUNT = 1 (the echoed question) */
  out[6] = 0; out[7] = 0;                     /* ANCOUNT */
  out[8] = 0; out[9] = 0;                     /* NSCOUNT */
  out[10] = 0; out[11] = 0;                   /* ARCOUNT */
  return qEnd;
}

String parseDnsName(const uint8_t *packet, int len) {
  if (len < 12) return "";
  int pos = 12;
  String name;
  while (pos < len) {
    uint8_t n = packet[pos++];
    if (n == 0) break;
    // Compression pointers and invalid labels are intentionally rejected.
    if ((n & 0xC0) || n > 63 || pos + n > len) return "";
    if (name.length()) name += ".";
    for (uint8_t i = 0; i < n; i++) {
      char c = (char)packet[pos++];
      if ((uint8_t)c < 0x20 || (uint8_t)c > 0x7E) return "";
      name += (char)tolower((unsigned char)c);
    }
    if (name.length() > 253) return "";
  }
  return name;
}

static bool udpBeginEphemeral(WiFiUDP &u) {
  if (u.begin(0)) return true;
  u.stop();
  for (uint8_t i = 0; i < 3; i++) {
    uint16_t port = (uint16_t)(40000 + (esp_random() % 20000));
    if (u.begin(port)) return true;
    u.stop();
  }
  return false;
}

/* ---------------- DEVICE OBSERVATIONS ---------------- */

DeviceRecord *findOrCreateDevice(const String &ip, const String &mac, uint8_t method) {
  uint32_t now = millis();
  DeviceRecord *byIp = nullptr;
  DeviceRecord *byMac = nullptr;
  for (uint8_t i = 0; i < MAX_DEVICES; i++) {
    if (!devices[i].used) continue;
    if (ip.length() && devices[i].ip == ip) byIp = &devices[i];
    if (mac.length() && devices[i].mac == mac) byMac = &devices[i];
  }
  DeviceRecord *rec = nullptr;
  if (byIp && byMac && byIp != byMac) {
    /* MAC-only record (AP client) now mapped to an IP: merge into one record. */
    byIp->methods |= byMac->methods;
    byIp->queries += byMac->queries;
    byIp->connections += byMac->connections;
    if (byMac->firstSeen && (!byIp->firstSeen || (int32_t)(byMac->firstSeen - byIp->firstSeen) < 0)) {
      byIp->firstSeen = byMac->firstSeen;
    }
    if ((int32_t)(byMac->lastSeen - byIp->lastSeen) > 0) byIp->lastSeen = byMac->lastSeen;
    byIp->arpPresent = byIp->arpPresent || byMac->arpPresent;
    byIp->apPresent = byIp->apPresent || byMac->apPresent;
    if (byMac->apPresent) byIp->apTick = byMac->apTick;
    if (!byIp->mac.length()) byIp->mac = mac;
    byMac->used = false;
    byMac->ip = ""; byMac->mac = ""; byMac->methods = 0;
    byMac->queries = 0; byMac->connections = 0;
    byMac->firstSeen = 0; byMac->lastSeen = 0;
    byMac->arpPresent = false; byMac->apPresent = false;
    byMac->arpTick = 0; byMac->apTick = 0;
    rec = byIp;
  } else if (byIp) {
    rec = byIp;
    if (!rec->mac.length() && mac.length()) rec->mac = mac;
  } else if (byMac) {
    rec = byMac;
    if (!rec->ip.length() && ip.length()) rec->ip = ip;
  } else {
    for (uint8_t i = 0; i < MAX_DEVICES; i++) {
      if (!devices[i].used) { rec = &devices[i]; break; }
    }
    if (!rec) {
      rec = &devices[0];
      for (uint8_t i = 1; i < MAX_DEVICES; i++) {
        if ((int32_t)(devices[i].lastSeen - rec->lastSeen) < 0) rec = &devices[i];
      }
    }
    rec->used = true;
    rec->ip = ip;
    rec->mac = mac;
    rec->methods = 0;
    rec->queries = 0;
    rec->connections = 0;
    rec->firstSeen = now;
    rec->lastSeen = now;
    rec->arpPresent = false;
    rec->apPresent = false;
    rec->arpTick = 0;
    rec->apTick = 0;
  }
  rec->methods |= method;
  return rec;
}

DeviceRecord *touchDevice(const String &ip) {
  DeviceRecord *rec = findOrCreateDevice(ip, String(""), 0);
  if (rec) rec->lastSeen = millis();
  return rec;
}

void expireDevices(uint32_t now) {
  for (uint8_t i = 0; i < MAX_DEVICES; i++) {
    if (!devices[i].used) continue;
    if ((uint32_t)(now - devices[i].lastSeen) < DEVICE_EXPIRE_MS) continue;
    devices[i].used = false;
    devices[i].ip = "";
    devices[i].mac = "";
    devices[i].methods = 0;
    devices[i].queries = 0;
    devices[i].connections = 0;
    devices[i].firstSeen = 0;
    devices[i].lastSeen = 0;
    devices[i].arpPresent = false;
    devices[i].apPresent = false;
    devices[i].arpTick = 0;
    devices[i].apTick = 0;
  }
}

uint8_t apClientCount = 0;

/* Reads the lwIP ARP table: only entries the ESP32 has genuinely resolved. */
void harvestArp() {
#if defined(SENTINEL_HAVE_ETHARP) && defined(ARP_TABLE_SIZE)
  static uint8_t arpGen = 0;
  arpGen++;
  if (arpGen == 0) arpGen = 1;
  uint32_t now = millis();
  IPAddress ownSta = WiFi.localIP();
  IPAddress ownAp = WiFi.softAPIP();
  IPAddress gw = WiFi.gatewayIP();
  uint32_t own = (uint32_t)ownSta;
  uint32_t mask = (uint32_t)WiFi.subnetMask();
  uint32_t bcast = (own & mask) | ~mask;
  for (int i = 0; i < (int)ARP_TABLE_SIZE; i++) {
    ip4_addr_t *ip_ret = nullptr;
    struct netif *netif_ret = nullptr;
    struct eth_addr *eth_ret = nullptr;
    if (etharp_get_entry((size_t)i, &ip_ret, &netif_ret, &eth_ret) != ERR_OK) continue;
    if (!ip_ret || !eth_ret) continue;
    uint32_t addr = ip4_addr_get_u32(ip_ret);
    if (addr == 0 || addr == 0xFFFFFFFFUL) continue;
    const uint8_t *b = (const uint8_t *)&addr;
    if (b[0] == 0 || b[0] == 127 || b[0] >= 224) continue;
    if (addr == own || addr == (uint32_t)ownAp || addr == bcast) continue;
    bool macZero = true;
    for (uint8_t k = 0; k < 6; k++) if (eth_ret->addr[k] != 0) { macZero = false; break; }
    if (macZero) continue;
    char mac[18];
    snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
             eth_ret->addr[0], eth_ret->addr[1], eth_ret->addr[2],
             eth_ret->addr[3], eth_ret->addr[4], eth_ret->addr[5]);
    IPAddress ip(b[0], b[1], b[2], b[3]);
    DeviceRecord *rec = findOrCreateDevice(ipString(ip), String(mac), OBS_ARP);
    if (!rec) continue;
    bool isGw = (addr == (uint32_t)gw);
    if (!rec->arpPresent || isGw) rec->lastSeen = now;
    rec->arpPresent = true;
    rec->arpTick = arpGen;
  }
  for (uint8_t i = 0; i < MAX_DEVICES; i++) {
    if (devices[i].used && devices[i].arpPresent && devices[i].arpTick != arpGen) {
      devices[i].arpPresent = false;
    }
  }
#endif
}

/* AP clients: MAC addresses come straight from the Wi-Fi driver station list. */
void harvestApStations() {
  static uint8_t apGen = 0;
  apGen++;
  if (apGen == 0) apGen = 1;
  uint32_t now = millis();
  wifi_sta_list_t list;
  memset(&list, 0, sizeof(list));
  uint8_t count = 0;
  if (esp_wifi_ap_get_sta_list(&list) == ESP_OK && list.num <= ESP_WIFI_MAX_CONN_NUM) {
    count = list.num;
    for (uint8_t i = 0; i < list.num && i < ESP_WIFI_MAX_CONN_NUM; i++) {
      char mac[18];
      snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
               list.sta[i].mac[0], list.sta[i].mac[1], list.sta[i].mac[2],
               list.sta[i].mac[3], list.sta[i].mac[4], list.sta[i].mac[5]);
      DeviceRecord *rec = findOrCreateDevice(String(""), String(mac), OBS_AP);
      if (!rec) continue;
      if (!rec->apPresent) rec->lastSeen = now;
      rec->apPresent = true;
      rec->apTick = apGen;
    }
  }
  for (uint8_t i = 0; i < MAX_DEVICES; i++) {
    if (devices[i].used && devices[i].apPresent && devices[i].apTick != apGen) {
      devices[i].apPresent = false;
    }
  }
  apClientCount = count;
}

void rssiSample() {
  if (!staIsConnected()) return;
  int r = WiFi.RSSI();
  if (r < -128) r = -128;
  if (r > 0) r = 0;
  rssiHist[rssiCursor] = (int8_t)r;
  rssiCursor = (rssiCursor + 1) % RSSI_HISTORY;
  if (rssiCount < RSSI_HISTORY) rssiCount++;
  rssiLastSampleAt = millis();
}

void discoveryLoop() {
  static uint32_t lastTick = 0;
  uint32_t now = millis();
  if (lastTick != 0 && (uint32_t)(now - lastTick) < DISCOVERY_TICK_MS) return;
  lastTick = now;
  if (staIsConnected()) harvestArp();
  harvestApStations();
  expireDevices(now);
  if (staIsConnected()) rssiSample();
}

/* ---------------- CONNECTIVITY DIAGNOSTICS ---------------- */

static const uint8_t DIAG_NET_TARGET_COUNT = 3;
static const uint16_t DIAG_NET_TARGETS[DIAG_NET_TARGET_COUNT][5] = {
  {1, 1, 1, 1, 443},
  {8, 8, 8, 8, 53},
  {9, 9, 9, 9, 53}
};
static uint16_t diagProbePort = 0;
static uint16_t diagNetPort = 0;
static uint8_t diagNetHost[4] = {0, 0, 0, 0};
static uint32_t diagLastManualAt = 0;

const char *checkName(uint8_t idx) {
  return idx == 0 ? "gateway" : (idx == 1 ? "internet" : "dns");
}

const char *checkStatusName(uint8_t s) {
  switch (s) {
    case CHK_RUNNING: return "running";
    case CHK_OK: return "ok";
    case CHK_FAIL: return "fail";
    case CHK_SKIPPED: return "skipped";
    default: return "unknown";
  }
}

void diagHistoryPush(uint8_t idx, bool ok, const String &detail) {
  DiagHistoryEntry &h = diagHistory[diagHistHead];
  h.used = true;
  h.at = millis();
  h.check = checkName(idx);
  h.ok = ok;
  h.detail = detail;
  diagHistHead = (diagHistHead + 1) % DIAG_HISTORY_MAX;
  if (diagHistCount < DIAG_HISTORY_MAX) diagHistCount++;
}

void diagCheckFinal(uint8_t idx, bool ok, uint16_t latency, const String &detail, const String &target) {
  CheckResult &c = diagChecks[idx];
  uint8_t prev = c.status;
  c.status = ok ? CHK_OK : CHK_FAIL;
  c.everRan = true;
  c.checkedAt = millis();
  c.latencyMs = latency;
  c.detail = detail;
  c.target = target;
  if (ok) c.okCount++; else c.failCount++;
  const char *name = idx == 0 ? "Gateway" : (idx == 1 ? "Internet" : "DNS resolution");
  if (!ok) {
    diagHistoryPush(idx, false, detail);
    if (prev != CHK_FAIL) addEvent("DIAG", "local", String(name) + " check failed: " + detail, "WARN");
  } else if (prev == CHK_FAIL) {
    diagHistoryPush(idx, true, detail);
    addEvent("DIAG", "local", String(name) + " check recovered: " + detail, "INFO");
  }
}

void diagFinishCycle() {
  diagStage = DST_IDLE;
  diagLastDoneAt = millis();
  diagNextCycleAt = diagLastDoneAt + DIAG_INTERVAL_MS;
  tcpProbeReset(diagProbe);
}

void diagSkipAll() {
  for (uint8_t i = 0; i < 3; i++) {
    if (diagChecks[i].status == CHK_UNKNOWN || diagChecks[i].status == CHK_RUNNING) {
      diagChecks[i].status = CHK_SKIPPED;
      diagChecks[i].detail = "No router link (station not connected)";
      diagChecks[i].target = "";
    }
  }
  tcpProbeReset(diagProbe);
  diagStage = DST_IDLE;
}

bool diagStartCycle() {
  uint32_t now = millis();
  if (diagStage != DST_IDLE) return false;
  if (!staIsConnected()) {
    diagSkipAll();
    diagLastDoneAt = now;
    diagNextCycleAt = now + DIAG_INTERVAL_MS;
    return false;
  }
  diagCycleStartedAt = now;
  diagProbeIdx = 0;
  diagTargetsTried = 0;
  for (uint8_t i = 0; i < 3; i++) {
    diagChecks[i].status = CHK_RUNNING;
    diagChecks[i].detail = "Checking...";
  }
  diagStage = DST_GW_PROBE;
  return true;
}

uint16_t dnsBuildQuery(uint8_t *out, uint16_t maxLen, const char *name, uint16_t txid, uint16_t qtype) {
  if (maxLen < 32) return 0;
  memset(out, 0, 12);
  out[0] = (uint8_t)(txid >> 8);
  out[1] = (uint8_t)(txid & 0xFF);
  out[2] = 0x01;  /* RD */
  out[5] = 1;     /* QDCOUNT = 1 */
  uint16_t pos = 12;
  const char *p = name;
  while (*p) {
    const char *dot = strchr(p, '.');
    size_t l = dot ? (size_t)(dot - p) : strlen(p);
    if (l == 0 || l > 63 || (uint32_t)pos + 1 + l + 5 > maxLen) return 0;
    out[pos++] = (uint8_t)l;
    memcpy(out + pos, p, l);
    pos = (uint16_t)(pos + l);
    if (!dot) break;
    p = dot + 1;
  }
  out[pos++] = 0;
  out[pos++] = (uint8_t)(qtype >> 8);
  out[pos++] = (uint8_t)(qtype & 0xFF);
  out[pos++] = 0;
  out[pos++] = 1;  /* IN */
  return pos;
}

bool dnsFirstARecord(const uint8_t *r, int rl, IPAddress &out) {
  if (rl < 12) return false;
  uint16_t qd = ((uint16_t)r[4] << 8) | r[5];
  uint16_t an = ((uint16_t)r[6] << 8) | r[7];
  if (an == 0) return false;
  uint16_t pos = 12;
  for (uint16_t i = 0; i < qd && i < 16; i++) {
    pos = dnsSkipName(r, (uint16_t)rl, pos);
    if (pos == 0 || (uint32_t)pos + 4 > rl) return false;
    pos = (uint16_t)(pos + 4);
  }
  for (uint16_t i = 0; i < an && i < 16; i++) {
    pos = dnsSkipName(r, (uint16_t)rl, pos);
    if (pos == 0 || (uint32_t)pos + 10 > rl) return false;
    uint16_t type = ((uint16_t)r[pos] << 8) | r[pos + 1];
    uint16_t cls = ((uint16_t)r[pos + 2] << 8) | r[pos + 3];
    uint16_t rdlen = ((uint16_t)r[pos + 8] << 8) | r[pos + 9];
    pos = (uint16_t)(pos + 10);
    if ((uint32_t)pos + rdlen > rl) return false;
    if (type == 1 && cls == 1 && rdlen == 4) {
      out = IPAddress(r[pos], r[pos + 1], r[pos + 2], r[pos + 3]);
      return true;
    }
    pos = (uint16_t)(pos + rdlen);
  }
  return false;
}

const char *dnsRcodeName(uint8_t rcode) {
  switch (rcode) {
    case 1: return "FORMERR";
    case 2: return "SERVFAIL";
    case 3: return "NXDOMAIN";
    case 4: return "NOTIMP";
    case 5: return "REFUSED";
    default: return "an error RCODE";
  }
}

void diagLoop() {
  uint32_t now = millis();

  if (!staIsConnected()) {
    if (diagStage != DST_IDLE) {
      diagSkipAll();
      diagLastDoneAt = now;
      diagNextCycleAt = now + DIAG_INTERVAL_MS;
    }
    return;
  }

  if (diagStage == DST_IDLE) {
    if (wifiScanState == 1) return;  /* avoid channel hopping during a scan */
    if ((int32_t)(now - diagNextCycleAt) >= 0) diagStartCycle();
    return;
  }

  if (diagStage == DST_GW_PROBE) {
    IPAddress gw = WiFi.gatewayIP();
    if ((uint32_t)gw == 0) {
      diagCheckFinal(0, false, 0, "No gateway address from DHCP", "");
      diagStage = DST_NET_PROBE;
      diagProbeIdx = 0;
      return;
    }
    diagProbePort = (diagTargetsTried == 0) ? 80 : 443;
    if (!tcpProbeStart(diagProbe, gw, diagProbePort, PROBE_TIMEOUT_MS)) {
      diagTargetsTried++;
      if (diagTargetsTried >= 2) {
        diagCheckFinal(0, false, 0,
          "Gateway " + ipString(gw) + " did not respond on TCP 80 or 443", ipString(gw));
        diagStage = DST_NET_PROBE;
        diagProbeIdx = 0;
      }
      return;
    }
    diagStage = DST_GW_WAIT;
    return;
  }

  if (diagStage == DST_GW_WAIT) {
    if (!tcpProbePoll(diagProbe)) return;
    IPAddress gw = WiFi.gatewayIP();
    uint16_t lat = clampU16(now - diagProbe.startedAt);
    uint8_t res = diagProbe.result;
    tcpProbeReset(diagProbe);
    if (res == PROBE_OK || res == PROBE_REFUSED) {
      diagCheckFinal(0, true, lat,
        ipString(gw) + " answered TCP/" + String(diagProbePort) +
        (res == PROBE_OK ? " (open)" : " (closed)") + " in " + String(lat) + " ms",
        ipString(gw));
      diagStage = DST_NET_PROBE;
      diagProbeIdx = 0;
    } else {
      diagTargetsTried++;
      if (diagTargetsTried >= 2) {
        diagCheckFinal(0, false, 0,
          "Gateway " + ipString(gw) + " did not respond on TCP 80 or 443", ipString(gw));
        diagStage = DST_NET_PROBE;
        diagProbeIdx = 0;
      } else {
        diagStage = DST_GW_PROBE;
      }
    }
    return;
  }

  if (diagStage == DST_NET_PROBE) {
    if (diagProbeIdx >= DIAG_NET_TARGET_COUNT) {
      diagCheckFinal(1, false, 0,
        "No TCP response from 1.1.1.1:443, 8.8.8.8:53 or 9.9.9.9:53", "");
      diagStage = DST_DNS_SEND;
      return;
    }
    const uint16_t *t = DIAG_NET_TARGETS[diagProbeIdx];
    diagNetHost[0] = (uint8_t)t[0];
    diagNetHost[1] = (uint8_t)t[1];
    diagNetHost[2] = (uint8_t)t[2];
    diagNetHost[3] = (uint8_t)t[3];
    diagNetPort = t[4];
    IPAddress tip((uint8_t)t[0], (uint8_t)t[1], (uint8_t)t[2], (uint8_t)t[3]);
    if (!tcpProbeStart(diagProbe, tip, diagNetPort, PROBE_TIMEOUT_MS)) {
      diagProbeIdx++;
      return;
    }
    diagStage = DST_NET_WAIT;
    return;
  }

  if (diagStage == DST_NET_WAIT) {
    if (!tcpProbePoll(diagProbe)) return;
    uint16_t lat = clampU16(now - diagProbe.startedAt);
    uint8_t res = diagProbe.result;
    tcpProbeReset(diagProbe);
    if (res == PROBE_OK || res == PROBE_REFUSED) {
      IPAddress tip(diagNetHost[0], diagNetHost[1], diagNetHost[2], diagNetHost[3]);
      String tgt = ipString(tip) + ":" + String(diagNetPort);
      diagCheckFinal(1, true, lat,
        tgt + (res == PROBE_OK ? " open" : " closed") + "; host answered in " + String(lat) + " ms",
        tgt);
      diagStage = DST_DNS_SEND;
    } else {
      diagProbeIdx++;
      diagStage = DST_NET_PROBE;
    }
    return;
  }

  if (diagStage == DST_DNS_SEND) {
    IPAddress srv = WiFi.dnsIP(0);
    if ((uint32_t)srv == 0) {
      diagCheckFinal(2, false, 0, "No DNS server address from DHCP", "");
      diagFinishCycle();
      return;
    }
    if (!diagDnsSocketReady) {
      if (!udpBeginEphemeral(diagUdp)) {
        diagCheckFinal(2, false, 0, "Could not open a UDP socket for the DNS check", ipString(srv));
        diagFinishCycle();
        return;
      }
      diagDnsSocketReady = true;
    }
    while (diagUdp.parsePacket() > 0) {
      while (diagUdp.available()) diagUdp.read();
    }
    diagDnsTx = (uint16_t)(esp_random() & 0xFFFF);
    if (diagDnsTx == 0) diagDnsTx = 1;
    uint8_t q[80];
    uint16_t qn = dnsBuildQuery(q, sizeof(q), DIAG_DNS_NAME, diagDnsTx, 1);
    diagDnsServer = srv;
    bool sent = false;
    if (qn && diagUdp.beginPacket(srv, 53)) {
      diagUdp.write(q, qn);
      sent = diagUdp.endPacket() ? true : false;
    }
    if (!sent) {
      diagCheckFinal(2, false, 0, "Could not send the DNS check query to " + ipString(srv), ipString(srv));
      diagFinishCycle();
      return;
    }
    diagDnsSentAt = now;
    diagStage = DST_DNS_WAIT;
    return;
  }

  if (diagStage == DST_DNS_WAIT) {
    int ps = diagUdp.parsePacket();
    if (ps > 0) {
      if (ps > 512) {
        while (diagUdp.available()) diagUdp.read();
      } else {
        uint8_t r[512];
        int rl = diagUdp.read(r, sizeof(r));
        IPAddress from = diagUdp.remoteIP();
        if (rl >= 12 && from == diagDnsServer && (r[2] & 0x80) &&
            ((((uint16_t)r[0] << 8) | r[1]) == diagDnsTx)) {
          uint16_t lat = clampU16(now - diagDnsSentAt);
          uint8_t rcode = r[3] & 0x0F;
          String tgt = ipString(diagDnsServer);
          if (rcode == 0) {
            IPAddress ans;
            bool haveAns = dnsFirstARecord(r, rl, ans);
            String detail = String(DIAG_DNS_NAME) +
              (haveAns ? (" resolved to " + ipString(ans)) : String(" answered (no A record)")) +
              " in " + String(lat) + " ms";
            diagCheckFinal(2, true, lat, detail, tgt);
          } else {
            diagCheckFinal(2, false, lat,
              String(DIAG_DNS_NAME) + " failed: " + tgt + " returned " + dnsRcodeName(rcode), tgt);
          }
          diagFinishCycle();
          return;
        }
      }
    }
    if ((uint32_t)(now - diagDnsSentAt) >= DNS_CHECK_TIMEOUT_MS) {
      diagCheckFinal(2, false, 0,
        "No DNS reply from " + ipString(diagDnsServer) + " within " +
        String(DNS_CHECK_TIMEOUT_MS) + " ms", ipString(diagDnsServer));
      diagFinishCycle();
    }
    return;
  }
}

/* ---------------- DNS LISTENER / FORWARDER ---------------- */

void dnsRecordRecent(const String &source, const String &domain, bool malformed) {
  DnsRecentEntry &e = dnsRecent[dnsRecentHead];
  e.used = true;
  e.at = millis();
  e.source = source;
  e.domain = domain;
  e.malformed = malformed;
  dnsRecentHead = (dnsRecentHead + 1) % DNS_RECENT_MAX;
  if (dnsRecentCount < DNS_RECENT_MAX) dnsRecentCount++;
}

void recordDomain(const String &domain) {
  if (!domain.length()) return;
  DomainRecord *slot = nullptr;
  for (uint8_t i = 0; i < MAX_DNS_DOMAINS; i++) {
    if (domains[i].used && domains[i].domain == domain) {
      slot = &domains[i];
      break;
    }
    if (!domains[i].used && !slot) slot = &domains[i];
  }
  if (!slot) {
    slot = &domains[0];
    for (uint8_t i = 1; i < MAX_DNS_DOMAINS; i++) {
      if ((int32_t)(domains[i].lastSeen - slot->lastSeen) < 0) slot = &domains[i];
    }
  }
  if (!slot->used || slot->domain != domain) {
    slot->used = true;
    slot->domain = domain;
    slot->count = 0;
  }
  slot->count++;
  slot->lastSeen = millis();
}

IPAddress dnsResolveUpstream() {
  if (dnsUpstream.length()) {
    IPAddress ip;
    if (parseIpv4(dnsUpstream, ip)) return ip;
  }
  if (staIsConnected()) return WiFi.dnsIP(0);
  return IPAddress(0, 0, 0, 0);
}

void dnsStop() {
  if (dnsStarted) {
    dnsUdp.stop();
    dnsStarted = false;
  }
  if (dnsUpReady) {
    dnsUpUdp.stop();
    dnsUpReady = false;
  }
  for (uint8_t i = 0; i < DNS_FWD_SLOTS; i++) dnsSlots[i].used = false;
  dnsForwardActive = false;
  dnsBindError = "";
}

void dnsConfigureRuntime(const String &why, const String &source, const String &severity) {
  dnsStop();
  dnsForwardEnabled = (dnsMode == 1);
  if (!dnsEnabled) {
    addEvent("DNS", source, why + ": listener disabled", severity);
    return;
  }
  if (!dnsUdp.begin(DNS_PORT)) {
    dnsBindError = "Could not bind UDP/53";
    addEvent("ERROR", "local", "Could not bind UDP/53", "WARN");
    return;
  }
  dnsStarted = true;
  if (dnsMode == 1) {
    if (udpBeginEphemeral(dnsUpUdp)) {
      dnsUpReady = true;
      dnsForwardActive = true;
    } else {
      dnsBindError = "Could not open the upstream UDP socket";
    }
  }
  addEvent("DNS", source,
    why + ": " + String(dnsMode == 1 ? "forwarding proxy" : "NXDOMAIN sinkhole") + " on UDP/53", severity);
}

void dnsSendFromListener(const uint8_t *buf, uint16_t n, IPAddress ip, uint16_t port) {
  if (dnsUdp.beginPacket(ip, port)) {
    dnsUdp.write(buf, n);
    dnsUdp.endPacket();
  }
}

void dnsReplyError(const uint8_t *query, int qlen, IPAddress ip, uint16_t port, uint8_t rcode) {
  uint8_t resp[512];
  uint16_t n = dnsBuildError(query, (uint16_t)qlen, resp, rcode);
  if (n) dnsSendFromListener(resp, n, ip, port);
}

void dnsHandleQuery(const uint8_t *packet, int len, IPAddress remote, uint16_t remotePort) {
  uint32_t now = millis();
  String sourceIp = ipString(remote);
  totalDnsQueries++;
  DeviceRecord *dev = findOrCreateDevice(sourceIp, String(""), OBS_DNS);
  if (dev) {
    dev->methods |= OBS_DNS;
    dev->queries++;
    dev->lastSeen = now;
  }

  String domain = parseDnsName(packet, len);
  uint16_t qEnd = dnsQuestionEnd(packet, (uint16_t)len);
  if (domain.length() == 0 || qEnd == 0) {
    dnsMalformed++;
    dnsRecordRecent(sourceIp, domain, true);
    addEvent("DNS_QUERY", sourceIp,
      "Malformed DNS query (" + String(len) + " bytes)", "INFO");
    return;
  }

  recordDomain(domain);
  dnsRecordRecent(sourceIp, domain, false);

  /* Query rate over a rolling 60 s window. */
  dnsWindow[dnsWindowCursor] = now;
  dnsWindowCursor = (dnsWindowCursor + 1) % DNS_WINDOW;
  if (dnsWindowCount < DNS_WINDOW) dnsWindowCount++;
  uint16_t burst = 0;
  for (uint8_t i = 0; i < DNS_WINDOW; i++) {
    if (dnsWindow[i] && (uint32_t)(now - dnsWindow[i]) <= 60000UL) burst++;
  }
  if (burst > dnsPeakPerMin) dnsPeakPerMin = burst;
  if (detectionEnabled && burst >= DNS_BURST_THRESHOLD &&
      (lastDnsAlert == 0 || (uint32_t)(now - lastDnsAlert) > ALERT_COOLDOWN_MS)) {
    lastDnsAlert = now;
    lastDnsBurstAt = now;
    addEvent("DNS_RATE", sourceIp,
      "DNS burst detected: " + String(burst) + " queries/min", "HIGH");
  }

  addEvent("DNS_QUERY", sourceIp, "Query for " + domain, "INFO");

  if (dnsMode != 1) {
    /* Sinkhole mode: answer NXDOMAIN. This is NOT a recursive resolver. */
    dnsBlocked++;
    dnsReplyError(packet, len, remote, remotePort, 3);
    return;
  }

  /* Forward mode: bounded proxy with per-query timeout. */
  IPAddress up = dnsResolveUpstream();
  if ((uint32_t)up == 0 || !dnsUpReady) {
    dnsForwardFailed++;
    dnsReplyError(packet, len, remote, remotePort, 2);
    return;
  }
  DnsSlot *slot = nullptr;
  for (uint8_t i = 0; i < DNS_FWD_SLOTS; i++) {
    if (!dnsSlots[i].used) { slot = &dnsSlots[i]; break; }
  }
  if (!slot) {
    dnsForwardFailed++;
    dnsReplyError(packet, len, remote, remotePort, 2);
    return;
  }
  uint16_t upTx = (uint16_t)(esp_random() & 0xFFFF);
  if (upTx == 0) upTx = 1;
  slot->used = true;
  slot->clientIp = remote;
  slot->clientPort = remotePort;
  slot->clientTx = (uint16_t)(((uint16_t)packet[0] << 8) | packet[1]);
  slot->upTx = upTx;
  memcpy(slot->packet, packet, len);
  slot->packet[0] = (uint8_t)(upTx >> 8);
  slot->packet[1] = (uint8_t)(upTx & 0xFF);
  slot->len = (uint16_t)len;
  slot->startedAt = now;
  bool sent = false;
  if (dnsUpUdp.beginPacket(up, 53)) {
    dnsUpUdp.write(slot->packet, len);
    sent = dnsUpUdp.endPacket() ? true : false;
  }
  if (!sent) {
    slot->used = false;
    dnsForwardFailed++;
    dnsReplyError(packet, len, remote, remotePort, 2);
    return;
  }
  dnsForwarded++;
}

void processDns() {
  if (!dnsEnabled || !dnsStarted) return;

  for (uint8_t n = 0; n < 4; n++) {
    int packetSize = dnsUdp.parsePacket();
    if (packetSize <= 0) break;
    if (packetSize < 12 || packetSize > 512) {
      while (dnsUdp.available()) dnsUdp.read();
      dnsMalformed++;
      dnsRecordRecent(ipString(dnsUdp.remoteIP()), String(""), true);
      continue;
    }
    uint8_t packet[512];
    int len = dnsUdp.read(packet, sizeof(packet));
    IPAddress remote = dnsUdp.remoteIP();
    uint16_t remotePort = dnsUdp.remotePort();
    if (len < 12) continue;
    if (packet[2] & 0x80) continue;  /* already a response: ignore */
    dnsHandleQuery(packet, len, remote, remotePort);
  }

  if (dnsMode != 1 || !dnsUpReady) return;

  for (uint8_t n = 0; n < 4; n++) {
    int packetSize = dnsUpUdp.parsePacket();
    if (packetSize <= 0) break;
    if (packetSize > 512) {
      while (dnsUpUdp.available()) dnsUpUdp.read();
      continue;
    }
    uint8_t buf[512];
    int len = dnsUpUdp.read(buf, sizeof(buf));
    IPAddress from = dnsUpUdp.remoteIP();
    if (len < 12) continue;
    if (!(buf[2] & 0x80)) continue;
    if (from != dnsResolveUpstream()) continue;
    uint16_t tx = (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
    for (uint8_t i = 0; i < DNS_FWD_SLOTS; i++) {
      if (!dnsSlots[i].used || dnsSlots[i].upTx != tx) continue;
      uint8_t cTxHi = (uint8_t)(dnsSlots[i].clientTx >> 8);
      uint8_t cTxLo = (uint8_t)(dnsSlots[i].clientTx & 0xFF);
      buf[0] = cTxHi;
      buf[1] = cTxLo;
      dnsSendFromListener(buf, (uint16_t)len, dnsSlots[i].clientIp, dnsSlots[i].clientPort);
      dnsSlots[i].used = false;
      dnsAllowed++;
      break;
    }
  }

  uint32_t now = millis();
  for (uint8_t i = 0; i < DNS_FWD_SLOTS; i++) {
    if (!dnsSlots[i].used) continue;
    if ((uint32_t)(now - dnsSlots[i].startedAt) < DNS_FWD_TIMEOUT_MS) continue;
    uint8_t sb[512];
    uint16_t n = dnsBuildError(dnsSlots[i].packet, dnsSlots[i].len, sb, 2);
    if (n) {
      sb[0] = (uint8_t)(dnsSlots[i].clientTx >> 8);
      sb[1] = (uint8_t)(dnsSlots[i].clientTx & 0xFF);
      dnsSendFromListener(sb, n, dnsSlots[i].clientIp, dnsSlots[i].clientPort);
    }
    dnsSlots[i].used = false;
    dnsForwardFailed++;
  }
}

/* ---------------- WI-FI SCAN (NON-BLOCKING) ---------------- */

uint32_t wifiScanRetryAfterMs() {
  if (!wifiScanLastStart) return 0;
  uint32_t el = (uint32_t)(millis() - wifiScanLastStart);
  return el < SCAN_MIN_GAP_MS ? (SCAN_MIN_GAP_MS - el) : 0;
}

/* 0 started, 1 already running, 2 rate limited, 3 failed to start */
uint8_t wifiScanStart() {
  uint32_t now = millis();
  if (wifiScanState == 1) return 1;
  if (wifiScanRetryAfterMs() > 0) return 2;
  wifiScanCount = 0;
  wifiScanTotal = 0;
  wifiScanFinishedAt = 0;
  int r = WiFi.scanNetworks(true, true);
  wifiScanLastStart = now;
  if (r == WIFI_SCAN_FAILED) {
    wifiScanState = 3;
    wifiScanFinishedAt = now;
    return 3;
  }
  wifiScanState = 1;
  wifiScanStartedAt = now;
  return 0;
}

void wifiScanLoop() {
  if (wifiScanState != 1) return;
  uint32_t now = millis();
  int16_t n = WiFi.scanComplete();
  if (n == WIFI_SCAN_RUNNING) {
    if ((uint32_t)(now - wifiScanStartedAt) >= SCAN_TIMEOUT_MS) {
      WiFi.scanDelete();
      wifiScanState = 3;
      wifiScanFinishedAt = now;
    }
    return;
  }
  if (n < 0) {
    WiFi.scanDelete();
    wifiScanState = 3;
    wifiScanFinishedAt = now;
    return;
  }
  wifiScanTotal = n;
  wifiScanCount = 0;
  for (int i = 0; i < n && wifiScanCount < MAX_SCAN_RESULTS; i++) {
    ApRecord &rec = wifiScanResults[wifiScanCount];
    String ssid = WiFi.SSID(i);
    memset(rec.ssid, 0, sizeof(rec.ssid));
    strncpy(rec.ssid, ssid.c_str(), 32);
    rec.ssid[32] = 0;
    rec.rssi = (int8_t)WiFi.RSSI(i);
    rec.channel = (uint8_t)WiFi.channel(i);
    rec.secure = WiFi.encryptionType(i) != WIFI_AUTH_OPEN;
    wifiScanCount++;
  }
  WiFi.scanDelete();
  wifiScanState = 2;
  wifiScanFinishedAt = now;
}

const char *wifiScanStateName() {
  switch (wifiScanState) {
    case 1: return "running";
    case 2: return "done";
    case 3: return "failed";
    default: return "idle";
  }
}

String wifiScanNetworksJson() {
  String out = "[";
  for (uint8_t i = 0; i < wifiScanCount; i++) {
    if (i) out += ",";
    out += "{\"ssid\":\"" + jsonEscape(String(wifiScanResults[i].ssid)) + "\",\"rssi\":" +
      String(wifiScanResults[i].rssi) + ",\"channel\":" + String(wifiScanResults[i].channel) +
      ",\"security\":\"" + (wifiScanResults[i].secure ? "Secured" : "Open") + "\"}";
  }
  out += "]";
  return out;
}

String wifiScanStatusJson() {
  uint32_t now = millis();
  String out = "{";
  out += "\"state\":\"" + String(wifiScanStateName()) + "\"";
  out += ",\"count\":" + String(wifiScanCount);
  out += ",\"totalFound\":" + String(wifiScanTotal);
  out += ",\"maxResults\":" + String(MAX_SCAN_RESULTS);
  out += ",\"startedAgoSec\":" + String(wifiScanStartedAt ? (long)((uint32_t)(now - wifiScanStartedAt) / 1000UL) : -1);
  out += ",\"finishedAgoSec\":" + String(wifiScanFinishedAt ? (long)((uint32_t)(now - wifiScanFinishedAt) / 1000UL) : -1);
  out += ",\"networks\":" + wifiScanNetworksJson() + "}";
  return out;
}

/* Legacy v2.1 endpoint: waits (bounded) for an async scan, preferring a fresh cache. */
String wifiScanJson() {
  uint32_t start = millis();
  bool cached = (wifiScanState == 2 && wifiScanFinishedAt &&
                 (uint32_t)(start - wifiScanFinishedAt) < SCAN_FRESH_MS);
  if (!cached) {
    if (wifiScanState != 1) wifiScanStart();
    while (wifiScanState == 1 && (uint32_t)(millis() - start) < 4500UL) {
      wifiScanLoop();
      delay(5);
    }
  }
  String out = "{\"count\":" + String(wifiScanCount) + ",\"networks\":" + wifiScanNetworksJson();
  out += ",\"cached\":" + String(cached ? "true" : "false");
  out += ",\"ageSec\":" + String(wifiScanFinishedAt ? (long)((uint32_t)(millis() - wifiScanFinishedAt) / 1000UL) : -1);
  out += ",\"state\":\"" + String(wifiScanStateName()) + "\"}";
  return out;
}

/* ---------------- LOCAL PORT CHECK ---------------- */

const char *portStateName(uint8_t s) {
  switch (s) {
    case 1: return "open";
    case 2: return "closed";
    case 3: return "timeout";
    case 4: return "error";
    default: return "pending";
  }
}

bool portScanInScope(const IPAddress &ip) {
  uint32_t a = (uint32_t)ip;
  if (a == 0 || a == 0xFFFFFFFFUL) return false;
  const uint8_t *b = (const uint8_t *)&a;
  if (b[0] == 0 || b[0] == 127 || b[0] >= 224) return false;
  if (b[0] == 169 && b[1] == 254) return false;
  if (staIsConnected()) {
    uint32_t own = (uint32_t)WiFi.localIP();
    uint32_t mask = (uint32_t)WiFi.subnetMask();
    if (a == own) return false;
    if (mask != 0 && (a & mask) == (own & mask)) return true;
  }
  /* SENTINEL setup AP subnet 192.168.4.0/24 (own AP address, network and broadcast excluded). */
  if (b[0] == 192 && b[1] == 168 && b[2] == 4 && b[3] != 1 && b[3] != 0 && b[3] != 255) return true;
  return false;
}

void portScanFinish(const String &error) {
  tcpProbeReset(portScan.probe);
  portScan.probeStarted = false;
  portScan.state = 2;
  portScan.finishedAt = millis();
  portScan.error = error;
  for (uint8_t i = 0; i < portScan.portCount; i++) {
    if (portScan.results[i] == 0) portScan.results[i] = 3;
  }
  String summary;
  for (uint8_t i = 0; i < portScan.portCount; i++) {
    if (i) summary += ", ";
    summary += String(portScan.ports[i]) + " " + portStateName(portScan.results[i]);
  }
  if (error.length()) summary += " (" + error + ")";
  addEvent("DIAG", "local-admin", "Port check " + portScan.ip + ": " + summary, "INFO");
}

void portScanBegin(const String &ipStr, const IPAddress &ip, const uint16_t *ports, uint8_t n) {
  uint32_t now = millis();
  tcpProbeReset(portScan.probe);
  portScan.state = 1;
  portScan.ip = ipStr;
  portScan.target = ip;
  portScan.portCount = n;
  for (uint8_t i = 0; i < PORTSCAN_MAX_PORTS; i++) {
    portScan.ports[i] = (i < n) ? ports[i] : 0;
    portScan.results[i] = 0;
    portScan.latency[i] = 0;
  }
  portScan.idx = 0;
  portScan.startedAt = now;
  portScan.finishedAt = 0;
  portScan.lastStartAt = now;
  portScan.error = "";
  portScan.probeStarted = false;
}

void portScanLoop() {
  if (portScan.state != 1) return;
  uint32_t now = millis();
  if ((uint32_t)(now - portScan.startedAt) >= PORTSCAN_JOB_TIMEOUT_MS) {
    portScanFinish("port check timed out");
    return;
  }
  if (portScan.idx >= portScan.portCount) {
    portScanFinish("");
    return;
  }
  if (!portScan.probeStarted) {
    portScan.probeStarted = true;
    if (!tcpProbeStart(portScan.probe, portScan.target, portScan.ports[portScan.idx], PORTSCAN_PROBE_TIMEOUT_MS)) {
      portScan.results[portScan.idx] = 4;
      portScan.latency[portScan.idx] = 0;
      portScan.idx++;
      portScan.probeStarted = false;
    }
    return;
  }
  if (!tcpProbePoll(portScan.probe)) return;
  portScan.latency[portScan.idx] = clampU16(now - portScan.probe.startedAt);
  uint8_t r = portScan.probe.result;
  portScan.results[portScan.idx] = (r == PROBE_OK) ? 1 : (r == PROBE_REFUSED ? 2 : (r == PROBE_TIMEOUT ? 3 : 4));
  tcpProbeReset(portScan.probe);
  portScan.probeStarted = false;
  portScan.idx++;
  if (portScan.idx >= portScan.portCount) portScanFinish("");
}

String portScanJson() {
  uint32_t now = millis();
  String out = "{";
  out += "\"state\":\"" + String(portScan.state == 1 ? "running" : (portScan.state == 2 ? "done" : "idle")) + "\"";
  out += ",\"ip\":\"" + jsonEscape(portScan.ip) + "\"";
  out += ",\"maxPorts\":" + String(PORTSCAN_MAX_PORTS);
  out += ",\"startedAgoSec\":" + String(portScan.state ? (long)((uint32_t)(now - portScan.startedAt) / 1000UL) : -1);
  out += ",\"finishedAgoSec\":" + String(portScan.finishedAt ? (long)((uint32_t)(now - portScan.finishedAt) / 1000UL) : -1);
  out += ",\"error\":\"" + jsonEscape(portScan.error) + "\"";
  out += ",\"results\":[";
  if (portScan.state != 0) {
    for (uint8_t i = 0; i < portScan.portCount; i++) {
      if (i) out += ",";
      out += "{\"port\":" + String(portScan.ports[i]) + ",\"state\":\"" + portStateName(portScan.results[i]) +
        "\",\"latencyMs\":" + String(portScan.latency[i]) + "}";
    }
  }
  out += "]}";
  return out;
}

/* ---------------- OPTIONAL READ-ONLY ROUTER API CLIENT ---------------- */

const char *routerStateName(uint8_t s) {
  switch (s) {
    case RTR_WAITING_LINK: return "waiting_link";
    case RTR_IDLE: return "idle";
    case RTR_OK: return "ok";
    case RTR_HTTP_ERROR: return "http_error";
    case RTR_AUTH_REJECTED: return "auth_rejected";
    case RTR_UNREACHABLE: return "unreachable";
    case RTR_INVALID_CONFIG: return "invalid_config";
    default: return "disabled";
  }
}

/* Validates routerUrl/routerUser/routerPass. Returns "" when valid, else a reason. */
String routerValidateConfig(IPAddress *hostOut, uint16_t *portOut, String *pathOut) {
  String url = routerUrl;
  url.trim();
  if (url.length() == 0) return "Router URL is empty";
  if (url.length() > 160) return "Router URL is too long (max 160 characters)";
  if (url.startsWith("https://")) return "Only http:// URLs are supported (no TLS on this device)";
  if (!url.startsWith("http://")) return "Router URL must start with http://";
  String rest = url.substring(7);
  int slash = rest.indexOf('/');
  String hostPort = slash >= 0 ? rest.substring(0, slash) : rest;
  String path = slash >= 0 ? rest.substring(slash) : String("/");
  if (hostPort.length() == 0) return "Router URL has no host";
  for (size_t i = 0; i < hostPort.length(); i++) {
    char c = hostPort[i];
    if (!((c >= '0' && c <= '9') || c == '.' || c == ':')) return "Router URL host must be an IPv4 address with optional port";
  }
  int colon = hostPort.indexOf(':');
  String hostStr = colon >= 0 ? hostPort.substring(0, colon) : hostPort;
  long port = 80;
  if (colon >= 0) {
    String ps = hostPort.substring(colon + 1);
    if (ps.length() == 0 || ps.length() > 5) return "Router URL port is not valid";
    for (size_t i = 0; i < ps.length(); i++) {
      if (ps[i] < '0' || ps[i] > '9') return "Router URL port is not valid";
    }
    port = ps.toInt();
    if (port < 1 || port > 65535) return "Router URL port is out of range";
  }
  IPAddress ip;
  if (!parseIpv4(hostStr, ip)) return "Router URL host must be a valid IPv4 address (DNS names are not supported)";
  if (path.length() > 80) return "Router URL path is too long (max 80 characters)";
  for (size_t i = 0; i < path.length(); i++) {
    uint8_t c = (uint8_t)path[i];
    if (c < 0x21 || c > 0x7E) return "Router URL path contains invalid characters";
  }
  if (routerUser.length() > 64) return "Router API username is too long (max 64)";
  if (routerPass.length() > 128) return "Router API password is too long (max 128)";
  for (size_t i = 0; i < routerUser.length(); i++) {
    if ((uint8_t)routerUser[i] < 0x20) return "Router API username contains control characters";
  }
  for (size_t i = 0; i < routerPass.length(); i++) {
    if ((uint8_t)routerPass[i] < 0x20) return "Router API password contains control characters";
  }
  if (hostOut) *hostOut = ip;
  if (portOut) *portOut = (uint16_t)port;
  if (pathOut) *pathOut = path;
  return "";
}

void routerCloseSocket() {
  if (routerFd >= 0) {
    close(routerFd);
    routerFd = -1;
  }
  routerPhase = 0;
}

void routerFail(uint8_t state, const String &err, uint32_t pollMs) {
  routerCloseSocket();
  routerNextAt = millis() + pollMs;
  uint8_t prev = routerState;
  routerState = state;
  routerError = err;
  if (prev != state) {
    addEvent("ROUTER", "local", "Read-only router API request failed: " + err, "WARN");
  }
}

void routerHandleResponse() {
  uint32_t now = millis();
  String rx = routerRx;
  routerCloseSocket();
  int sep = rx.indexOf("\r\n\r\n");
  String head = sep >= 0 ? rx.substring(0, sep) : rx;
  String body = sep >= 0 ? rx.substring(sep + 4) : String("");
  int sp = head.indexOf(' ');
  uint16_t code = 0;
  if (sp >= 0 && sp + 4 <= (int)head.length()) {
    code = (uint16_t)head.substring(sp + 1, sp + 4).toInt();
  }
  routerHttpStatus = code;
  if (body.length() > ROUTER_BODY_MAX) {
    body = body.substring(0, ROUTER_BODY_MAX);
    routerBodyTruncated = true;
  }
  routerBody = body;
  if (code == 0) {
    routerFail(RTR_HTTP_ERROR, "Invalid HTTP response from the router API endpoint", ROUTER_POLL_ERR_MS);
    routerHttpStatus = code;
    return;
  }
  if (code == 401 || code == 403) {
    uint8_t prev = routerState;
    routerState = RTR_AUTH_REJECTED;
    routerError = String("Router API rejected the credentials (HTTP ") + String(code) + ")";
    routerNextAt = now + ROUTER_POLL_AUTH_MS;
    if (prev != RTR_AUTH_REJECTED) {
      addEvent("ROUTER", "local", "Read-only router API request failed: " + routerError, "WARN");
    }
    return;
  }
  if (code >= 200 && code < 300) {
    routerState = RTR_OK;
    routerError = "";
    routerLastOkAt = now;
    routerNextAt = now + ROUTER_POLL_OK_MS;
    addEvent("ROUTER", "local",
      "Read-only router API fetch succeeded (HTTP " + String(code) + ", " + String(body.length()) + " bytes)", "INFO");
    return;
  }
  routerFail(RTR_HTTP_ERROR, String("Router API returned HTTP ") + String(code), ROUTER_POLL_ERR_MS);
}

void routerApiLoop() {
  uint32_t now = millis();
  if (!routerEnabled) {
    routerCloseSocket();
    if (routerState != RTR_DISABLED) {
      routerState = RTR_DISABLED;
      routerError = "";
      routerHttpStatus = 0;
    }
    return;
  }
  IPAddress host;
  uint16_t port = 80;
  String path;
  String cfgErr = routerValidateConfig(&host, &port, &path);
  if (cfgErr.length()) {
    if (routerPhase != 0) routerCloseSocket();
    if (routerState != RTR_INVALID_CONFIG || routerError != cfgErr) {
      uint8_t prev = routerState;
      routerState = RTR_INVALID_CONFIG;
      routerError = cfgErr;
      if (prev != RTR_INVALID_CONFIG) {
        addEvent("ROUTER", "local", "Router API configuration invalid: " + cfgErr, "WARN");
      }
    }
    return;
  }
  if (!staIsConnected()) {
    if (routerPhase != 0) routerCloseSocket();
    if (routerState != RTR_WAITING_LINK) {
      routerState = RTR_WAITING_LINK;
      routerError = "";
    }
    return;
  }
  if (routerState == RTR_WAITING_LINK || routerState == RTR_INVALID_CONFIG || routerState == RTR_DISABLED) {
    routerState = RTR_IDLE;
  }

  if (routerPhase == 0) {
    if ((int32_t)(now - routerNextAt) < 0) return;
    routerLastAt = now;
    routerRx = "";
    routerHttpStatus = 0;
    routerBodyTruncated = false;
    routerTx = String("GET ") + path + " HTTP/1.1\r\nHost: " + ipString(host);
    if (port != 80) routerTx += ":" + String(port);
    routerTx += "\r\nUser-Agent: SENTINEL/" + String(FW_VERSION) + "\r\nAccept: */*\r\n";
    if (routerUser.length() || routerPass.length()) {
      routerTx += "Authorization: Basic " + base64Encode(routerUser + ":" + routerPass) + "\r\n";
    }
    routerTx += "Connection: close\r\n\r\n";
    routerTxOff = 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
      routerFail(RTR_UNREACHABLE, String("Could not create socket (errno ") + String(errno) + ")", ROUTER_POLL_ERR_MS);
      return;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = (uint32_t)host;
    int r = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (r == 0) {
      routerFd = fd;
      routerPhase = 2;
    } else if (errno == EINPROGRESS || errno == EWOULDBLOCK || errno == EAGAIN) {
      routerFd = fd;
      routerPhase = 1;
    } else {
      int e = errno;
      close(fd);
      routerFail(RTR_UNREACHABLE,
        String("Connect failed (") + (e == ECONNREFUSED ? "connection refused" : ("errno " + String(e))) + ")",
        ROUTER_POLL_ERR_MS);
      return;
    }
    routerPhaseAt = now;
    routerDeadline = now + ROUTER_TIMEOUT_MS;
  }

  if ((int32_t)(now - routerDeadline) >= 0) {
    routerFail(RTR_UNREACHABLE, "Request timed out after " + String(ROUTER_TIMEOUT_MS) + " ms", ROUTER_POLL_ERR_MS);
    return;
  }

  if (routerPhase == 1) {
    fd_set wfds, efds;
    FD_ZERO(&wfds);
    FD_ZERO(&efds);
    FD_SET(routerFd, &wfds);
    FD_SET(routerFd, &efds);
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 0;
    int r = select(routerFd + 1, NULL, &wfds, &efds, &tv);
    if (r < 0) {
      routerFail(RTR_UNREACHABLE, String("Connect wait failed (errno ") + String(errno) + ")", ROUTER_POLL_ERR_MS);
      return;
    }
    if (r == 0) return;
    int soerr = 0;
    socklen_t sl = sizeof(soerr);
    if (getsockopt(routerFd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 || soerr != 0) {
      routerFail(RTR_UNREACHABLE,
        String("Connect failed (") + (soerr == ECONNREFUSED ? "connection refused" : ("errno " + String(soerr))) + ")",
        ROUTER_POLL_ERR_MS);
      return;
    }
    routerPhase = 2;
  }

  if (routerPhase == 2) {
    while (routerTxOff < routerTx.length()) {
      int n = send(routerFd, routerTx.c_str() + routerTxOff, routerTx.length() - routerTxOff, 0);
      if (n > 0) {
        routerTxOff += (size_t)n;
        continue;
      }
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
      routerFail(RTR_UNREACHABLE, String("Send failed (errno ") + String(errno) + ")", ROUTER_POLL_ERR_MS);
      return;
    }
    routerPhase = 3;
  }

  if (routerPhase == 3) {
    for (uint8_t k = 0; k < 4; k++) {
      char buf[384];
      int n = recv(routerFd, buf, sizeof(buf), 0);
      if (n > 0) {
        size_t room = ROUTER_RX_MAX > routerRx.length() ? (size_t)(ROUTER_RX_MAX - routerRx.length()) : 0;
        if (room > 0) {
          size_t take = (size_t)n < room ? (size_t)n : room;
          routerRx.concat(buf, take);
        }
        if (routerRx.length() >= ROUTER_RX_MAX) {
          routerHandleResponse();
          return;
        }
        continue;
      }
      if (n == 0) {
        routerHandleResponse();
        return;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) return;
      routerFail(RTR_UNREACHABLE, String("Receive failed (errno ") + String(errno) + ")", ROUTER_POLL_ERR_MS);
      return;
    }
  }
}

/* ================================================================
 * v2.3 PHYSICAL SECURITY - dual MPU6050 + HW-201 IR
 * All polling is non-blocking and driven from loop(). Nothing here
 * allocates memory after setup and no extra FreeRTOS task is used.
 * ================================================================ */

/* ---- NVS helpers: every config read/write goes through these so the
       diagnostics panel can report genuine load/save/error counters ---- */
static bool nvsOpen(bool readOnly) {
  bool ok = prefs.begin("sentinel", readOnly);
  if (!ok) {
    sysc.nvsErrors++;
    sysc.nvsLastOk = false;
  } else if (readOnly) {
    sysc.nvsLoads++;
  }
  return ok;
}

static void nvsPutBool(const char *key, bool v) {
  if (prefs.putBool(key, v) == 0) { sysc.nvsErrors++; sysc.nvsLastOk = false; }
  else sysc.nvsDirty = true;
}

static void nvsPutString(const char *key, const String &v) {
  if (prefs.putString(key, v) == 0) { sysc.nvsErrors++; sysc.nvsLastOk = false; }
  else sysc.nvsDirty = true;
}

static void nvsPutFloat(const char *key, float v) {
  if (prefs.putFloat(key, v) == 0) { sysc.nvsErrors++; sysc.nvsLastOk = false; }
  else sysc.nvsDirty = true;
}

static void nvsPutUShort(const char *key, uint16_t v) {
  if (prefs.putUShort(key, v) == 0) { sysc.nvsErrors++; sysc.nvsLastOk = false; }
  else sysc.nvsDirty = true;
}

static void nvsPutChar(const char *key, int8_t v) {
  if (prefs.putChar(key, v) == 0) { sysc.nvsErrors++; sysc.nvsLastOk = false; }
  else sysc.nvsDirty = true;
}

/* Ends a write session and counts it once, however many keys were written. */
static void nvsCommit() {
  if (sysc.nvsDirty) {
    sysc.nvsSaves++;
    sysc.nvsLastSaveAt = millis();
    sysc.nvsDirty = false;
  }
  prefs.end();
}

/* ---- Wi-Fi / service status helpers shared by health and tests ---- */
static bool apIsUp() {
  return (WiFi.getMode() & WIFI_MODE_AP) && ((uint32_t)WiFi.softAPIP() != 0);
}

static void tcpListenerStats(uint8_t &enabled, uint8_t &listening) {
  enabled = 0;
  listening = 0;
  for (size_t i = 0; i < SERVICE_COUNT; i++) {
    if (!services[i].enabled) continue;
    enabled++;
    if (services[i].listening) listening++;
  }
}

/* ---- I2C primitives ---- */
static bool i2cProbe(uint8_t addr) {
  /* Retry short address probes to tolerate a transient start-up/bus timing miss. */
  for (uint8_t attempt = 0; attempt < 3; attempt++) {
    Wire.beginTransmission(addr);
    if (Wire.endTransmission() == 0) return true;
    delay(2);
  }
  return false;
}

/*
 * Restart the ESP32 I2C controller. If SDA is held low, perform the standard
 * up-to-nine SCL pulse bus-clear sequence and generate a STOP before Wire.begin().
 * This cannot make an electrically absent device acknowledge; it only clears
 * a stuck bus/peripheral state.
 */
static bool i2cRecoverBus() {
  Wire.end();

  pinMode(PIN_I2C_SDA, INPUT_PULLUP);
  pinMode(PIN_I2C_SCL, INPUT_PULLUP);
  delayMicroseconds(10);

  bool sclReleased = (digitalRead(PIN_I2C_SCL) == HIGH);
  if (sclReleased && digitalRead(PIN_I2C_SDA) == LOW) {
    pinMode(PIN_I2C_SCL, OUTPUT_OPEN_DRAIN);
    digitalWrite(PIN_I2C_SCL, HIGH);
    for (uint8_t pulse = 0; pulse < I2C_BUS_CLEAR_PULSES &&
         digitalRead(PIN_I2C_SDA) == LOW; pulse++) {
      digitalWrite(PIN_I2C_SCL, LOW);
      delayMicroseconds(5);
      digitalWrite(PIN_I2C_SCL, HIGH);
      delayMicroseconds(5);
    }

    /* STOP: SDA low while SCL high, then release SDA. */
    pinMode(PIN_I2C_SDA, OUTPUT_OPEN_DRAIN);
    digitalWrite(PIN_I2C_SDA, LOW);
    delayMicroseconds(5);
    digitalWrite(PIN_I2C_SCL, HIGH);
    delayMicroseconds(5);
    digitalWrite(PIN_I2C_SDA, HIGH);
    delayMicroseconds(5);
  }

  pinMode(PIN_I2C_SDA, INPUT_PULLUP);
  pinMode(PIN_I2C_SCL, INPUT_PULLUP);

  bool started = Wire.begin(PIN_I2C_SDA, PIN_I2C_SCL);
  if (started) {
    Wire.setClock(I2C_CLOCK_HZ);
    Wire.setTimeOut(I2C_TIMEOUT_MS);
  }
  delay(2);
  return started && digitalRead(PIN_I2C_SDA) == HIGH &&
         digitalRead(PIN_I2C_SCL) == HIGH;
}

/* Reads n bytes from a register. Returns false on NACK, short read or timeout. */
static bool mpuReadReg(uint8_t addr, uint8_t reg, uint8_t *buf, uint8_t n) {
  Wire.beginTransmission(addr);
  Wire.write(reg);
  if (Wire.endTransmission(false) != 0) return false;
  uint8_t got = (uint8_t)Wire.requestFrom((uint8_t)addr, (uint8_t)n);
  if (got != n) {
    while (Wire.available()) Wire.read();
    return false;
  }
  for (uint8_t i = 0; i < n; i++) buf[i] = (uint8_t)Wire.read();
  return true;
}

static bool mpuWriteReg(uint8_t addr, uint8_t reg, uint8_t val) {
  Wire.beginTransmission(addr);
  Wire.write(reg);
  Wire.write(val);
  return Wire.endTransmission() == 0;
}

/* 0x68 is the MPU6050 default; some clones answer 0x69, 0x70, 0x72 or 0x98. */
static bool mpuWhoAmIAccepted(uint8_t v) {
 return v == 0x68 || v == 0x69 || v == 0x70 || v == 0x72 || v == 0x98 || v == 0x74;
}

/* ---- MPU6050 initialisation (one device at a time, independent) ---- */
static bool mpuInit(MpuSensor &m) {
  uint8_t who = 0;
  bool whoRead = false;
  m.lastInitAt = millis();

  /* A few short retries catch transient bus timing without blocking the main loop long. */
  for (uint8_t attempt = 0; attempt < 3; attempt++) {
    if (mpuReadReg(m.addr, 0x75, &who, 1)) {
      whoRead = true;
      break;
    }
    delay(2);
  }

  if (!whoRead || !mpuWhoAmIAccepted(who)) {
    m.whoAmI = whoRead ? who : 0;
    m.initErrors++;
    m.failStreak = MPU_MAX_FAILS;
    sysc.sensorInitFails++;
    return false;
  }
  m.whoAmI = who;
  /* Wake (PLL with X gyro), DLPF ~44 Hz, 100 Hz sample rate, +/-250 dps, +/-2 g. */
  bool ok = true;
  ok = mpuWriteReg(m.addr, 0x6B, 0x01) && ok;
  ok = mpuWriteReg(m.addr, 0x1A, 0x03) && ok;
  ok = mpuWriteReg(m.addr, 0x19, 0x09) && ok;
  ok = mpuWriteReg(m.addr, 0x1B, 0x00) && ok;
  ok = mpuWriteReg(m.addr, 0x1C, 0x00) && ok;
  if (!ok) {
    m.initErrors++;
    m.failStreak = MPU_MAX_FAILS;
    sysc.sensorInitFails++;
    return false;
  }
  m.failStreak = 0;
  m.primed = false;
  m.orientValid = false;
  return true;
}

/* Logical state change events are rate limited per sensor. */
static void mpuEmit(MpuSensor &m, uint8_t idx, uint32_t now, const String &detail) {
  if (m.lastEventAt && (uint32_t)(now - m.lastEventAt) < SENSOR_EVENT_COOLDOWN_MS) return;
  m.lastEventAt = now;
  sysc.sensorAlerts++;
  addEvent("SENSOR", MPU_SRC[idx], detail, "WARN");
}

/* ---- MPU6050 sample processing: light filtering + detection ---- */
static void mpuProcess(MpuSensor &m, uint8_t idx, const int16_t v[7], uint32_t now) {
  m.rawAx = v[0]; m.rawAy = v[1]; m.rawAz = v[2];
  m.rawTemp = v[3];
  m.rawGx = v[4]; m.rawGy = v[5]; m.rawGz = v[6];

  float ax = (float)v[0] / 16384.0f;   /* +/-2 g range */
  float ay = (float)v[1] / 16384.0f;
  float az = (float)v[2] / 16384.0f;
  float gx = (float)v[4] / 131.0f;     /* +/-250 deg/s range */
  float gy = (float)v[5] / 131.0f;
  float gz = (float)v[6] / 131.0f;

  if (!m.primed) {
    m.fAx = ax; m.fAy = ay; m.fAz = az;
    m.fGx = gx; m.fGy = gy; m.fGz = gz;
    m.primed = true;
  } else {
    const float a = MPU_FILTER_ALPHA;
    m.fAx += a * (ax - m.fAx);
    m.fAy += a * (ay - m.fAy);
    m.fAz += a * (az - m.fAz);
    m.fGx += a * (gx - m.fGx);
    m.fGy += a * (gy - m.fGy);
    m.fGz += a * (gz - m.fGz);
  }

  m.tempC = (float)v[3] / 340.0f + 36.53f;
  m.accel = sqrtf(m.fAx * m.fAx + m.fAy * m.fAy + m.fAz * m.fAz);
  m.gyro = sqrtf(m.fGx * m.fGx + m.fGy * m.fGy + m.fGz * m.fGz);

  /* Vibration: magnitude of the high-pass (raw - filtered) acceleration. */
  float hx = ax - m.fAx, hy = ay - m.fAy, hz = az - m.fAz;
  float hp = sqrtf(hx * hx + hy * hy + hz * hz);
  bool wasVib = m.vibrating;
  if (hp > sensorCfg.vibG) {
    m.lastVibAt = now;
    if (hp > m.vibPeak) m.vibPeak = hp;
  }
  m.vibrating = (m.lastVibAt != 0 && (uint32_t)(now - m.lastVibAt) <= MPU_VIB_HOLD_MS);

  /* Movement: filtered |a| departs from free-fall 1 g. */
  bool wasMoved = m.moved;
  if (fabsf(m.accel - 1.0f) > sensorCfg.moveG) m.lastMoveAt = now;
  m.moved = (m.lastMoveAt != 0 && (uint32_t)(now - m.lastMoveAt) <= 1500UL);

  /* Tilt and orientation from the filtered gravity vector. */
  float mag = m.accel > 0.001f ? m.accel : 0.001f;
  float c = m.fAz / mag;
  if (c > 1.0f) c = 1.0f; else if (c < -1.0f) c = -1.0f;
  m.tiltDeg = acosf(c) * 57.29578f;
  bool wasTilted = m.tilted;
  m.tilted = (m.tiltDeg > (float)sensorCfg.tiltDeg);

  uint8_t o = 1;
  if (fabsf(m.fAz) >= 0.60f) o = (m.fAz > 0) ? 1 : 2;
  else if (fabsf(m.fAx) >= fabsf(m.fAy)) o = (m.fAx > 0) ? 3 : 4;
  else o = (m.fAy > 0) ? 5 : 6;
  bool orientChanged = m.orientValid && (o != m.orientation);
  if (orientChanged) m.lastOrientAt = now;
  if (!m.orientValid || orientChanged) { m.orientation = o; m.orientValid = true; }

  if (orientChanged) {
    mpuEmit(m, idx, now, String("MPU6050 ") + MPU_LABEL[idx] + " orientation changed: " + ORIENT_NAMES[o]);
  } else if (m.tilted && !wasTilted) {
    mpuEmit(m, idx, now, String("MPU6050 ") + MPU_LABEL[idx] + " tilted (" + String(m.tiltDeg, 0) + " deg)");
  }
  if (m.moved && !wasMoved) {
    mpuEmit(m, idx, now, String("MPU6050 ") + MPU_LABEL[idx] + " movement detected (|a| " + String(m.accel, 2) + " g)");
  }
  if (m.vibrating && !wasVib) {
    mpuEmit(m, idx, now, String("MPU6050 ") + MPU_LABEL[idx] + " vibration detected (" + String(m.vibPeak, 2) + " g peak)");
  }
}

/* Reads one 14-byte burst. A sensor that fails MPU_MAX_FAILS reads in a row is
 * taken offline without affecting the other sensor or the rest of the firmware. */
static void mpuPoll(uint8_t idx, uint32_t now) {
  MpuSensor &m = mpu[idx];
  uint8_t buf[14];
  m.reads++;
  if (!mpuReadReg(m.addr, 0x3B, buf, 14)) {
    m.readErrors++;
    sysc.sensorReadFails++;
    if (m.failStreak < 255) m.failStreak++;
    if (m.online && m.failStreak >= MPU_MAX_FAILS) {
      m.online = false;
      m.moved = false;
      m.vibrating = false;
      sysc.i2cErrors++;
      addEvent("SENSOR", MPU_SRC[idx],
        String("MPU6050 ") + MPU_LABEL[idx] + " stopped responding (" + String(m.failStreak) + " read errors)", "WARN");
    }
    return;
  }
  int16_t v[7];
  for (uint8_t i = 0; i < 7; i++) v[i] = (int16_t)((buf[i * 2] << 8) | buf[i * 2 + 1]);
  m.failStreak = 0;
  m.samples++;
  m.lastOkAt = now;
  if (!m.online) {
    bool recovered = m.everOk;
    m.online = true;
    m.primed = false;
    if (recovered) {
      sysc.sensorAlerts++;
      addEvent("SENSOR", MPU_SRC[idx], String("MPU6050 ") + MPU_LABEL[idx] + " responding again", "INFO");
    }
    m.everOk = true;
  }
  mpuProcess(m, idx, v, now);
}

static void mpuTryInit(uint8_t idx) {
  MpuSensor &m = mpu[idx];
  bool wasOnline = m.online;
  bool previousOk = m.everOk;
  if (mpuInit(m)) {
    m.online = true;
    m.primed = false;
    m.everOk = true;
    if (!wasOnline && previousOk) {
      sysc.sensorAlerts++;
      addEvent("SENSOR", MPU_SRC[idx], String("MPU6050 ") + MPU_LABEL[idx] + " back online", "INFO");
    }
  } else {
    m.online = false;

    /*
     * MPU-A gets a controlled I2C controller/bus recovery after repeated failed
     * initialisations. If the bus recovers, reconfigure MPU-B as well because
     * Wire was restarted. MPU-B is never taken offline just because MPU-A failed.
     */
    if (idx == 0 && m.initErrors > 0 &&
        (m.initErrors % MPU_RECOVERY_EVERY) == 0) {
      bool busRecovered = i2cRecoverBus();
      addEvent("SENSOR", "i2c",
        busRecovered ? "I2C controller/bus recovery completed; retrying both IMUs"
                     : "I2C recovery attempted; SDA/SCL still not released",
        busRecovered ? "INFO" : "WARN");

      if (busRecovered) {
        MpuSensor &other = mpu[1];
        if (other.online && !mpuInit(other)) {
          other.online = false;
          addEvent("SENSOR", MPU_SRC[1],
            "MPU6050 B needs reinitialisation after I2C recovery", "WARN");
        }
        if (mpuInit(m)) {
          m.online = true;
          m.everOk = true;
          m.primed = false;
          addEvent("SENSOR", MPU_SRC[0],
            "MPU6050 A recovered after I2C controller/bus reset", "INFO");
          return;
        }
      }
    }

    if (wasOnline) {
      addEvent("SENSOR", MPU_SRC[idx], String("MPU6050 ") + MPU_LABEL[idx] + " re-initialisation failed", "WARN");
    }
  }
}

/* ---- HW-201 IR sensor ---- */
static uint8_t irSampleRaw() {
  return (uint8_t)digitalRead(PIN_IR);
}

static bool irIsActive(uint8_t level) {
  return level == ir.activeLevel;
}

/* Auto-detect polarity: the level present while idle at boot is "clear". */
static void irDetectPolarity() {
  uint8_t highs = 0;
  for (uint8_t i = 0; i < 8; i++) {
    if (irSampleRaw() == HIGH) highs++;
    delay(4);
  }
  if (ir.polarityMode == 0) { ir.activeLevel = LOW; ir.polarityKnown = true; }
  else if (ir.polarityMode == 1) { ir.activeLevel = HIGH; ir.polarityKnown = true; }
  else if (highs >= 7) { ir.activeLevel = LOW; ir.polarityKnown = true; }   /* idle high -> active low */
  else if (highs <= 1) { ir.activeLevel = HIGH; ir.polarityKnown = true; }  /* idle low -> active high */
  else { ir.activeLevel = LOW; ir.polarityKnown = false; }                 /* unstable: assume active low */
}

static void irProcess(uint32_t now) {
  uint8_t level = irSampleRaw();
  ir.rawLevel = level;
  bool active = irIsActive(level);
  if (active == ir.detected) {
    ir.debounceCount = 0;
    return;
  }
  if (++ir.debounceCount < IR_DEBOUNCE_SAMPLES) return;
  ir.debounceCount = 0;
  ir.detected = active;
  ir.lastChangeAt = now;
  if (active) {
    ir.detections++;
    ir.lastDetectAt = now;
    ir.firstDetectAt = now;
    /* Alert once per detection edge, at most once per cooldown period. */
    if (ir.lastAlertAt == 0 || (uint32_t)(now - ir.lastAlertAt) >= (uint32_t)sensorCfg.irCooldownSec * 1000UL) {
      ir.lastAlertAt = now;
      sysc.sensorAlerts++;
      addEvent("SENSOR", "ir",
        String("HW-201 object detected (") + String(ir.detections) + " total, active-" + (ir.activeLevel == LOW ? "low" : "high") + ")", "WARN");
    }
  } else {
    ir.clears++;
    ir.firstDetectAt = 0;
    addEvent("SENSOR", "ir", "HW-201 clear", "INFO");
  }
}

/* ---- thresholds: clamp, load, save ---- */
static void sensorThresholdsClamp() {
  if (sensorCfg.moveG < THR_MOVE_MIN || sensorCfg.moveG > THR_MOVE_MAX) sensorCfg.moveG = THR_MOVE_DEF;
  if (sensorCfg.vibG < THR_VIB_MIN || sensorCfg.vibG > THR_VIB_MAX) sensorCfg.vibG = THR_VIB_DEF;
  if (sensorCfg.tiltDeg < THR_TILT_MIN || sensorCfg.tiltDeg > THR_TILT_MAX) sensorCfg.tiltDeg = THR_TILT_DEF;
  if (sensorCfg.irCooldownSec < IR_COOLDOWN_MIN || sensorCfg.irCooldownSec > IR_COOLDOWN_MAX) sensorCfg.irCooldownSec = IR_COOLDOWN_DEF;
}

static void sensorLoadConfig() {
  if (nvsOpen(true)) {
    sensorCfg.moveG = prefs.getFloat("thr_mv", THR_MOVE_DEF);
    sensorCfg.vibG = prefs.getFloat("thr_vb", THR_VIB_DEF);
    sensorCfg.tiltDeg = (uint8_t)prefs.getUChar("thr_tl", THR_TILT_DEF);
    sensorCfg.irCooldownSec = prefs.getUShort("ir_cd", IR_COOLDOWN_DEF);
    ir.polarityMode = (int8_t)prefs.getChar("ir_pol", -1);
    prefs.end();
  }
  if (ir.polarityMode < -1 || ir.polarityMode > 1) ir.polarityMode = -1;
  sensorThresholdsClamp();
}

static void sensorSaveConfig() {
  nvsOpen(false);
  nvsPutFloat("thr_mv", sensorCfg.moveG);
  nvsPutFloat("thr_vb", sensorCfg.vibG);
  nvsPutChar("thr_tl", (int8_t)sensorCfg.tiltDeg);
  nvsPutUShort("ir_cd", sensorCfg.irCooldownSec);
  nvsPutChar("ir_pol", ir.polarityMode);
  nvsCommit();
}

/* ---- startup ---- */
static void sensorsBegin() {
  sensorLoadConfig();

  for (uint8_t i = 0; i < MPU_COUNT; i++) {
    mpu[i].addr = (i == 0) ? MPU_ADDR_A : MPU_ADDR_B;
    mpu[i].orientation = 0;
  }

  wireReady = Wire.begin(PIN_I2C_SDA, PIN_I2C_SCL);
  if (wireReady) {
    Wire.setClock(I2C_CLOCK_HZ);
    Wire.setTimeOut(I2C_TIMEOUT_MS);
    uint32_t now = millis();
    for (uint8_t i = 0; i < MPU_COUNT; i++) {
      if (mpuInit(mpu[i])) {
        mpu[i].online = true;
        mpu[i].everOk = true;
        mpu[i].lastInitAt = now;
        addEvent("SENSOR", MPU_SRC[i],
          String("MPU6050 ") + MPU_LABEL[i] + " ready at 0x" + String(mpu[i].addr, HEX) + " (WHO_AM_I 0x" + String(mpu[i].whoAmI, HEX) + ")");
      } else {
        mpu[i].online = false;
        addEvent("SENSOR", MPU_SRC[i],
          String("MPU6050 ") + MPU_LABEL[i] + " not responding at 0x" + String(mpu[i].addr, HEX) + " - will retry every " + String(MPU_REINIT_MS / 1000UL) + " s", "WARN");
      }
    }
  } else {
    addEvent("SENSOR", "i2c", "I2C bus could not be initialised on GPIO 4/5", "WARN");
  }

  pinMode(PIN_IR, INPUT_PULLUP);
  irDetectPolarity();
  ir.rawLevel = irSampleRaw();
  ir.detected = irIsActive(ir.rawLevel);
  if (ir.detected) { ir.detections = 1; ir.lastDetectAt = millis(); ir.firstDetectAt = ir.lastDetectAt; }
  ir.debounceCount = 0;
  ir.lastSampleAt = millis();
  addEvent("SENSOR", "ir",
    String("HW-201 on GPIO ") + String(PIN_IR) + ": " + (ir.detected ? "object detected" : "clear") +
    ", active-" + (ir.activeLevel == LOW ? "low" : "high") +
    (ir.polarityKnown ? "" : " (polarity unstable, assumed)"));
}

/* Called from loop() every iteration; each part is gated by its own interval. */
static void sensorsLoop() {
  uint32_t now = millis();

  if (wireReady && (uint32_t)(now - sensorLastMpuPoll) >= MPU_SAMPLE_MS) {
    sensorLastMpuPoll = now;
    for (uint8_t i = 0; i < MPU_COUNT; i++) {
      MpuSensor &m = mpu[i];
      if (m.online) {
        mpuPoll(i, now);
      } else if (m.lastInitAt == 0 || (uint32_t)(now - m.lastInitAt) >= MPU_REINIT_MS) {
        mpuTryInit(i);
      }
    }
  }

  if ((uint32_t)(now - sensorLastIrPoll) >= IR_SAMPLE_MS) {
    sensorLastIrPoll = now;
    irProcess(now);
  }
}

/* ================================================================
 * v2.3 SYSTEM HEALTH - derived from runtime data, no stored state
 * ================================================================ */

enum Health : uint8_t {
  H_UNKNOWN = 0, H_HEALTHY = 1, H_DEGRADED = 2, H_WARNING = 3, H_CRITICAL = 4
};

static const char *healthName(uint8_t h) {
  switch (h) {
    case H_HEALTHY: return "HEALTHY";
    case H_DEGRADED: return "DEGRADED";
    case H_WARNING: return "WARNING";
    case H_CRITICAL: return "CRITICAL";
    case H_UNKNOWN: return "UNKNOWN";
  }
  return "UNKNOWN";
}

static uint8_t healthWorst(uint8_t a, uint8_t b) {
  return a > b ? a : b;
}

struct SysHealth {
  uint8_t overall;
  uint8_t controller;
  uint8_t memory;
  uint8_t wifi;
  uint8_t http;
  uint8_t network;
  uint8_t tcp;
  uint8_t sensors;
  uint8_t storage;
};

static uint8_t healthController() {
  if (String(ESP.getChipModel()).length() == 0) return H_UNKNOWN;
  if (getCpuFrequencyMhz() == 0) return H_UNKNOWN;
  return H_HEALTHY;
}

static uint8_t healthMemory() {
  uint32_t freeH = ESP.getFreeHeap();
  uint32_t minH = ESP.getMinFreeHeap();
  if (freeH < 12288UL || minH < 8192UL) return H_CRITICAL;
  if (freeH < 32768UL || minH < 16384UL) return H_WARNING;
  return H_HEALTHY;
}

static uint8_t healthWifi() {
  if (!apIsUp()) return H_CRITICAL;           /* the management AP is the core service */
  if (!staEnabled) return H_HEALTHY;
  if (staIsConnected()) return H_HEALTHY;
  if (staState == STA_FAILED) return H_WARNING;
  return H_DEGRADED;                           /* AP fine, router link down */
}

static uint8_t healthHttp() {
  if (!sysc.webStartedAt) return H_UNKNOWN;
  if (sysc.httpRequests >= 50 && sysc.httpFailures * 2 > sysc.httpRequests) return H_DEGRADED;
  return H_HEALTHY;
}

static uint8_t healthNetwork() {
  uint8_t h = H_HEALTHY;
  if (dnsEnabled) {
    if (!dnsStarted) h = healthWorst(h, H_WARNING);
    else if (dnsMode == 1 && totalDnsQueries >= 20 && dnsForwardFailed * 4 > totalDnsQueries) h = healthWorst(h, H_WARNING);
  }
  if (staIsConnected() && diagChecks[0].everRan && diagChecks[0].status == CHK_FAIL) h = healthWorst(h, H_DEGRADED);
  return h;
}

static uint8_t healthTcp() {
  uint8_t en, li;
  tcpListenerStats(en, li);
  if (en == 0 || li == en) return H_HEALTHY;
  if (li == 0) return H_WARNING;
  return H_DEGRADED;
}

static uint8_t healthSensors() {
  uint8_t ok = 1;          /* HW-201 is a GPIO input and always readable */
  uint8_t flaky = 0;
  for (uint8_t i = 0; i < MPU_COUNT; i++) {
    if (mpu[i].online) {
      ok++;
      if (mpu[i].reads > 20 && mpu[i].readErrors * 10 > mpu[i].reads) flaky++;
    }
  }
  if (ok == 0) return H_CRITICAL;
  if (ok < MPU_COUNT + 1) return ok <= 1 ? H_CRITICAL : H_DEGRADED;
  if (flaky) return H_DEGRADED;
  if (!ir.polarityKnown && ir.polarityMode < 0) return H_DEGRADED;
  return H_HEALTHY;
}

static uint8_t healthStorage() {
  return sysc.nvsErrors == 0 ? H_HEALTHY : H_WARNING;
}

static void computeHealth(SysHealth &h) {
  h.controller = healthController();
  h.memory = healthMemory();
  h.wifi = healthWifi();
  h.http = healthHttp();
  h.network = healthNetwork();
  h.tcp = healthTcp();
  h.sensors = healthSensors();
  h.storage = healthStorage();
  h.overall = H_HEALTHY;
  const uint8_t parts[8] = {h.controller, h.memory, h.wifi, h.http, h.network, h.tcp, h.sensors, h.storage};
  for (uint8_t i = 0; i < 8; i++) {
    if (parts[i] != H_UNKNOWN) h.overall = healthWorst(h.overall, parts[i]);
  }
}

/* ================================================================
 * v2.3 DIAGNOSTIC TESTS - run on demand (and once at startup)
 * Each test performs a real check and is cheap; none is destructive.
 * ================================================================ */

static const char *resetReasonText() {
  switch (esp_reset_reason()) {
    case ESP_RST_POWERON: return "power-on";
    case ESP_RST_SW: return "software restart";
    case ESP_RST_PANIC: return "panic";
    case ESP_RST_INT_WDT: return "interrupt watchdog";
    case ESP_RST_TASK_WDT: return "task watchdog";
    case ESP_RST_WDT: return "watchdog";
    case ESP_RST_DEEPSLEEP: return "deep-sleep wake";
    case ESP_RST_BROWNOUT: return "brownout";
    default: return "unknown";
  }
}

static const char *testResultName(uint8_t r) {
  switch (r) {
    case TR_PASS: return "pass";
    case TR_FAIL: return "fail";
    case TR_WARN: return "warn";
    case TR_UNKNOWN: return "unknown";
  }
  return "not_tested";
}

static void setTestResult(uint8_t id, uint8_t result, const char *detail) {
  TestEntry &t = sysTests[id];
  t.result = result;
  t.at = millis();
  snprintf(t.detail, sizeof(t.detail), "%s", detail ? detail : "");
}

static void runSystemTest(uint8_t id) {
  char b[80];
  uint32_t now = millis();
  if (id >= T_COUNT) return;

  switch (id) {
    case T_CTRL: {
      String model = String(ESP.getChipModel());
      uint32_t mhz = getCpuFrequencyMhz();
      if (!model.length() || mhz == 0) { setTestResult(id, TR_FAIL, "Chip model or CPU clock not readable"); break; }
      String rs = resetReasonText();
      snprintf(b, sizeof(b), "%s rev %u, %lu MHz, %u core(s), reset: %.24s",
        model.c_str(), (unsigned)ESP.getChipRevision(), (unsigned long)mhz,
        (unsigned)ESP.getChipCores(), rs.c_str());
      setTestResult(id, TR_PASS, b);
      break;
    }
    case T_MEM: {
      uint32_t freeH = ESP.getFreeHeap();
      uint32_t maxA = ESP.getMaxAllocHeap();
      uint32_t minH = ESP.getMinFreeHeap();
      uint32_t ps = ESP.getPsramSize();
      snprintf(b, sizeof(b), "free %luKB, largest %luKB, min %luKB, PSRAM %luMB",
        (unsigned long)(freeH / 1024UL), (unsigned long)(maxA / 1024UL),
        (unsigned long)(minH / 1024UL), (unsigned long)(ps / 1048576UL));
      uint8_t r = TR_PASS;
      if (freeH < 16384UL || maxA < 8192UL) r = TR_FAIL;
      else if (freeH < 32768UL || minH < 16384UL) r = TR_WARN;
      if (ps == 0 && r == TR_PASS) r = TR_WARN;   /* N16R8 expects PSRAM enabled in the build */
      setTestResult(id, r, b);
      break;
    }
    case T_WIFI_AP: {
      if (!apIsUp()) { setTestResult(id, TR_FAIL, "Setup AP is not active"); break; }
      snprintf(b, sizeof(b), "AP up at %s, %u client(s)",
        ipString(WiFi.softAPIP()).c_str(), (unsigned)WiFi.softAPgetStationNum());
      setTestResult(id, TR_PASS, b);
      break;
    }
    case T_WIFI_STA: {
      if (!staEnabled || staSsid.length() == 0) { setTestResult(id, TR_NOT_TESTED, "No station network configured"); break; }
      if (staIsConnected()) {
        snprintf(b, sizeof(b), "Connected to %.22s, IP %s, RSSI %d dBm",
          staSsid.c_str(), ipString(WiFi.localIP()).c_str(), (int)WiFi.RSSI());
        setTestResult(id, TR_PASS, b);
        break;
      }
      if (staState == STA_FAILED) {
        snprintf(b, sizeof(b), "Station failed: %.52s", staLastError.length() ? staLastError.c_str() : "see state machine");
        setTestResult(id, TR_FAIL, b);
        break;
      }
      snprintf(b, sizeof(b), "Not connected (state %.16s)%.30s%.30s", staStateName(staState),
        staLastError.length() ? ": " : "", staLastError.c_str());
      setTestResult(id, TR_WARN, b);
      break;
    }
    case T_HTTP: {
      if (!sysc.webStartedAt) { setTestResult(id, TR_FAIL, "Web server has not started"); break; }
      snprintf(b, sizeof(b), "Serving: %lu requests, %lu failed",
        (unsigned long)sysc.httpRequests, (unsigned long)sysc.httpFailures);
      setTestResult(id, TR_PASS, b);
      break;
    }
    case T_DNS: {
      if (!dnsEnabled) { setTestResult(id, TR_NOT_TESTED, "DNS listener disabled (opt-in)"); break; }
      if (!dnsStarted) {
        snprintf(b, sizeof(b), "Listener not running: %.50s", dnsBindError.length() ? dnsBindError.c_str() : "bind failed");
        setTestResult(id, TR_FAIL, b);
        break;
      }
      snprintf(b, sizeof(b), "UDP/53 bound (%s), %lu queries, %lu forward errors",
        dnsMode == 1 ? "forward" : "sinkhole", (unsigned long)totalDnsQueries, (unsigned long)dnsForwardFailed);
      setTestResult(id, TR_PASS, b);
      break;
    }
    case T_TCP: {
      uint8_t en, li;
      tcpListenerStats(en, li);
      if (en == 0) { setTestResult(id, TR_NOT_TESTED, "No decoy services enabled"); break; }
      if (li == en) {
        snprintf(b, sizeof(b), "%u of %u enabled listeners running", (unsigned)li, (unsigned)en);
        setTestResult(id, TR_PASS, b);
        break;
      }
      const char *bad = "unknown";
      for (size_t i = 0; i < SERVICE_COUNT; i++) {
        if (services[i].enabled && !services[i].listening) { bad = services[i].name; break; }
      }
      snprintf(b, sizeof(b), "%u of %u listeners running; not listening: %.32s", (unsigned)li, (unsigned)en, bad);
      setTestResult(id, li == 0 ? TR_FAIL : TR_WARN, b);
      break;
    }
    case T_I2C: {
      if (!wireReady) { setTestResult(id, TR_FAIL, "I2C bus not initialised on GPIO 4/5"); break; }
      bool a = i2cProbe(MPU_ADDR_A);
      bool c = i2cProbe(MPU_ADDR_B);
      if (a && c) { setTestResult(id, TR_PASS, "Bus ok: 0x68 and 0x69 acknowledge"); break; }
      if (a || c) {
        snprintf(b, sizeof(b), "Bus ok: only 0x%02X acknowledges, 0x%02X NACK", a ? 0x68 : 0x69, a ? 0x69 : 0x68);
        setTestResult(id, TR_WARN, b);
        break;
      }
      setTestResult(id, TR_FAIL, "No device acknowledges at 0x68 or 0x69");
      break;
    }
    case T_MPU_A:
    case T_MPU_B: {
      uint8_t idx = (id == T_MPU_A) ? 0 : 1;
      MpuSensor &m = mpu[idx];
      uint8_t who = 0;
      if (!wireReady) { setTestResult(id, TR_FAIL, "I2C bus not initialised"); break; }
      if (!i2cProbe(m.addr)) {
        snprintf(b, sizeof(b), "No answer at 0x%02X (address NACK)", m.addr);
        setTestResult(id, TR_FAIL, b);
        break;
      }
      if (!mpuReadReg(m.addr, 0x75, &who, 1)) { setTestResult(id, TR_FAIL, "WHO_AM_I register not readable"); break; }
      if (!mpuWhoAmIAccepted(who)) {
        snprintf(b, sizeof(b), "Unexpected WHO_AM_I 0x%02X (not an MPU6050)", who);
        setTestResult(id, TR_FAIL, b);
        break;
      }
      if (!m.online) {
        snprintf(b, sizeof(b), "WHO_AM_I 0x%02X ok, sensor recovering (%lu read errors)", who, (unsigned long)m.readErrors);
        setTestResult(id, TR_WARN, b);
        break;
      }
      if (m.samples == 0) {
        snprintf(b, sizeof(b), "WHO_AM_I 0x%02X ok, no sample processed yet", who);
        setTestResult(id, TR_WARN, b);
        break;
      }
      String mag = String(m.accel, 2);
      String tilt = String(m.tiltDeg, 0);
      snprintf(b, sizeof(b), "0x%02X WHO_AM_I ok, |a| %s g, tilt %s deg, %lu errors",
        m.addr, mag.c_str(), tilt.c_str(), (unsigned long)m.readErrors);
      setTestResult(id, TR_PASS, b);
      break;
    }
    case T_IR: {
      uint32_t held = (ir.detected && ir.firstDetectAt) ? (uint32_t)(now - ir.firstDetectAt) : 0;
      const char *pol = (ir.activeLevel == LOW) ? "low" : "high";
      if (!ir.polarityKnown && ir.polarityMode < 0) {
        snprintf(b, sizeof(b), "Polarity unstable at boot; assuming active-%s (raw %s)", pol, ir.rawLevel == HIGH ? "high" : "low");
        setTestResult(id, TR_WARN, b);
        break;
      }
      if (ir.detected && held > IR_HELD_WARN_MS) {
        snprintf(b, sizeof(b), "Object detected continuously for %lu s (active-%s)", (unsigned long)(held / 1000UL), pol);
        setTestResult(id, TR_WARN, b);
        break;
      }
      snprintf(b, sizeof(b), "%s (active-%s, %lu detection(s))",
        ir.detected ? "Object detected" : "Clear", pol, (unsigned long)ir.detections);
      setTestResult(id, TR_PASS, b);
      break;
    }
    case T_EVENTS: {
      snprintf(b, sizeof(b), "%u of %u slots used, %lu WARN, %lu HIGH, %lu overwritten",
        (unsigned)eventCount, (unsigned)MAX_EVENTS, (unsigned long)sysc.eventWarn,
        (unsigned long)sysc.eventError, (unsigned long)sysc.eventOverwrites);
      setTestResult(id, eventCount > MAX_EVENTS ? TR_FAIL : TR_PASS, b);
      break;
    }
    case T_CONFIG: {
      if (!prefs.begin("sentinel", true)) {
        sysc.nvsErrors++;
        setTestResult(id, TR_FAIL, "NVS namespace could not be opened");
        break;
      }
      bool en = prefs.getBool("dns_en", false);
      String mode = prefs.getString("dns_mode", "sinkhole");
      prefs.end();
      (void)en; (void)mode;
      if (sysc.nvsErrors > 0) {
        snprintf(b, sizeof(b), "NVS readable; %lu error(s), %lu save(s) recorded", (unsigned long)sysc.nvsErrors, (unsigned long)sysc.nvsSaves);
        setTestResult(id, TR_WARN, b);
        break;
      }
      snprintf(b, sizeof(b), "NVS readable; %lu load(s), %lu save(s), 0 errors",
        (unsigned long)sysc.nvsLoads, (unsigned long)sysc.nvsSaves);
      setTestResult(id, TR_PASS, b);
      break;
    }
  }
}

static void runAllSystemTests() {
  for (uint8_t i = 0; i < T_COUNT; i++) runSystemTest(i);
  sysTestsRunAt = millis();
}

/* Cheap startup check (no network traffic, no writes). */
static void runStartupChecks() {
  const uint8_t startupIds[] = {T_CTRL, T_MEM, T_WIFI_AP, T_HTTP, T_I2C, T_MPU_A, T_MPU_B, T_IR, T_EVENTS, T_CONFIG};
  for (uint8_t i = 0; i < sizeof(startupIds); i++) runSystemTest(startupIds[i]);
  sysTestsRunAt = millis();
}

/* ================================================================
 * v2.3 JSON BUILDERS - compact, no PII, no credentials
 * ================================================================ */

static const char *irStateName() {
  if (!ir.polarityKnown && ir.polarityMode < 0) return "unstable";
  if (ir.detected && ir.firstDetectAt && (uint32_t)(millis() - ir.firstDetectAt) > IR_HELD_WARN_MS) return "held";
  return "ok";
}

static uint8_t sensorsOnlineCount() {
  uint8_t n = (ir.polarityKnown || ir.polarityMode >= 0) ? 1 : 0;
  for (uint8_t i = 0; i < MPU_COUNT; i++) if (mpu[i].online) n++;
  return n;
}

static String mpuJson(uint8_t idx) {
  MpuSensor &m = mpu[idx];
  String o;
  o.reserve(560);
  o = "{\"id\":\"" + String(MPU_LABEL[idx]) + "\"";
  o += ",\"address\":\"0x" + String(m.addr, HEX) + "\"";
  o += ",\"online\":" + String(m.online ? "true" : "false");
  o += ",\"everOnline\":" + String(m.everOk ? "true" : "false");
  o += ",\"whoAmI\":" + String((unsigned)m.whoAmI);
  o += ",\"samples\":" + String(m.samples);
  o += ",\"readErrors\":" + String(m.readErrors);
  o += ",\"initErrors\":" + String(m.initErrors);
  o += ",\"lastOkAgoSec\":" + String(agoFrom(m.lastOkAt));
  o += ",\"temperatureC\":" + String(m.tempC, 2);
  o += ",\"accelG\":{\"x\":" + String(m.fAx, 3) + ",\"y\":" + String(m.fAy, 3) + ",\"z\":" + String(m.fAz, 3) + ",\"magnitude\":" + String(m.accel, 3) + "}";
  o += ",\"gyroDps\":{\"x\":" + String(m.fGx, 1) + ",\"y\":" + String(m.fGy, 1) + ",\"z\":" + String(m.fGz, 1) + ",\"magnitude\":" + String(m.gyro, 1) + "}";
  o += ",\"tiltDeg\":" + String(m.tiltDeg, 1);
  o += ",\"orientation\":\"" + String(ORIENT_NAMES[m.orientation]) + "\"";
  o += ",\"moved\":" + String(m.moved ? "true" : "false");
  o += ",\"vibrating\":" + String(m.vibrating ? "true" : "false");
  o += ",\"tilted\":" + String(m.tilted ? "true" : "false");
  o += ",\"vibPeakG\":" + String(m.vibPeak, 2);
  o += ",\"lastMovementAgoSec\":" + String(agoFrom(m.lastMoveAt));
  o += ",\"lastVibrationAgoSec\":" + String(agoFrom(m.lastVibAt));
  o += ",\"lastOrientationAgoSec\":" + String(agoFrom(m.lastOrientAt));
  o += "}";
  return o;
}

static String irJson() {
  uint32_t now = millis();
  uint32_t held = (ir.detected && ir.firstDetectAt) ? (uint32_t)(now - ir.firstDetectAt) / 1000UL : 0;
  String o;
  o.reserve(260);
  o = "{\"pin\":" + String(PIN_IR);
  o += ",\"detected\":" + String(ir.detected ? "true" : "false");
  o += ",\"raw\":\"" + String(ir.rawLevel == HIGH ? "high" : "low") + "\"";
  o += ",\"activeLevel\":\"" + String(ir.activeLevel == LOW ? "low" : "high") + "\"";
  o += ",\"polarityMode\":\"" + String(ir.polarityMode < 0 ? "auto" : (ir.polarityMode == 1 ? "active_high" : "active_low")) + "\"";
  o += ",\"polarityKnown\":" + String(ir.polarityKnown ? "true" : "false");
  o += ",\"health\":\"" + String(irStateName()) + "\"";
  o += ",\"detections\":" + String(ir.detections);
  o += ",\"clears\":" + String(ir.clears);
  o += ",\"lastDetectAgoSec\":" + String(agoFrom(ir.lastDetectAt));
  o += ",\"heldSec\":" + String(held);
  o += ",\"cooldownSec\":" + String(sensorCfg.irCooldownSec);
  o += "}";
  return o;
}

String sensorsJson() {
  uint8_t alerts = 0;
  for (uint8_t i = 0; i < MPU_COUNT; i++) {
    if (mpu[i].online) {
      if (mpu[i].moved) alerts++;
      if (mpu[i].vibrating) alerts++;
      if (mpu[i].tilted) alerts++;
    }
  }
  if (ir.detected) alerts++;

  String out;
  out.reserve(1700);
  out = "{\"samplingHz\":" + String(1000UL / MPU_SAMPLE_MS);
  out += ",\"irSampleMs\":" + String(IR_SAMPLE_MS);
  out += ",\"online\":" + String(sensorsOnlineCount());
  out += ",\"total\":" + String(MPU_COUNT + 1);
  out += ",\"activeAlerts\":" + String(alerts);
  out += ",\"mpu\":[" + mpuJson(0) + "," + mpuJson(1) + "]";
  out += ",\"ir\":" + irJson();
  out += ",\"config\":{\"movementG\":" + String(sensorCfg.moveG, 3);
  out += ",\"vibrationG\":" + String(sensorCfg.vibG, 3);
  out += ",\"tiltDeg\":" + String((unsigned)sensorCfg.tiltDeg);
  out += ",\"irCooldownSec\":" + String(sensorCfg.irCooldownSec);
  out += ",\"irPolarityMode\":" + String(ir.polarityMode) + "}";
  out += "}";
  return out;
}

static String diagTestsJson() {
  uint32_t now = millis();
  String out;
  out.reserve(1400);
  out = "[";
  for (uint8_t i = 0; i < T_COUNT; i++) {
    TestEntry &t = sysTests[i];
    if (i) out += ",";
    out += "{\"key\":\"" + String(TEST_KEYS[i]) + "\",\"name\":\"" + String(TEST_NAMES[i]) + "\"";
    out += ",\"result\":\"" + String(testResultName(t.result)) + "\"";
    out += ",\"agoSec\":" + String(t.at ? (long)((uint32_t)(now - t.at) / 1000UL) : -1L);
    out += ",\"detail\":\"" + jsonEscape(String(t.detail)) + "\"}";
  }
  out += "]";
  return out;
}

String sysdiagJson() {
  uint32_t now = millis();
  SysHealth h;
  computeHealth(h);

  uint8_t tcpEn = 0, tcpLi = 0;
  tcpListenerStats(tcpEn, tcpLi);
  bool connected = staIsConnected();

  String out;
  out.reserve(3000);
  out = "{";
  out += "\"version\":\"" + String(FW_VERSION) + "\"";
  out += ",\"uptimeSec\":" + String((uint32_t)(now - bootMillis) / 1000UL);
  out += ",\"health\":{";
  out += "\"overall\":\"" + String(healthName(h.overall)) + "\"";
  out += ",\"controller\":\"" + String(healthName(h.controller)) + "\"";
  out += ",\"memory\":\"" + String(healthName(h.memory)) + "\"";
  out += ",\"wifi\":\"" + String(healthName(h.wifi)) + "\"";
  out += ",\"http\":\"" + String(healthName(h.http)) + "\"";
  out += ",\"network\":\"" + String(healthName(h.network)) + "\"";
  out += ",\"tcp\":\"" + String(healthName(h.tcp)) + "\"";
  out += ",\"sensors\":\"" + String(healthName(h.sensors)) + "\"";
  out += ",\"storage\":\"" + String(healthName(h.storage)) + "\"}";

  /* A. Controller */
  out += ",\"controller\":{";
  out += "\"chip\":\"" + jsonEscape(String(ESP.getChipModel())) + "\"";
  out += ",\"revision\":" + String((unsigned)ESP.getChipRevision());
  out += ",\"cores\":" + String((unsigned)ESP.getChipCores());
  out += ",\"cpuMhz\":" + String((unsigned long)getCpuFrequencyMhz());
  out += ",\"flashMb\":" + String((unsigned long)(ESP.getFlashChipSize() / 1048576UL));
  out += ",\"sdk\":\"" + jsonEscape(String(ESP.getSdkVersion())) + "\"";
  out += ",\"heapFree\":" + String(ESP.getFreeHeap());
  out += ",\"heapMinFree\":" + String(ESP.getMinFreeHeap());
  out += ",\"heapLargest\":" + String(ESP.getMaxAllocHeap());
  out += ",\"psramMb\":" + String((unsigned long)(ESP.getPsramSize() / 1048576UL));
  out += ",\"psramFree\":" + String(ESP.getFreePsram());
  out += ",\"resetReason\":\"" + jsonEscape(resetReasonText()) + "\"";
  out += ",\"firmware\":\"" + String(FW_NAME) + " v" + String(FW_VERSION) + "\"}";

  /* B. Wi-Fi + web server counters share the next two objects */
  out += ",\"wifi\":{";
  out += "\"apUp\":" + String(apIsUp() ? "true" : "false");
  out += ",\"apSsid\":\"" + jsonEscape(apSsid) + "\"";
  out += ",\"apIp\":\"" + ipString(WiFi.softAPIP()) + "\"";
  out += ",\"apClients\":" + String(WiFi.softAPgetStationNum());
  out += ",\"staConfigured\":" + String((staEnabled && staSsid.length()) ? "true" : "false");
  out += ",\"staConnected\":" + String(connected ? "true" : "false");
  out += ",\"staState\":\"" + String(staStateName(staState)) + "\"";
  out += ",\"staIp\":\"" + (connected ? ipString(WiFi.localIP()) : String("")) + "\"";
  out += ",\"gateway\":\"" + (connected ? ipString(WiFi.gatewayIP()) : String("")) + "\"";
  out += ",\"subnet\":\"" + (connected ? ipString(WiFi.subnetMask()) : String("")) + "\"";
  out += ",\"rssi\":" + String(connected ? WiFi.RSSI() : 0);
  out += ",\"channel\":" + String(connected ? WiFi.channel() : 0);
  out += ",\"connectedForSec\":" + String((connected && staConnectedSince) ? (long)((uint32_t)(now - staConnectedSince) / 1000UL) : -1L);
  out += ",\"reconnects\":" + String(sysc.staReconnects);
  out += ",\"failedAttempts\":" + String(sysc.staFailedAttempts);
  out += ",\"attempts\":" + String(staAttempts);
  out += ",\"lastError\":\"" + jsonEscape(staLastError) + "\"";
  out += ",\"lastDiscReason\":" + String((unsigned long)staDiscReason);
  out += ",\"lastDiscText\":\"" + jsonEscape(staDiscAt ? staReasonText(staDiscReason) : String("")) + "\"";
  out += ",\"lastDiscAgoSec\":" + String(agoFrom(staDiscAt)) + "}";

  /* C. Web server and API */
  out += ",\"http\":{\"started\":" + String(sysc.webStartedAt ? "true" : "false");
  out += ",\"requests\":" + String(sysc.httpRequests);
  out += ",\"failures\":" + String(sysc.httpFailures);
  out += ",\"notFound\":" + String(sysc.httpNotFound);
  out += ",\"failurePct\":" + String(sysc.httpRequests ? (unsigned long)((sysc.httpFailures * 100UL) / sysc.httpRequests) : 0UL);
  out += ",\"api\":\"" + String(healthName(h.http)) + "\"}";

  /* D. Network monitoring (DNS listener + latest reachability checks) */
  out += ",\"network\":{\"dnsEnabled\":" + String(dnsEnabled ? "true" : "false");
  out += ",\"dnsMode\":\"" + String(dnsMode == 1 ? "forward" : "sinkhole") + "\"";
  out += ",\"dnsState\":\"" + String(!dnsEnabled ? "disabled" : (!dnsStarted ? "error" : (dnsMode == 1 ? "forward" : "sinkhole"))) + "\"";
  out += ",\"dnsBindError\":\"" + jsonEscape(dnsBindError) + "\"";
  out += ",\"dnsTotal\":" + String(totalDnsQueries);
  out += ",\"dnsAllowed\":" + String(dnsAllowed);
  out += ",\"dnsBlocked\":" + String(dnsBlocked);
  out += ",\"dnsForwarded\":" + String(dnsForwarded);
  out += ",\"dnsForwardFailed\":" + String(dnsForwardFailed);
  out += ",\"dnsMalformed\":" + String(dnsMalformed);
  out += ",\"dnsErrors\":" + String((unsigned long)dnsMalformed + (unsigned long)dnsForwardFailed);
  out += ",\"gatewayCheck\":\"" + String(checkStatusName(diagChecks[0].status)) + "\"";
  out += ",\"internetCheck\":\"" + String(checkStatusName(diagChecks[1].status)) + "\"";
  out += ",\"dnsCheck\":\"" + String(checkStatusName(diagChecks[2].status)) + "\"}";

  /* Existing TCP decoy listeners, per-service counters */
  out += ",\"tcp\":{\"enabled\":" + String((unsigned)tcpEn) + ",\"listening\":" + String((unsigned)tcpLi);
  out += ",\"listenerErrors\":" + String((unsigned)(tcpEn - tcpLi));
  out += ",\"services\":[";
  for (size_t i = 0; i < SERVICE_COUNT; i++) {
    if (i) out += ",";
    out += "{\"name\":\"" + jsonEscape(String(services[i].name)) + "\"";
    out += ",\"port\":" + String(services[i].port);
    out += ",\"enabled\":" + String(services[i].enabled ? "true" : "false");
    out += ",\"listening\":" + String(services[i].listening ? "true" : "false");
    out += ",\"hits\":" + String(services[i].hits);
    out += ",\"lastHitAgoSec\":" + String(services[i].lastHit ? (long)((uint32_t)(now - services[i].lastHit) / 1000UL) : -1L);
    out += "}";
  }
  out += "]}";

  /* E. Sensors (summary; full detail is in /api/sensors) */
  out += ",\"sensors\":{\"mpuA\":\"" + String(mpu[0].online ? "online" : "offline") + "\"";
  out += ",\"mpuB\":\"" + String(mpu[1].online ? "online" : "offline") + "\"";
  out += ",\"ir\":\"" + String(irStateName()) + "\"";
  out += ",\"online\":" + String(sensorsOnlineCount());
  out += ",\"total\":" + String(MPU_COUNT + 1);
  out += ",\"i2cErrors\":" + String(sysc.i2cErrors);
  out += ",\"readFailures\":" + String(sysc.sensorReadFails);
  out += ",\"initFailures\":" + String(sysc.sensorInitFails);
  out += ",\"sampleHz\":" + String(1000UL / MPU_SAMPLE_MS);
  out += ",\"lastOkAgoSecA\":" + String(agoFrom(mpu[0].lastOkAt));
  out += ",\"lastOkAgoSecB\":" + String(agoFrom(mpu[1].lastOkAt));
  out += ",\"irDetections\":" + String(ir.detections) + "}";

  /* F. Event system */
  out += ",\"events\":{\"total\":" + String(nextEventId - 1);
  out += ",\"stored\":" + String((unsigned)eventCount);
  out += ",\"capacity\":" + String((unsigned)MAX_EVENTS);
  out += ",\"warn\":" + String(sysc.eventWarn);
  out += ",\"errors\":" + String(sysc.eventError);
  out += ",\"overwrites\":" + String(sysc.eventOverwrites) + "}";

  /* G. Configuration and storage */
  out += ",\"storage\":{\"nvsOk\":" + String(sysc.nvsErrors == 0 ? "true" : "false");
  out += ",\"loads\":" + String(sysc.nvsLoads);
  out += ",\"saves\":" + String(sysc.nvsSaves);
  out += ",\"errors\":" + String(sysc.nvsErrors);
  out += ",\"lastSaveAgoSec\":" + String(agoFrom(sysc.nvsLastSaveAt)) + "}";

  out += ",\"tests\":" + diagTestsJson();
  out += ",\"testsRunAgoSec\":" + String(agoFrom(sysTestsRunAt));
  out += "}";
  return out;
}

/* ---------------- JSON BUILDERS ---------------- */

String checkJson(uint8_t idx) {
  CheckResult &c = diagChecks[idx];
  bool known = (c.status == CHK_OK || c.status == CHK_FAIL);
  String out = "{";
  out += "\"name\":\"" + String(checkName(idx)) + "\"";
  out += ",\"status\":\"" + String(checkStatusName(c.status)) + "\"";
  out += ",\"ok\":";
  out += known ? (c.status == CHK_OK ? "true" : "false") : "null";
  out += ",\"latencyMs\":" + String(c.latencyMs);
  out += ",\"checkedAgoSec\":" + String(agoFrom(c.checkedAt));
  out += ",\"okCount\":" + String(c.okCount);
  out += ",\"failCount\":" + String(c.failCount);
  out += ",\"target\":\"" + jsonEscape(c.target) + "\"";
  out += ",\"detail\":\"" + jsonEscape(c.detail) + "\"}";
  return out;
}

String diagHistoryJson() {
  String out = "[";
  bool first = true;
  uint32_t now = millis();
  for (uint8_t k = 0; k < diagHistCount; k++) {
    uint8_t idx = (diagHistHead + DIAG_HISTORY_MAX - 1 - k) % DIAG_HISTORY_MAX;
    DiagHistoryEntry &h = diagHistory[idx];
    if (!h.used) continue;
    if (!first) out += ",";
    first = false;
    out += "{\"agoSec\":" + String((uint32_t)(now - h.at) / 1000UL) + ",\"check\":\"" +
      jsonEscape(h.check) + "\",\"ok\":" + String(h.ok ? "true" : "false") +
      ",\"detail\":\"" + jsonEscape(h.detail) + "\"}";
  }
  out += "]";
  return out;
}

String rssiStatsJson() {
  bool connected = staIsConnected();
  int mn = 0, mx = 0, sum = 0;
  if (rssiCount > 0) {
    mn = 127;
    mx = -128;
    for (uint8_t i = 0; i < rssiCount; i++) {
      int v = rssiHist[i];
      if (v < mn) mn = v;
      if (v > mx) mx = v;
      sum += v;
    }
  }
  int avg = rssiCount ? sum / (int)rssiCount : 0;
  int cur = 0;
  if (connected) cur = WiFi.RSSI();
  else if (rssiCount > 0) cur = rssiHist[(rssiCursor + RSSI_HISTORY - 1) % RSSI_HISTORY];
  String out = "{";
  out += "\"current\":" + String(cur);
  out += ",\"min\":" + String(rssiCount ? mn : 0);
  out += ",\"max\":" + String(rssiCount ? mx : 0);
  out += ",\"avg\":" + String(avg);
  out += ",\"samples\":" + String(rssiCount);
  out += ",\"sampleSec\":" + String(RSSI_SAMPLE_MS / 1000);
  out += ",\"lastSampleAgoSec\":" + String(agoFrom(rssiLastSampleAt));
  out += ",\"history\":[";
  for (uint8_t k = 0; k < rssiCount; k++) {
    uint8_t idx = (rssiCursor + RSSI_HISTORY - rssiCount + k) % RSSI_HISTORY;
    if (k) out += ",";
    out += String((int)rssiHist[idx]);
  }
  out += "]}";
  return out;
}

String diagnosticsJson() {
  uint32_t now = millis();
  bool connected = staIsConnected();
  String out;
  out.reserve(2600);
  out = "{\"connected\":" + String(connected ? "true" : "false");
  out += ",\"gateway\":\"" + (connected ? ipString(WiFi.gatewayIP()) : String("")) + "\"";
  out += ",\"subnet\":\"" + (connected ? ipString(WiFi.subnetMask()) : String("")) + "\"";
  out += ",\"dns\":\"" + (connected ? ipString(WiFi.dnsIP(0)) : String("")) + "\"";
  out += ",\"localIp\":\"" + (connected ? ipString(WiFi.localIP()) : String("")) + "\"";
  out += ",\"routerIp\":\"" + (connected ? ipString(WiFi.gatewayIP()) : String("")) + "\"";
  out += ",\"rssi\":" + String(connected ? WiFi.RSSI() : 0);
  out += ",\"channel\":" + String(connected ? WiFi.channel() : 0);
  out += ",\"apClients\":" + String(WiFi.softAPgetStationNum());
  out += ",\"mac\":\"" + WiFi.macAddress() + "\"";
  out += ",\"staState\":\"" + String(staStateName(staState)) + "\"";
  out += ",\"staConfigured\":" + String(staEnabled ? "true" : "false");
  out += ",\"staSsid\":\"" + jsonEscape(staSsid) + "\"";
  out += ",\"staAttempts\":" + String(staAttempts);
  out += ",\"staMaxAttempts\":" + String(STA_MAX_ATTEMPTS);
  out += ",\"staBackoffSec\":" + String(staBackoffMs / 1000UL);
  long retryIn = 0;
  if (staState == STA_RETRY_WAIT || staState == STA_DISCONNECTED) {
    int32_t d = (int32_t)(staRetryAt - now);
    retryIn = d > 0 ? (long)((d + 999) / 1000) : 0;
  }
  out += ",\"staRetryInSec\":" + String(retryIn);
  long connFor = (connected && staConnectedSince) ? (long)((uint32_t)(now - staConnectedSince) / 1000UL) : -1;
  out += ",\"staConnectedForSec\":" + String(connFor);
  out += ",\"staStateForSec\":" + String((long)((uint32_t)(now - staStateSince) / 1000UL));
  out += ",\"staLastError\":\"" + jsonEscape(staLastError) + "\"";
  out += ",\"checkIntervalSec\":" + String(DIAG_INTERVAL_MS / 1000UL);
  out += ",\"checksRunning\":" + String(diagStage != DST_IDLE ? "true" : "false");
  out += ",\"lastCycleAgoSec\":" + String(agoFrom(diagLastDoneAt));
  long nextSec = 0;
  if (diagStage == DST_IDLE && connected) {
    int32_t d = (int32_t)(diagNextCycleAt - now);
    nextSec = d > 0 ? (long)((d + 999) / 1000) : 0;
  }
  out += ",\"nextCycleSec\":" + String(nextSec);
  out += ",\"checks\":{\"gateway\":" + checkJson(0) + ",\"internet\":" + checkJson(1) + ",\"dns\":" + checkJson(2) + "}";
  out += ",\"history\":" + diagHistoryJson();
  out += ",\"rssiStats\":" + rssiStatsJson();
  out += "}";
  return out;
}

String devicesJson() {
  uint32_t now = millis();
  String gatewayIp = staIsConnected() ? ipString(WiFi.gatewayIP()) : String("");
  String out;
  out.reserve(2200);
  out = "{";
  out += "\"scope\":\"local-observations\"";
  out += ",\"complete\":false";
  out += ",\"routerClientList\":\"unavailable\"";
  out += ",\"note\":\"Local observations only: ARP table entries the ESP32 resolved, decoy hits, DNS listener queries and the SENTINEL AP client list. This is NOT the router's full client list.\"";
  out += ",\"maxRecords\":" + String(MAX_DEVICES);
  out += ",\"activeWindowSec\":" + String(DEVICE_ACTIVE_MS / 1000UL);
  out += ",\"expireSec\":" + String(DEVICE_EXPIRE_MS / 1000UL);
  out += ",\"methods\":{\"ARP\":1,\"DECOY\":2,\"DNS\":4,\"AP\":8}";
  out += ",\"devices\":[";
  bool first = true;
  for (uint8_t i = 0; i < MAX_DEVICES; i++) {
    if (!devices[i].used) continue;
    if (!first) out += ",";
    first = false;
    DeviceRecord &d = devices[i];
    uint32_t age = (uint32_t)(now - d.lastSeen);
    out += "{\"ip\":\"" + jsonEscape(d.ip) + "\",\"mac\":\"" + jsonEscape(d.mac) + "\",\"macKnown\":" +
      String(d.mac.length() ? "true" : "false");
    out += ",\"methods\":[";
    bool mf = true;
    if (d.methods & OBS_ARP) { out += "\"ARP\""; mf = false; }
    if (d.methods & OBS_DNS) { if (!mf) out += ","; out += "\"DNS\""; mf = false; }
    if (d.methods & OBS_DECOY) { if (!mf) out += ","; out += "\"DECOY\""; mf = false; }
    if (d.methods & OBS_AP) { if (!mf) out += ","; out += "\"AP\""; mf = false; }
    out += "]";
    out += ",\"dnsQueries\":" + String(d.queries);
    out += ",\"connections\":" + String(d.connections);
    out += ",\"firstSeenSec\":" + String(d.firstSeen / 1000UL);
    out += ",\"lastSeenSec\":" + String(d.lastSeen / 1000UL);
    out += ",\"lastSeenAgoSec\":" + String(age / 1000UL);
    out += ",\"status\":\"" + String(age < DEVICE_ACTIVE_MS ? "active" : "idle") + "\"";
    out += ",\"arpPresent\":" + String(d.arpPresent ? "true" : "false");
    out += ",\"apPresent\":" + String(d.apPresent ? "true" : "false");
    if (gatewayIp.length() && d.ip == gatewayIp) out += ",\"role\":\"gateway\"";
    out += "}";
  }
  out += "]}";
  return out;
}

String dnsJson() {
  uint32_t now = millis();
  const char *state = !dnsEnabled ? "disabled" : (!dnsStarted ? "error" : (dnsMode == 1 ? "forward" : "sinkhole"));
  IPAddress eff = dnsEnabled ? dnsResolveUpstream() : IPAddress(0, 0, 0, 0);
  const char *upSource = "none";
  if (dnsUpstream.length()) upSource = "configured";
  else if (staIsConnected() && (uint32_t)WiFi.dnsIP(0) != 0) upSource = "dhcp";

  uint16_t rate = 0;
  for (uint8_t i = 0; i < DNS_WINDOW; i++) {
    if (dnsWindow[i] && (uint32_t)(now - dnsWindow[i]) <= 60000UL) rate++;
  }
  bool burstActive = (lastDnsBurstAt != 0 && (uint32_t)(now - lastDnsBurstAt) < EVENT_WINDOW_MS);

  String out;
  out.reserve(1600);
  out = "{\"enabled\":" + String(dnsEnabled ? "true" : "false");
  out += ",\"mode\":\"" + String(dnsMode == 1 ? "forward" : "sinkhole") + "\"";
  out += ",\"state\":\"" + String(state) + "\"";
  out += ",\"bindError\":\"" + jsonEscape(dnsBindError) + "\"";
  out += ",\"upstream\":\"" + jsonEscape(dnsUpstream) + "\"";
  out += ",\"effectiveUpstream\":\"" + (((uint32_t)eff != 0) ? ipString(eff) : String("")) + "\"";
  out += ",\"upstreamSource\":\"" + String(upSource) + "\"";
  out += ",\"total\":" + String(totalDnsQueries);
  out += ",\"allowed\":" + String(dnsAllowed);
  out += ",\"blocked\":" + String(dnsBlocked);
  out += ",\"forwarded\":" + String(dnsForwarded);
  out += ",\"forwardFailed\":" + String(dnsForwardFailed);
  out += ",\"malformed\":" + String(dnsMalformed);
  out += ",\"ratePerMin\":" + String(rate);
  out += ",\"windowSec\":60";
  out += ",\"burstThreshold\":" + String(DNS_BURST_THRESHOLD);
  out += ",\"burstActive\":" + String(burstActive ? "true" : "false");
  out += ",\"lastBurstAgoSec\":" + String(agoFrom(lastDnsBurstAt));
  out += ",\"peakPerMin\":" + String(dnsPeakPerMin);
  out += ",\"domains\":[";
  bool first = true;
  for (uint8_t i = 0; i < MAX_DNS_DOMAINS; i++) {
    if (!domains[i].used) continue;
    if (!first) out += ",";
    first = false;
    out += "{\"domain\":\"" + jsonEscape(domains[i].domain) + "\",\"count\":" + String(domains[i].count) + "}";
  }
  out += "],\"recent\":[";
  first = true;
  for (uint8_t k = 0; k < dnsRecentCount; k++) {
    uint8_t idx = (dnsRecentHead + DNS_RECENT_MAX - 1 - k) % DNS_RECENT_MAX;
    DnsRecentEntry &e = dnsRecent[idx];
    if (!e.used) continue;
    if (!first) out += ",";
    first = false;
    uint32_t age = (uint32_t)(now - e.at);
    out += "{\"agoSec\":" + String(age / 1000UL) + ",\"atSec\":" + String(e.at / 1000UL) +
      ",\"source\":\"" + jsonEscape(e.source) + "\",\"domain\":\"" + jsonEscape(e.domain) +
      "\",\"malformed\":" + String(e.malformed ? "true" : "false") + "}";
  }
  out += "]}";
  return out;
}

String servicesJson() {
  uint32_t now = millis();
  String out = "{\"services\":[";
  for (size_t i = 0; i < SERVICE_COUNT; i++) {
    if (i) out += ",";
    out += "{\"index\":" + String(i) + ",\"name\":\"" +
      jsonEscape(String(services[i].name)) + "\",\"port\":" +
      String(services[i].port) + ",\"enabled\":" +
      String(services[i].enabled ? "true" : "false") +
      ",\"hits\":" + String(services[i].hits) +
      ",\"lastHitAgoSec\":" + String(services[i].lastHit ? (long)((uint32_t)(now - services[i].lastHit) / 1000UL) : -1) + "}";
  }
  out += "]}";
  return out;
}

String eventsJson() {
  String out;
  out.reserve(5000);
  out = "{\"events\":[";

  for (uint8_t n = 0; n < eventCount; n++) {
    uint8_t idx = (eventHead + MAX_EVENTS - eventCount + n) % MAX_EVENTS;
    Event &e = events[idx];
    if (n) out += ",";
    uint32_t age = (millis() / 1000) - e.uptime;
    out += "{\"id\":" + String(e.id);
    out += ",\"atSec\":" + String(e.uptime);
    out += ",\"time\":\"" + String(age) + "s ago\"";
    out += ",\"type\":\"" + jsonEscape(e.type) + "\"";
    out += ",\"source\":\"" + jsonEscape(e.source) + "\"";
    out += ",\"detail\":\"" + jsonEscape(e.detail) + "\"";
    out += ",\"severity\":\"" + jsonEscape(e.severity) + "\"}";
  }

  out += "]}";
  return out;
}

String statusJson() {
  String out;
  out.reserve(2600);
  uint32_t now = millis();

  out = "{";
  out += "\"name\":\"" + String(FW_NAME) + "\"";
  out += ",\"version\":\"" + String(FW_VERSION) + "\"";
  out += ",\"connections\":" + String(totalConnections);
  out += ",\"dnsQueries\":" + String(totalDnsQueries);
  out += ",\"dnsAllowed\":" + String(dnsAllowed);
  out += ",\"dnsBlocked\":" + String(dnsBlocked);
  uint8_t activeDevices = 0;
  for (uint8_t i = 0; i < MAX_DEVICES; i++) {
    if (devices[i].used && (uint32_t)(now - devices[i].lastSeen) < DEVICE_STALE_MS) activeDevices++;
  }
  out += ",\"activeDevices\":" + String(activeDevices);
  out += ",\"alerts\":" + String(totalAlerts);
  out += ",\"freeHeap\":" + String(ESP.getFreeHeap());
  out += ",\"minFreeHeap\":" + String(ESP.getMinFreeHeap());
  out += ",\"psramFree\":" + String(ESP.getFreePsram());
  out += ",\"psramMb\":" + String(ESP.getPsramSize() / (1024UL * 1024UL));
  out += ",\"cpuMhz\":" + String(getCpuFrequencyMhz());
  out += ",\"uptime\":\"" + uptimeString() + "\"";
  out += ",\"chip\":\"ESP32-S3\"";
  out += ",\"flashMb\":" + String(ESP.getFlashChipSize() / (1024UL * 1024UL));

  out += ",\"apSsid\":\"" + jsonEscape(apSsid) + "\"";
  out += ",\"apIp\":\"" + ipString(WiFi.softAPIP()) + "\"";

  bool connected = staIsConnected();

  out += ",\"staConnected\":";
  out += connected ? "true" : "false";
  out += ",\"staState\":\"" + String(staStateName(staState)) + "\"";
  out += ",\"staConfigured\":" + String(staEnabled ? "true" : "false");

  out += ",\"staIp\":\"";
  if (connected) out += ipString(WiFi.localIP());
  out += "\"";

  out += ",\"dnsEnabled\":" + String(dnsEnabled ? "true" : "false");
  out += ",\"dnsMode\":\"" + String(dnsMode == 1 ? "forward" : "sinkhole") + "\"";

  out += ",\"services\":[";
  for (size_t i = 0; i < SERVICE_COUNT; i++) {
    if (i) out += ",";
    out += "{\"index\":" + String(i) + ",\"name\":\"" + jsonEscape(String(services[i].name)) + "\"";
    out += ",\"port\":" + String(services[i].port);
    out += ",\"enabled\":";
    out += services[i].enabled ? "true" : "false";
    out += ",\"hits\":" + String(services[i].hits);
    out += ",\"lastHitAgoSec\":" + String(services[i].lastHit ? (long)((uint32_t)(now - services[i].lastHit) / 1000UL) : -1);
    out += "}";
  }

  out += "]}";
  return out;
}

String routerJson() {
  IPAddress host;
  uint16_t port = 80;
  String path;
  String cfgErr = routerValidateConfig(&host, &port, &path);
  uint32_t pollMs = routerState == RTR_OK ? ROUTER_POLL_OK_MS :
                    (routerState == RTR_AUTH_REJECTED ? ROUTER_POLL_AUTH_MS : ROUTER_POLL_ERR_MS);
  long nextIn = 0;
  if (routerEnabled && routerPhase == 0 && routerNextAt) {
    int32_t d = (int32_t)(routerNextAt - millis());
    nextIn = d > 0 ? (long)((d + 999) / 1000) : 0;
  }
  String out;
  out.reserve(1500);
  out = "{";
  out += "\"enabled\":" + String(routerEnabled ? "true" : "false");
  out += ",\"configured\":" + String(cfgErr.length() == 0 ? "true" : "false");
  out += ",\"configError\":\"" + jsonEscape(cfgErr) + "\"";
  out += ",\"url\":\"" + jsonEscape(routerUrl) + "\"";
  out += ",\"username\":\"" + jsonEscape(routerUser) + "\"";
  out += ",\"authConfigured\":" + String((routerUser.length() || routerPass.length()) ? "true" : "false");
  out += ",\"state\":\"" + String(routerStateName(routerState)) + "\"";
  out += ",\"httpStatus\":" + String(routerHttpStatus);
  out += ",\"lastAttemptAgoSec\":" + String(agoFrom(routerLastAt));
  out += ",\"lastSuccessAgoSec\":" + String(agoFrom(routerLastOkAt));
  out += ",\"pollSec\":" + String(pollMs / 1000UL);
  out += ",\"nextInSec\":" + String(nextIn);
  out += ",\"bodyTruncated\":" + String(routerBodyTruncated ? "true" : "false");
  out += ",\"body\":\"" + jsonEscape(routerBody) + "\"";
  out += ",\"error\":\"" + jsonEscape(routerError) + "\"";
  out += ",\"readOnly\":true";
  out += ",\"note\":\"Optional single read-only HTTP GET to an operator-supplied URL. No router credentials are guessed or brute-forced and no router settings are changed. The DBC HGU-V210-4AC client-list API is not implemented; leave this disabled unless your ISP provides an authorised read-only endpoint.\"";
  out += "}";
  return out;
}

/* ---------------- JSON CONFIG PARSER ---------------- */

// Reads a JSON string field and decodes standard JSON escapes.
// This supports quotes and backslashes in Wi-Fi credentials.
bool extractJsonString(
  const String &body,
  const char *key,
  String &value
) {
  String marker = "\"" + String(key) + "\"";
  int keyPos = body.indexOf(marker);

  if (keyPos < 0) return false;

  int colon = body.indexOf(':', keyPos + marker.length());
  if (colon < 0) return false;

  int q1 = colon + 1;
  while (q1 < (int)body.length() && (body[q1] == ' ' || body[q1] == '\t' || body[q1] == '\r' || body[q1] == '\n')) q1++;
  if (q1 >= (int)body.length() || body[q1] != '"') return false;

  value = "";

  for (int i = q1 + 1; i < (int)body.length(); i++) {
    char c = body[i];

    if (c == '"') {
      return true;
    }

    if ((uint8_t)c < 0x20) return false;

    if (c != '\\') {
      value += c;
      continue;
    }

    i++;
    if (i >= (int)body.length()) return false;

    char escaped = body[i];

    switch (escaped) {
      case '"': value += '"'; break;
      case '\\': value += '\\'; break;
      case '/': value += '/'; break;
      case 'b': value += '\b'; break;
      case 'f': value += '\f'; break;
      case 'n': value += '\n'; break;
      case 'r': value += '\r'; break;
      case 't': value += '\t'; break;

      case 'u': {
        if (i + 4 >= (int)body.length()) return false;

        uint16_t code = 0;

        for (int j = 1; j <= 4; j++) {
          char h = body[i + j];
          uint8_t v;

          if (h >= '0' && h <= '9') v = h - '0';
          else if (h >= 'a' && h <= 'f') v = h - 'a' + 10;
          else if (h >= 'A' && h <= 'F') v = h - 'A' + 10;
          else return false;

          code = (code << 4) | v;
        }

        // Wi-Fi SSIDs/passwords are stored as UTF-8.
        if (code <= 0x7F) {
          value += (char)code;
        } else if (code <= 0x7FF) {
          value += (char)(0xC0 | (code >> 6));
          value += (char)(0x80 | (code & 0x3F));
        } else {
          value += (char)(0xE0 | (code >> 12));
          value += (char)(0x80 | ((code >> 6) & 0x3F));
          value += (char)(0x80 | (code & 0x3F));
        }

        i += 4;
        break;
      }

      default:
        return false;
    }
  }

  return false;
}

static bool skipJsonWs(const String &b, int &i) {
  while (i < (int)b.length()) {
    char c = b[i];
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') i++;
    else break;
  }
  return i < (int)b.length();
}

bool extractJsonBool(const String &body, const char *key, bool &value) {
  String marker = "\"" + String(key) + "\"";
  int p = body.indexOf(marker);
  if (p < 0) return false;
  int c = body.indexOf(':', p + marker.length());
  if (c < 0) return false;
  int i = c + 1;
  if (!skipJsonWs(body, i)) return false;
  if (body.startsWith("true", i)) { value = true; return true; }
  if (body.startsWith("false", i)) { value = false; return true; }
  return false;
}

/* Reads a numeric JSON field (integer or decimal). Used by /api/sensors/config. */
bool extractJsonFloat(const String &body, const char *key, float &value) {
  String marker = "\"" + String(key) + "\"";
  int p = body.indexOf(marker);
  if (p < 0) return false;
  int c = body.indexOf(':', p + marker.length());
  if (c < 0) return false;
  int i = c + 1;
  if (!skipJsonWs(body, i)) return false;
  const char *start = body.c_str() + i;
  char *end = nullptr;
  double v = strtod(start, &end);
  if (end == start) return false;
  char t = *end;
  if (!(t == ',' || t == '}' || t == ' ' || t == '\t' || t == '\r' || t == '\n' || t == '\0')) return false;
  value = (float)v;
  return true;
}

/* Reads a single numeric JSON field as a long. Used by /api/sensors/config. */
bool extractJsonInt(const String &body, const char *key, long &value) {
  String marker = "\"" + String(key) + "\"";
  int p = body.indexOf(marker);
  if (p < 0) return false;
  int c = body.indexOf(':', p + marker.length());
  if (c < 0) return false;
  int i = c + 1;
  if (!skipJsonWs(body, i)) return false;
  const char *start = body.c_str() + i;
  char *end = nullptr;
  long v = strtol(start, &end, 10);
  if (end == start) return false;
  char t = *end;
  if (!(t == ',' || t == '}' || t == ' ' || t == '\t' || t == '\r' || t == '\n' || t == '\0')) return false;
  value = v;
  return true;
}

/* Parses a JSON array of integers. Fills up to maxOut entries and returns the
 * total number found (so callers can reject overflow), or -1 when missing. */
int extractJsonIntArray(const String &body, const char *key, long *out, int maxOut) {
  String marker = "\"" + String(key) + "\"";
  int p = body.indexOf(marker);
  if (p < 0) return -1;
  int colon = body.indexOf(':', p + marker.length());
  if (colon < 0) return -1;
  int i = colon + 1;
  if (!skipJsonWs(body, i) || body[i] != '[') return -1;
  i++;
  int total = 0;
  while (i <= (int)body.length()) {
    if (!skipJsonWs(body, i)) return -1;
    if (body[i] == ']') return total;
    if (body[i] == ',') { i++; continue; }
    bool neg = false;
    if (body[i] == '-') { neg = true; i++; }
    if (i >= (int)body.length() || body[i] < '0' || body[i] > '9') return -1;
    long v = 0;
    int digits = 0;
    while (i < (int)body.length() && body[i] >= '0' && body[i] <= '9') {
      if (digits < 9) v = v * 10 + (body[i] - '0');
      digits++;
      i++;
    }
    if (digits > 9) return -1;
    if (neg) v = -v;
    if (total < maxOut) out[total] = v;
    total++;
    if (total > 64) return -1;
    if (!skipJsonWs(body, i)) return -1;
    if (body[i] != ',' && body[i] != ']') return -1;
  }
  return -1;
}

/* ---------------- v2.3 HTTP ACCOUNTING ---------------- */

/* Every handler answers through httpReply() so diagnostics can report genuine
 * request and failure counts (any response with status >= 400 is a failure). */
void httpReply(int code, const char *contentType, const String &body) {
  if (code >= 400) sysc.httpFailures++;
  web.send(code, contentType, body);
}

void httpReply(int code, const char *contentType, const char *body) {
  if (code >= 400) sysc.httpFailures++;
  web.send(code, contentType, body);
}

typedef void (*RouteFn)();

/* Registers an existing v2.2.1 handler behind a thin counting wrapper. */
void route(const char *uri, HTTPMethod method, RouteFn fn) {
  web.on(uri, method, [fn]() {
    sysc.httpRequests++;
    fn();
  });
}

/* ---------------- HTTP HANDLERS ---------------- */

void handleRoot() {
  web.sendHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  web.sendHeader("Pragma", "no-cache");
  web.send_P(200, "text/html; charset=utf-8", DASHBOARD);
}

void handleStatus() {
  web.sendHeader("Cache-Control", "no-store");
  httpReply(200, "application/json", statusJson());
}

void handleEvents() {
  web.sendHeader("Cache-Control", "no-store");
  httpReply(200, "application/json", eventsJson());
}

void handleDevices() {
  web.sendHeader("Cache-Control", "no-store");
  httpReply(200, "application/json", devicesJson());
}

void handleDns() {
  web.sendHeader("Cache-Control", "no-store");
  httpReply(200, "application/json", dnsJson());
}

void handleDiagnostics() {
  web.sendHeader("Cache-Control", "no-store");
  httpReply(200, "application/json", diagnosticsJson());
}

void handleWifiScanLegacy() {
  web.sendHeader("Cache-Control", "no-store");
  httpReply(200, "application/json", wifiScanJson());
}

void handleWifiScanStatus() {
  web.sendHeader("Cache-Control", "no-store");
  httpReply(200, "application/json", wifiScanStatusJson());
}

void handleWifiScanStart() {
  uint8_t r = wifiScanStart();
  web.sendHeader("Cache-Control", "no-store");
  if (r == 0) {
    httpReply(202, "application/json", "{\"ok\":true,\"state\":\"running\"}");
  } else if (r == 1) {
    httpReply(409, "application/json", "{\"error\":\"A Wi-Fi scan is already running\",\"state\":\"running\"}");
  } else if (r == 2) {
    uint32_t secs = (wifiScanRetryAfterMs() + 999) / 1000;
    if (secs == 0) secs = 1;
    web.sendHeader("Retry-After", String(secs));
    httpReply(429, "application/json", "{\"error\":\"Wi-Fi scan rate limited\",\"retryAfterSec\":" + String(secs) + "}");
  } else {
    httpReply(503, "application/json", "{\"error\":\"Could not start Wi-Fi scan\",\"state\":\"failed\"}");
  }
}

void handlePortScanStatus() {
  web.sendHeader("Cache-Control", "no-store");
  httpReply(200, "application/json", portScanJson());
}

void handlePortScanStart() {
  if (!authorized()) return;

  if (!web.hasArg("plain")) {
    httpReply(400, "application/json", "{\"error\":\"JSON body required\"}");
    return;
  }
  String body = web.arg("plain");
  String ipStr;
  if (!extractJsonString(body, "ip", ipStr)) {
    httpReply(400, "application/json", "{\"error\":\"ip is required\"}");
    return;
  }
  ipStr.trim();
  IPAddress ip;
  if (!parseIpv4(ipStr, ip)) {
    httpReply(400, "application/json", "{\"error\":\"ip must be a valid IPv4 address\"}");
    return;
  }
  long raw[PORTSCAN_MAX_PORTS];
  int total = extractJsonIntArray(body, "ports", raw, PORTSCAN_MAX_PORTS);
  if (total <= 0) {
    httpReply(400, "application/json", "{\"error\":\"ports must be a non-empty array of port numbers\"}");
    return;
  }
  if (total > PORTSCAN_MAX_PORTS) {
    httpReply(400, "application/json", "{\"error\":\"Too many ports (max 5 per check)\"}");
    return;
  }
  uint16_t ports[PORTSCAN_MAX_PORTS];
  uint8_t n = 0;
  for (int i = 0; i < total; i++) {
    if (raw[i] < 1 || raw[i] > 65535) {
      httpReply(400, "application/json", "{\"error\":\"ports must be between 1 and 65535\"}");
      return;
    }
    bool dup = false;
    for (uint8_t k = 0; k < n; k++) if (ports[k] == (uint16_t)raw[i]) dup = true;
    if (!dup) ports[n++] = (uint16_t)raw[i];
  }
  if (!portScanInScope(ip)) {
    httpReply(403, "application/json", "{\"error\":\"Target must be a local device on the SENTINEL station or AP subnet\"}");
    return;
  }
  uint32_t now = millis();
  if (portScan.state == 1) {
    httpReply(409, "application/json", "{\"error\":\"A port check is already running\"}");
    return;
  }
  if (portScan.lastStartAt && (uint32_t)(now - portScan.lastStartAt) < PORTSCAN_MIN_GAP_MS) {
    uint32_t secs = (PORTSCAN_MIN_GAP_MS - (uint32_t)(now - portScan.lastStartAt) + 999) / 1000;
    if (secs == 0) secs = 1;
    web.sendHeader("Retry-After", String(secs));
    httpReply(429, "application/json", "{\"error\":\"Port check rate limited\",\"retryAfterSec\":" + String(secs) + "}");
    return;
  }
  portScanBegin(ipStr, ip, ports, n);
  httpReply(202, "application/json", "{\"ok\":true,\"state\":\"running\",\"ip\":\"" + jsonEscape(ipStr) + "\"}");
}

void handleDiagRun() {
  uint32_t now = millis();
  if (!staIsConnected()) {
    httpReply(200, "application/json", "{\"ok\":false,\"started\":false,\"reason\":\"station_not_connected\"}");
    return;
  }
  if (diagStage != DST_IDLE) {
    httpReply(200, "application/json", "{\"ok\":true,\"started\":false,\"reason\":\"already_running\"}");
    return;
  }
  if (diagLastManualAt && (uint32_t)(now - diagLastManualAt) < DIAG_MANUAL_MIN_GAP_MS) {
    uint32_t secs = (DIAG_MANUAL_MIN_GAP_MS - (uint32_t)(now - diagLastManualAt) + 999) / 1000;
    if (secs == 0) secs = 1;
    web.sendHeader("Retry-After", String(secs));
    httpReply(429, "application/json", "{\"error\":\"Diagnostics were just run; try again shortly\",\"retryAfterSec\":" + String(secs) + "}");
    return;
  }
  if (wifiScanState == 1) {
    httpReply(200, "application/json", "{\"ok\":false,\"started\":false,\"reason\":\"wifi_scan_running\"}");
    return;
  }
  diagLastManualAt = now;
  diagStartCycle();
  httpReply(202, "application/json", "{\"ok\":true,\"started\":true}");
}

void handleWifiReconnect() {
  if (!authorized()) return;
  if (!staEnabled || staSsid.length() == 0) {
    httpReply(400, "application/json", "{\"error\":\"No station network configured\"}");
    return;
  }
  staReconnectRequested = true;
  httpReply(200, "application/json",
    "{\"ok\":true,\"message\":\"Station reconnect scheduled\",\"state\":\"" + String(staStateName(staState)) + "\"}");
}

void handleDnsConfig() {
  if (!authorized()) return;
  if (!web.hasArg("plain")) {
    httpReply(400, "application/json", "{\"error\":\"JSON body required\"}");
    return;
  }
  String body = web.arg("plain");
  bool en = dnsEnabled;
  bool hasEn = extractJsonBool(body, "enabled", en);
  String mode;
  bool hasMode = extractJsonString(body, "mode", mode);
  String up;
  bool hasUp = extractJsonString(body, "upstream", up);
  if (!hasEn && !hasMode && !hasUp) {
    httpReply(400, "application/json", "{\"error\":\"Nothing to update: send enabled, mode or upstream\"}");
    return;
  }
  if (hasMode) {
    mode.trim();
    if (mode != "sinkhole" && mode != "forward") {
      httpReply(400, "application/json", "{\"error\":\"mode must be sinkhole or forward\"}");
      return;
    }
  }
  if (hasUp) {
    up.trim();
    if (up.length()) {
      IPAddress tmp;
      if (!parseIpv4(up, tmp) || (uint32_t)tmp == 0) {
        httpReply(400, "application/json", "{\"error\":\"upstream must be an IPv4 address or empty for DHCP DNS\"}");
        return;
      }
    }
  }
  if (hasEn) dnsEnabled = en;
  if (hasMode) dnsMode = (mode == "forward") ? 1 : 0;
  if (hasUp) dnsUpstream = up;

  nvsOpen(false);
  nvsPutBool("dns_en", dnsEnabled);
  nvsPutString("dns_mode", dnsMode ? "forward" : "sinkhole");
  nvsPutString("dns_up", dnsUpstream);
  nvsCommit();

  dnsConfigureRuntime("DNS settings updated", "local-admin", "WARN");
  web.sendHeader("Cache-Control", "no-store");
  httpReply(200, "application/json", dnsJson());
}

void handleRouterStatus() {
  web.sendHeader("Cache-Control", "no-store");
  httpReply(200, "application/json", routerJson());
}

void handleRouterConfig() {
  if (!authorized()) return;
  if (!web.hasArg("plain")) {
    httpReply(400, "application/json", "{\"error\":\"JSON body required\"}");
    return;
  }
  String body = web.arg("plain");
  bool en = routerEnabled;
  bool hasEn = extractJsonBool(body, "enabled", en);
  String url, user, pass;
  bool hasUrl = extractJsonString(body, "url", url);
  bool hasUser = extractJsonString(body, "username", user);
  bool hasPass = extractJsonString(body, "password", pass);
  if (!hasEn && !hasUrl && !hasUser && !hasPass) {
    httpReply(400, "application/json", "{\"error\":\"Nothing to update: send enabled, url, username or password\"}");
    return;
  }

  String saveUrl = routerUrl;
  String saveUser = routerUser;
  String savePass = routerPass;
  String saveErr = routerError;

  if (hasUrl) { url.trim(); routerUrl = url; }
  if (hasUser) { user.trim(); routerUser = user; }
  if (hasPass) routerPass = pass;

  IPAddress host;
  uint16_t port = 80;
  String path;
  String err;
  String cand = routerUrl;
  cand.trim();
  if (cand.length() == 0) {
    if (en) err = "Router URL is required when the read-only integration is enabled";
  } else {
    err = routerValidateConfig(&host, &port, &path);
  }
  if (err.length()) {
    routerUrl = saveUrl;
    routerUser = saveUser;
    routerPass = savePass;
    routerError = saveErr;
    httpReply(400, "application/json", "{\"error\":\"" + jsonEscape(err) + "\"}");
    return;
  }

  routerEnabled = en;
  nvsOpen(false);
  nvsPutBool("router_en", routerEnabled);
  nvsPutString("router_url", routerUrl);
  nvsPutString("router_user", routerUser);
  nvsPutString("router_pass", routerPass);
  nvsCommit();

  routerCloseSocket();
  routerNextAt = 0;
  routerLastAt = 0;
  routerLastOkAt = 0;
  routerHttpStatus = 0;
  routerBody = "";
  routerBodyTruncated = false;
  routerError = "";
  routerState = routerEnabled ? RTR_IDLE : RTR_DISABLED;

  addEvent("ROUTER_CONFIG", "local-admin",
    routerEnabled ? ("Read-only router API enabled: " + routerUrl) : String("Read-only router API disabled"), "WARN");
  httpReply(200, "application/json", "{\"ok\":true,\"message\":\"Saved\"}");
}

void handleServices() {
  web.sendHeader("Cache-Control", "no-store");
  httpReply(200, "application/json", servicesJson());
}

void handleServiceConfig() {
  if (!authorized()) return;
  String body = web.arg("plain");
  int index = -1;
  int p = body.indexOf("\"index\"");
  if (p >= 0) {
    int colon = body.indexOf(':', p);
    if (colon >= 0) index = body.substring(colon + 1).toInt();
  }
  bool enabled = false;
  if (!extractJsonBool(body, "enabled", enabled)) enabled = body.indexOf("\"enabled\":true") >= 0;
  if (index < 0 || index >= (int)SERVICE_COUNT) {
    httpReply(400, "application/json", "{\"error\":\"invalid service index\"}");
    return;
  }
  Service &svc = services[index];
  if (svc.enabled != enabled) {
    svc.enabled = enabled;
    if (enabled) { svc.server->begin(); svc.server->setNoDelay(true); svc.listening = true; }
    else { svc.server->stop(); svc.listening = false; }
    nvsOpen(false);
    nvsPutBool((String("svc") + String(index)).c_str(), enabled);
    nvsCommit();
    addEvent("SERVICE_CONFIG", "local-admin",
      String(svc.name) + (enabled ? " enabled" : " disabled"), "WARN");
  }
  httpReply(200, "application/json", "{\"ok\":true}");
}

void handleClearEvents() {
  if (!authorized()) return;
  eventHead = 0;
  eventCount = 0;
  httpReply(200, "application/json", "{\"ok\":true}");
}

void handleConfig() {
  if (!authorized()) return;

  if (!web.hasArg("plain")) {
    httpReply(400, "application/json",
             "{\"error\":\"JSON body required\"}");
    return;
  }

  String body = web.arg("plain");
  String ssid;
  String pass;

  if (
    !extractJsonString(body, "ssid", ssid) ||
    !extractJsonString(body, "password", pass)
  ) {
    httpReply(400, "application/json",
             "{\"error\":\"Invalid JSON string fields\"}");
    return;
  }

  /* Remove accidental outer whitespace from the network name only.
   * Keep the password byte-for-byte: spaces may be intentional. */
  ssid.trim();
  if (ssid.length() == 0) pass = "";

  if (
    ssid.length() > 32 ||
    pass.length() > 63 ||
    (ssid.length() > 0 && pass.length() > 0 && pass.length() < 8)
  ) {
    httpReply(400, "application/json",
             "{\"error\":\"SSID max 32; password must be empty or 8-63 characters\"}");
    return;
  }

  nvsOpen(false);
  nvsPutString("ssid", ssid);
  nvsPutString("wifi_pass", pass);
  nvsCommit();

  staSsid = ssid;
  staPassword = pass;
  staEnabled = ssid.length() > 0;

  addEvent("CONFIG", "local-admin", "Wi-Fi settings updated", "WARN");

  /* The station state machine applies the change on the next loop() pass. */
  staReconnectRequested = true;

  httpReply(200, "application/json",
           "{\"ok\":true,\"message\":\"Saved; reconnecting\"}");
}

void handleReboot() {
  if (!authorized()) return;

  httpReply(200, "application/json", "{\"ok\":true}");
  delay(250);
  ESP.restart();
}

/* ---------------- v2.3 PHYSICAL SECURITY + SYSTEM DIAGNOSTICS ---------------- */

void handleSensors() {
  httpReply(200, "application/json", sensorsJson());
}

void handleSensorsConfig() {
  if (!authorized()) return;

  if (!web.hasArg("plain")) {
    httpReply(400, "application/json", "{\"error\":\"JSON body required\"}");
    return;
  }

  String body = web.arg("plain");
  SensorConfig next = sensorCfg;
  int8_t nextPolarity = ir.polarityMode;
  bool changed = false;
  float f = 0;
  long l = 0;
  bool bad = false;

  if (extractJsonFloat(body, "movementG", f)) {
    if (f < THR_MOVE_MIN || f > THR_MOVE_MAX) bad = true;
    else { next.moveG = f; changed = true; }
  }
  if (!bad && extractJsonFloat(body, "vibrationG", f)) {
    if (f < THR_VIB_MIN || f > THR_VIB_MAX) bad = true;
    else { next.vibG = f; changed = true; }
  }
  if (!bad && extractJsonInt(body, "tiltDeg", l)) {
    if (l < THR_TILT_MIN || l > THR_TILT_MAX) bad = true;
    else { next.tiltDeg = (uint8_t)l; changed = true; }
  }
  if (!bad && extractJsonInt(body, "irCooldownSec", l)) {
    if (l < IR_COOLDOWN_MIN || l > IR_COOLDOWN_MAX) bad = true;
    else { next.irCooldownSec = (uint16_t)l; changed = true; }
  }
  if (!bad && extractJsonInt(body, "irPolarityMode", l)) {
    if (l < -1 || l > 1) bad = true;
    else { nextPolarity = (int8_t)l; changed = true; }
  }

  if (bad) {
    httpReply(400, "application/json",
      "{\"error\":\"Threshold out of range\",\"limits\":{\"movementG\":[0.03,1.0],\"vibrationG\":[0.05,2.0],\"tiltDeg\":[5,80],\"irCooldownSec\":[1,3600],\"irPolarityMode\":[-1,1]}}");
    return;
  }
  if (!changed) {
    httpReply(400, "application/json",
      "{\"error\":\"Nothing to update: send movementG, vibrationG, tiltDeg, irCooldownSec or irPolarityMode\"}");
    return;
  }

  sensorCfg = next;
  sensorThresholdsClamp();
  if (nextPolarity != ir.polarityMode) {
    ir.polarityMode = nextPolarity;
    /* Applies before the next sample: re-evaluate the pin level against the
     * new polarity without blocking the request. */
    if (ir.polarityMode == 0) { ir.activeLevel = LOW; ir.polarityKnown = true; }
    else if (ir.polarityMode == 1) { ir.activeLevel = HIGH; ir.polarityKnown = true; }
    else { ir.polarityKnown = false; irDetectPolarity(); }
    ir.debounceCount = 0;
  }
  sensorSaveConfig();

  addEvent("SENSOR_CONFIG", "local-admin", "Sensor thresholds updated", "WARN");
  httpReply(200, "application/json", sensorsJson());
}

void handleSysDiag() {
  httpReply(200, "application/json", sysdiagJson());
}

void handleSysDiagRun() {
  if (!authorized()) return;
  runAllSystemTests();
  addEvent("DIAGNOSTICS", "local-admin", "On-demand system diagnostics completed");
  httpReply(200, "application/json", sysdiagJson());
}

void startWeb() {
  route("/", HTTP_GET, handleRoot);

  // Read-only telemetry endpoints are intentionally public
  // to clients already connected to the private SENTINEL AP.
  route("/api/status", HTTP_GET, handleStatus);
  route("/api/events", HTTP_GET, handleEvents);
  route("/api/devices", HTTP_GET, handleDevices);
  route("/api/dns", HTTP_GET, handleDns);
  route("/api/diagnostics", HTTP_GET, handleDiagnostics);
  route("/api/wifi-scan", HTTP_GET, handleWifiScanLegacy);   // v2.1 compatible
  route("/api/wifi/scan", HTTP_GET, handleWifiScanStatus);
  route("/api/wifi/scan", HTTP_POST, handleWifiScanStart);
  route("/api/diagnostics/portscan", HTTP_GET, handlePortScanStatus);
  route("/api/diagnostics/portscan", HTTP_POST, handlePortScanStart);
  route("/api/router", HTTP_GET, handleRouterStatus);
  route("/api/services", HTTP_GET, handleServices);
  route("/api/services", HTTP_POST, handleServiceConfig);
  route("/api/events/clear", HTTP_POST, handleClearEvents);

  // v2.3 physical security + system diagnostics.
  // /api/sensors and /api/sysdiag are read-only like the other telemetry routes;
  // configuration and test execution require the administrator login.
  route("/api/sensors", HTTP_GET, handleSensors);
  route("/api/sensors/config", HTTP_POST, handleSensorsConfig);
  route("/api/sysdiag", HTTP_GET, handleSysDiag);
  route("/api/sysdiag/run", HTTP_POST, handleSysDiagRun);

  // Configuration and reboot require administrator authentication.
  route("/api/config", HTTP_POST, handleConfig);
  route("/api/reboot", HTTP_POST, handleReboot);
  route("/api/diagnostics/run", HTTP_POST, handleDiagRun);
  route("/api/wifi/reconnect", HTTP_POST, handleWifiReconnect);
  route("/api/dns/config", HTTP_POST, handleDnsConfig);
  route("/api/router/config", HTTP_POST, handleRouterConfig);

  web.onNotFound([]() {
    sysc.httpRequests++;
    sysc.httpNotFound++;
    httpReply(404, "application/json", "{\"error\":\"not found\"}");
  });

  web.begin();
  sysc.webStartedAt = millis();
  Serial.println("[HTTP] Web server started");
}

/* ---------------- NETWORK STARTUP ---------------- */

void startNetwork() {
  /*
   * Arduino's auto-reconnect would call esp_wifi_set_config() from the event
   * task while a connection attempt is in flight. SENTINEL handles station
   * lifecycle itself (see sta* functions), so it is disabled here.
   */
  WiFi.setAutoReconnect(false);

  WiFi.mode(WIFI_AP_STA);

  bool apStarted = WiFi.softAP(
    apSsid.c_str(),
    apPassword.c_str()
  );

  if (!apStarted) {
    Serial.println("[ERROR] Failed to start Wi-Fi AP");
    addEvent("ERROR", "local",
             "Failed to start setup access point", "HIGH");
    return;
  }

  staHwReady = true;
  addEvent("SYSTEM", "local",
           "Setup access point started: " + ipString(WiFi.softAPIP()));

  if (staEnabled && staSsid.length()) {
    addEvent("SYSTEM", "local",
             "Station link configured for \"" + staSsid + "\"; state machine will connect");
  }
}

/* ---------------- SERVICES STARTUP ---------------- */

void startServices() {
  for (size_t i = 0; i < SERVICE_COUNT; i++) {
    if (services[i].enabled) {
      services[i].server->begin();
      services[i].server->setNoDelay(true);
      services[i].listening = true;

      addEvent("SERVICE", "local",
               String(services[i].name) +
               " listening on TCP/" + String(services[i].port));
    }
  }

  if (dnsEnabled) {
    dnsConfigureRuntime("Startup", "local", "INFO");
  }
}

/* ---------------- TCP DECOY PROCESSING ---------------- */

void processService(Service &svc) {
  if (!svc.enabled) return;

  WiFiClient client = svc.server->available();
  if (!client) return;

  IPAddress remote = client.remoteIP();
  String source = ipString(remote);
  uint32_t now = millis();

  svc.hits++;
  svc.lastHit = now;
  totalConnections++;
  DeviceRecord *dev = findOrCreateDevice(source, String(""), OBS_DECOY);
  if (dev) {
    dev->connections++;
    dev->lastSeen = now;
  }

  addEvent(
    "HONEYPOT",
    source,
    String(svc.name) + " connection to TCP/" + String(svc.port),
    "WARN"
  );

  recentConnections[recentCursor] = now;
  recentCursor = (recentCursor + 1) % 20;

  if (recentCount < 20) recentCount++;

  if (detectionEnabled && recentCount >= ALERT_THRESHOLD) {
    uint8_t recent = 0;

    for (uint8_t i = 0; i < 20; i++) {
      if (
        recentConnections[i] != 0 &&
        (uint32_t)(now - recentConnections[i]) <= EVENT_WINDOW_MS
      ) {
        recent++;
      }
    }

    if (
      recent >= ALERT_THRESHOLD &&
      (uint32_t)(now - lastRateAlert) >= ALERT_COOLDOWN_MS
    ) {
      lastRateAlert = now;

      addEvent(
        "DETECTION",
        source,
        "High connection rate: " + String(recent) + " connections/min",
        "HIGH"
      );
    }
  }

  // Metadata-only collection. Never read application payloads.
  if (svc.banner && client.connected()) {
    client.print(svc.banner);
  }

  client.stop();
}

/* ---------------- SETUP ---------------- */

void setup() {
  Serial.begin(115200);
  delay(500);

  bootMillis = millis();

  Serial.println();
  Serial.println("==================================");
  Serial.printf("%s v%s starting\n", FW_NAME, FW_VERSION);
  Serial.println("ESP32-S3 defensive network lab");
  Serial.println("==================================");

  if (
    apPassword.length() < 8 ||
    adminPassword.length() < 8 ||
    apPassword == "CHANGE_AP_PASSWORD" ||
    adminPassword == "CHANGE_ADMIN_PASSWORD"
  ) {
    Serial.println("[FATAL] Change the default AP/admin passwords first.");
    while (true) {
      delay(1000);
    }
  }

  nvsOpen(true);
  staSsid = prefs.getString("ssid", "");
  staPassword = prefs.getString("wifi_pass", "");
  for (size_t i = 0; i < SERVICE_COUNT; i++) {
    String key = String("svc") + String(i);
    services[i].enabled = prefs.getBool(key.c_str(), services[i].enabled);
  }
  dnsEnabled = prefs.getBool("dns_en", false);
  dnsMode = (prefs.getString("dns_mode", "sinkhole") == "forward") ? 1 : 0;
  dnsUpstream = prefs.getString("dns_up", "");
  routerEnabled = prefs.getBool("router_en", false);
  routerUrl = prefs.getString("router_url", "");
  routerUser = prefs.getString("router_user", "");
  routerPass = prefs.getString("router_pass", "");
  prefs.end();

  /* Repair SSIDs saved by earlier builds with accidental outer whitespace. */
  String loadedSsid = staSsid;
  staSsid.trim();
  if (staSsid != loadedSsid) {
    nvsOpen(false);
    nvsPutString("ssid", staSsid);
    nvsCommit();
  }

  {
    IPAddress tmp;
    if (dnsUpstream.length() && (!parseIpv4(dnsUpstream, tmp) || (uint32_t)tmp == 0)) dnsUpstream = "";
  }
  dnsForwardEnabled = (dnsMode == 1);

  staEnabled = staSsid.length() > 0;

  /* Our own station event capture (drives the state machine's failure reasons). */
  esp_event_handler_instance_register(
    WIFI_EVENT, ESP_EVENT_ANY_ID, &staEventThunk, NULL, &staEvInst);

  startNetwork();
  startWeb();
  startServices();

  /* v2.3: physical sensors (I2C bus, two MPU6050, HW-201) and the cheap
   * startup diagnostics pass. Both are non-blocking from here on. */
  sensorsBegin();
  sensorsLoop();        /* take one IMU sample so the startup tests see live data */
  runStartupChecks();

  addEvent("SYSTEM", "local", "SENTINEL startup complete");

  Serial.printf(
    "[+] Dashboard: http://%s/\n",
    WiFi.softAPIP().toString().c_str()
  );

  Serial.printf("[+] AP SSID: %s\n", apSsid.c_str());
  Serial.println("[!] Passwords are not printed to serial.");
}

/* ---------------- MAIN LOOP ---------------- */

void loop() {
  web.handleClient();

  staLoop();

  for (size_t i = 0; i < SERVICE_COUNT; i++) {
    processService(services[i]);
  }

  processDns();
  diagLoop();
  portScanLoop();
  wifiScanLoop();
  routerApiLoop();
  discoveryLoop();
  sensorsLoop();

  delay(1);
}
