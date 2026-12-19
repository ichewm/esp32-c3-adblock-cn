// C3 AdBlock — DNS sinkhole + web dashboard for the ESP32-C3 (no PSRAM).
// Blocklist = sorted 40-bit FNV-1a hashes in flash, binary-searched.
// Dashboard at http://c3adblock.local : per-client stats, system info,
// ban clients, add custom block domains. All control state persisted to flash.

#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <LittleFS.h>
#include <ESPmDNS.h>
#include <WebServer.h>
#include <Update.h>            // firmware OTA
#include <HTTPClient.h>        // remote blocklist fetch
#include <WiFiClientSecure.h>  // https fetch
#include <ArduinoOTA.h>        // network firmware flashing (pio run over wifi)
#include <DNSServer.h>         // captive-portal catch-all DNS
#include <Preferences.h>       // NVS store for provisioned WiFi creds
#include <time.h>              // NTP clock for the fixed weekly update window
#include "lwip/etharp.h"
#include "lwip/dns.h"
#include "lwip/netif.h"
#include "secrets.h"   // WIFI_SSID / WIFI_PASS — used only as a FALLBACK if no creds
                       // have been provisioned via the captive portal (copy secrets.example.h)
#include "doh_ca.h"    // GlobalSign ECC R5 root — validates the DoH upstream's TLS cert
#include "telemetry_list.h"  // evidence-verified telemetry endpoints (graveyard mode) — tools/sync_telemetry.sh
#include "noise_corpus.h"    // popularity-ranked corpus for the profile-fog scheduler — tools/sync_noise.sh

// ---- config ----
#ifndef UPSTREAM_IP
#define UPSTREAM_IP 223, 5, 5, 5                 // AliDNS — domestic resolver for CN
#endif                                              // (was Quad9 9.9.9.9: slow from CN and
                                                    //  GFW-poisonable over plain UDP:53)
#ifndef UPSTREAM_PORT
#define UPSTREAM_PORT 53
#endif
// RFC 8484 DoH endpoint (encrypted forwarding — immune to off-path UDP poisoning).
// Hostname form on purpose, twice over:
//  1. mbedtls 2.28 (arduino-esp32 2.0.x) does not match an IP-form hostname against
//     the cert's IP SANs — "https://223.5.5.5/dns-query" fails CN validation against
//     the *.alidns.com cert and every DoH attempt dies in the TLS handshake (-1).
//  2. resolving dns.alidns.com goes through the SYSTEM resolver, which setup()
//     points at AliDNS directly — NOT through this device's own :53 server, so
//     there is no bootstrap recursion. Full chain validation against the embedded
//     GlobalSign R5 root (doh_ca.h) still applies.
#ifndef UPSTREAM_DOH_URL
#define UPSTREAM_DOH_URL "https://dns.alidns.com/dns-query"
#endif
static const char* FW_VER = "cn-2.4.1";   // shown in /stats.json (fw) — bump on changes
static const IPAddress UPSTREAM(UPSTREAM_IP);
static const uint16_t DNS_PORT = 53;
static const char* BLOCKLIST_PATH = "/blocklist.bin";
static const int HASH_BYTES = 5;
static const uint64_t HASH_MASK = (1ULL << (HASH_BYTES * 8)) - 1;
static const int INDEX_ENTRIES = 4096;   // 20 KB first-level flash index
static const int CACHE_SIZE = 256;       // must be power of 2
static const int MAX_RANGE = 256;        // max hashes per index bucket (fine up to ~1M hashes; flash holds far fewer)

// ---- globals ----
WiFiUDP dnsServer, upstreamCli;
WebServer web(80);
File blocklist;
uint32_t numHashes = 0, totalBlocked = 0, totalAllowed = 0;
uint8_t buf[1536];   // fits any non-fragmented UDP reply (EDNS answers can exceed 512)

// first-level flash index (sorted sample hashes) + small direct-mapped cache
static uint8_t blIndex[INDEX_ENTRIES][HASH_BYTES];
static uint8_t cacheKey[CACHE_SIZE][HASH_BYTES];
static uint8_t cacheRes[CACHE_SIZE];
static uint8_t cacheValid[CACHE_SIZE];
static uint8_t rangeBuf[MAX_RANGE * HASH_BYTES];

struct Dev { uint32_t ip; uint8_t mac[6]; uint32_t blocked, allowed, lastSeen; bool banned; String label; };
static const int MAX_CLIENTS = 96;
Dev clients[MAX_CLIENTS]; int numClients = 0;

// Query log ring — last 128 queries (domain + client + verdict) for the dashboard.
// Upstream only keeps counters; PR #33 (query logging) was never merged, so we
// carry a minimal in-RAM ring: no flash wear, lost on reboot (fine for a live view).
static const int QLOG = 128;
struct QEntry { uint32_t ip; uint32_t t; bool blocked; char d[72]; };
static QEntry qlog[QLOG];
static int qlogHead = 0, qlogCount = 0;
static void qlogAdd(uint32_t ip, const char* d, bool blocked) {
  QEntry& e = qlog[qlogHead];
  e.ip = ip; e.t = millis(); e.blocked = blocked;
  strncpy(e.d, d, sizeof(e.d) - 1); e.d[sizeof(e.d) - 1] = 0;
  qlogHead = (qlogHead + 1) % QLOG;
  if (qlogCount < QLOG) qlogCount++;
}

static const int MAX_CUSTOM = 200;
String customDom[MAX_CUSTOM]; uint64_t customHash[MAX_CUSTOM]; int numCustom = 0;

// runtime allowlist: string-matched (no hash collisions), beats EVERY block source
// (flash list + custom blocks) for its domain and all subdomains
static const int MAX_ALLOW = 200;
String allowDom[MAX_ALLOW]; int numAllow = 0; uint32_t allowHits = 0;

static const int MAX_BAN = 32;
uint32_t bannedIP[MAX_BAN]; int numBanned = 0;

// remote blocklist auto-update
// CN fork: defaults are baked in at flash time — a freshly flashed device pulls the
// Gitee-hosted China list weekly with zero dashboard config. /update.cfg (written
// by /setupdate) still overrides these when present.
static const char* DEFAULT_UPDATE_URL = "https://gitee.com/hewmbj/esp32-c3-adblock-cn/raw/dist/blocklist.bin";
String updateUrl = DEFAULT_UPDATE_URL;
uint32_t updateIntervalH = 168;      // hours between auto-fetches (weekly)
uint32_t lastCheckMs = 0;
// Fixed weekly window (NTP): Monday >= 12:00 local. Chain rhythm:
//   Mon 06:00 GitHub Actions builds (cron; GH's queue delays runs by hours —
//   observed ~3.5h) -> Gitee dist -> 12:00 device pulls (6h slack for delays).
// 168h millis interval stays as the fallback when NTP never syncs.
static uint32_t lastWeeklyFetchDay = 0;   // epoch-day guard, NVS-persisted
static uint32_t lastWeeklyTryMs = 0;      // failed-attempt cooldown (30 min)
static bool ntpSynced() { time_t t = time(nullptr); struct tm tmv; localtime_r(&t, &tmv); return tmv.tm_year + 1900 >= 2021; }
String updateStatus = "never";

// WiFi provisioning (captive portal)
Preferences prefs;
DNSServer   dnsPortal;
String      portalOpts;             // <option> list of scanned networks, built once at portal start

// blocking pause (Pi-hole-style "disable for a while")
bool     blockingOn = true;
uint32_t resumeAt   = 0;            // millis() to auto-resume; 0 = paused indefinitely / not paused

// ---------- hashing / matching ----------
static uint64_t fnv40(const char* s, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 0x100000001b3ULL; }
  return h & HASH_MASK;
}
static inline uint64_t unpackHash(const uint8_t* b) {
  uint64_t v = 0;
  for (int k = 0; k < HASH_BYTES; k++) v |= (uint64_t)b[k] << (8 * k);
  return v;
}
static inline void packHash(uint64_t h, uint8_t* b) {
  for (int k = 0; k < HASH_BYTES; k++) { b[k] = (uint8_t)h; h >>= 8; }
}

static void buildFlashIndex() {
  if (!blocklist || numHashes == 0) return;
  for (int i = 0; i < INDEX_ENTRIES; i++) {
    uint32_t pos = (uint32_t)((uint64_t)i * (numHashes - 1) / (INDEX_ENTRIES - 1));
    blocklist.seek((uint32_t)pos * HASH_BYTES);
    blocklist.read(blIndex[i], HASH_BYTES);
  }
  for (int i = 0; i < CACHE_SIZE; i++) cacheValid[i] = 0;
}

static bool inFlash(uint64_t h) {
  if (numHashes == 0) return false;
  uint64_t first = unpackHash(blIndex[0]);
  uint64_t last  = unpackHash(blIndex[INDEX_ENTRIES - 1]);
  if (h < first || h > last) return false;

  int lo = 0, hi = INDEX_ENTRIES - 2, seg = 0;
  while (lo <= hi) {
    int mid = (lo + hi) >> 1;
    uint64_t midv = unpackHash(blIndex[mid]);
    if (midv < h) {
      seg = mid;
      lo = mid + 1;
    } else if (midv > h) {
      hi = mid - 1;
    } else {
      return true;
    }
  }

  uint32_t startPos = (uint32_t)((uint64_t)seg * (numHashes - 1) / (INDEX_ENTRIES - 1));
  uint32_t endPos   = (uint32_t)((uint64_t)(seg + 1) * (numHashes - 1) / (INDEX_ENTRIES - 1));
  if (endPos >= numHashes) endPos = numHashes - 1;
  uint32_t rangeCount = endPos - startPos + 1;
  if (rangeCount > (uint32_t)MAX_RANGE) rangeCount = MAX_RANGE;

  blocklist.seek((uint32_t)startPos * HASH_BYTES);
  blocklist.read(rangeBuf, (uint32_t)rangeCount * HASH_BYTES);

  for (uint32_t i = 0; i < rangeCount; i++) {
    uint64_t v = unpackHash(rangeBuf + i * HASH_BYTES);
    if (v == h) return true;
    if (v > h) break;
  }
  return false;
}

static bool inCustom(uint64_t h) { for (int i = 0; i < numCustom; i++) if (customHash[i] == h) return true; return false; }

// Only flash results are cached: the flash list only changes via reopenBlocklist(), which
// rebuilds the index and clears the cache. Custom domains change at runtime, so they're
// checked uncached (a short linear scan) to avoid serving stale answers.
static bool isBlockedHash(uint64_t h) {
  if (inCustom(h)) return true;
  uint32_t slot = h & (CACHE_SIZE - 1);
  if (cacheValid[slot]) {
    uint8_t want[HASH_BYTES]; packHash(h, want);
    bool same = true;
    for (int k = 0; k < HASH_BYTES; k++) if (cacheKey[slot][k] != want[k]) { same = false; break; }
    if (same) return cacheRes[slot] != 0;
  }
  bool res = inFlash(h);
  cacheValid[slot] = 1;
  cacheRes[slot] = res ? 1 : 0;
  packHash(h, cacheKey[slot]);
  return res;
}

static bool isBlocked(const char* domain) {
  const char* p = domain;
  while (p && *p) {
    uint64_t h = fnv40(p, strlen(p));
    if (isBlockedHash(h)) return true;
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break; p = next;
  }
  return false;
}

// ---------- persistence ----------
static void loadCustom() {
  numCustom = 0; File f = LittleFS.open("/custom.txt", "r"); if (!f) return;
  while (f.available() && numCustom < MAX_CUSTOM) {
    String l = f.readStringUntil('\n'); l.trim(); l.toLowerCase();
    if (l.length() && l.indexOf('.') > 0) { customDom[numCustom] = l; customHash[numCustom] = fnv40(l.c_str(), l.length()); numCustom++; }
  }
  f.close();
}
static void saveCustom() { File f = LittleFS.open("/custom.txt", "w"); if (!f) return; for (int i = 0; i < numCustom; i++) f.println(customDom[i]); f.close(); }
static bool addCustom(String d) {
  d.trim(); d.toLowerCase(); if (d.startsWith("www.")) d = d.substring(4);
  // 253 = RFC 1035 max domain length: a URL arg can carry multi-KB strings that would
  // bloat custom.txt and every subsequent /stats.json render (escaped, but huge).
  if (!d.length() || d.indexOf('.') < 0 || d.length() > 253 || numCustom >= MAX_CUSTOM) return false;
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) return false;
  customDom[numCustom] = d; customHash[numCustom] = fnv40(d.c_str(), d.length()); numCustom++; saveCustom(); return true;
}
static void removeCustom(String d) {
  d.toLowerCase();
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) {
    for (int j = i; j < numCustom - 1; j++) { customDom[j] = customDom[j+1]; customHash[j] = customHash[j+1]; }
    numCustom--; saveCustom(); return;
  }
}

// ---------- runtime allowlist ----------
// The "family member says an app broke" escape hatch: an allow entry beats every
// block source (flash list AND custom blocks) for its domain + all subdomains.
// Matched by STRING (not hash) — no collision risk on an allow decision.
static void loadAllow() {
  numAllow = 0; File f = LittleFS.open("/allow.txt", "r"); if (!f) return;
  while (f.available() && numAllow < MAX_ALLOW) {
    String l = f.readStringUntil('\n'); l.trim(); l.toLowerCase();
    if (l.length() && l.indexOf('.') > 0) allowDom[numAllow++] = l;
  }
  f.close();
}
static void saveAllow() { File f = LittleFS.open("/allow.txt", "w"); if (!f) return; for (int i = 0; i < numAllow; i++) f.println(allowDom[i]); f.close(); }
// Walk the domain's suffix chain (same order as isBlocked()) and return the most
// specific suffix that is BLOCKED right now — if the block hit a parent, allowing
// the queried subdomain would not help, so store the parent that actually matched.
static const char* blockedSuffixOf(const String& d) {
  const char* p = d.c_str();
  while (p && *p) {
    if (isBlockedHash(fnv40(p, strlen(p)))) return p;
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break; p = next;
  }
  return nullptr;
}
static bool addAllow(String d) {
  d.trim(); d.toLowerCase(); if (d.startsWith("www.")) d = d.substring(4);
  if (!d.length() || d.indexOf('.') < 0 || d.length() > 253 || numAllow >= MAX_ALLOW) return false;
  const char* eff = blockedSuffixOf(d);
  if (eff && *eff) d = eff;                 // allow the domain that actually blocked it
  for (int i = 0; i < numAllow; i++) if (allowDom[i] == d) return false;
  allowDom[numAllow++] = d; saveAllow(); return true;
}
static void removeAllow(String d) {
  d.toLowerCase();
  for (int i = 0; i < numAllow; i++) if (allowDom[i] == d) {
    for (int j = i; j < numAllow - 1; j++) allowDom[j] = allowDom[j+1];
    numAllow--; saveAllow(); return;
  }
}
// is the domain itself, or any of its parent suffixes, in the allowlist?
static bool isAllowed(const char* domain) {
  const char* p = domain;
  while (p && *p) {
    for (int i = 0; i < numAllow; i++) if (allowDom[i].equals(p)) return true;
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break; p = next;
  }
  return false;
}

// ---------- graveyard: telemetry endpoints get answered with OUR address ----------
// A connection-refused 0.0.0.0 makes SDKs retry with backoff (battery/traffic).
// For collector-ONLY endpoints (verified by cn-telemetry-collectors) we answer the
// device IP instead; the SDK connects to our :80, gets 204 No Content, records a
// successful upload and goes quiet. Exact string match, no hash-collision risk;
// runs only for queries already block-hit (~3% of traffic), and NEVER for banned
// clients (they keep the plain sinkhole) or allowlisted domains (allow wins).
static uint32_t graveHits = 0;
static bool isTelemetry(const char* domain) {
  const char* p = domain;
  while (p && *p) {
    const size_t pl = strlen(p);
    for (int i = 0; i < TELEMETRY_COUNT; i++) {
      const char* t = TELEMETRY_DOMAINS[i];
      // parseQuery() already strips a leading "www." from the QUERY side — strip
      // it from the LIST side too, or www.google-analytics.com never matches.
      if (strncmp(t, "www.", 4) == 0) t += 4;
      if (strlen(t) == pl && memcmp(p, t, pl) == 0) return true;
    }
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break; p = next;
  }
  return false;
}
static bool isBannedIP(uint32_t ip) { for (int i = 0; i < numBanned; i++) if (bannedIP[i] == ip) return true; return false; }
static void loadBanned() {
  numBanned = 0; File f = LittleFS.open("/banned.txt", "r"); if (!f) return;
  while (f.available() && numBanned < MAX_BAN) { String l = f.readStringUntil('\n'); l.trim(); IPAddress ip; if (l.length() && ip.fromString(l)) bannedIP[numBanned++] = (uint32_t)ip; }
  f.close();
}
static void saveBanned() {
  numBanned = 0;
  for (int i = 0; i < numClients && numBanned < MAX_BAN; i++) if (clients[i].banned) bannedIP[numBanned++] = clients[i].ip;
  File f = LittleFS.open("/banned.txt", "w"); if (!f) return;
  for (int i = 0; i < numBanned; i++) { IPAddress ip(bannedIP[i]); f.println(ip.toString()); }
  f.close();
}

// ---------- profile fog: DNS-noise scheduler (default OFF) ----------
// Obfuscation (TrackMeNot lineage): plausible, popularity-weighted queries to
// the same upstream resolver the household really uses drown the RESOLVER-side
// household profile in noise — defense against DNS-behavior profiling (the
// NDSS/IWQoS literature shows query sequences alone can identify/track a
// household). Fire-and-forget on a dedicated UDP socket: no response handling,
// no loop blocking, ~300B per query. OFF by default — protest-grade tool; the
// household decides (dashboard toggle + daily-rate knob, persisted in NVS).
static bool noiseOn = false;
static uint32_t noiseRate = 1000;      // fake queries per day
static uint32_t noiseSent = 0, noiseNextAt = 0;
static WiFiUDP noiseSock;
static void loadNoiseCfg() {
  prefs.begin("noise", true);
  noiseOn = prefs.getUChar("on", 0) != 0;
  noiseRate = prefs.getUInt("rate", 1000);
  prefs.end();
  if (noiseRate < 10) noiseRate = 10;
  if (noiseRate > 20000) noiseRate = 20000;
}
static void saveNoiseCfg() {
  prefs.begin("noise", false);
  prefs.putUChar("on", noiseOn ? 1 : 0);
  prefs.putUInt("rate", noiseRate);
  prefs.end();
}
static void noiseTick() {
  if (!noiseOn) return;
  const uint32_t now = millis();
  if ((int32_t)(now - noiseNextAt) < 0) return;
  // next gap: exponential with mean 86400000/rate ms (Poisson-ish arrivals;
  // noiseNextAt==0 on enable fires the first query immediately)
  float u;
  do { u = (float)(esp_random() >> 8) / 16777216.0f; } while (u <= 0.0f || u >= 1.0f);
  noiseNextAt = now + (uint32_t)(-logf(u) * (86400000.0f / noiseRate));
  // rank: head-heavy draw (p^2.5) over the popularity-ordered corpus
  const float v = (float)(esp_random() >> 8) / 16777216.0f;
  int rank = (int)(NOISE_COUNT * v * v * sqrtf(v));
  if (rank >= NOISE_COUNT) rank = NOISE_COUNT - 1;
  // minimal A query for that domain, fire-and-forget
  uint8_t q[80]; int n = 0;
  const uint16_t tx = (uint16_t)esp_random();
  q[n++] = tx >> 8; q[n++] = tx & 0xFF; q[n++] = 0x01; q[n++] = 0x00;  // RD
  q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 0; q[n++] = 0; q[n++] = 0; q[n++] = 0; q[n++] = 0;
  const char* p = NOISE_DOMAINS[rank];
  while (p && *p) {
    const char* dot = strchr(p, '.');
    const int L = dot ? (int)(dot - p) : (int)strlen(p);
    if (n + L + 6 > (int)sizeof(q)) break;
    q[n++] = (uint8_t)L; memcpy(q + n, p, L); n += L;
    if (!dot) break;
    p = dot + 1;
  }
  q[n++] = 0; q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 1;  // A? IN
  noiseSock.beginPacket(UPSTREAM, UPSTREAM_PORT);
  noiseSock.write(q, n);
  noiseSock.endPacket();
  noiseSent++;
}

// ---------- client table ----------
static void getMac(uint32_t ip, uint8_t* mac) {
  memset(mac, 0, 6); ip4_addr_t ipa; ipa.addr = ip;
  struct eth_addr* eth = nullptr; const ip4_addr_t* ipret = nullptr;
  for (struct netif* nif = netif_list; nif; nif = nif->next)
    if (etharp_find_addr(nif, &ipa, &eth, &ipret) >= 0 && eth) { memcpy(mac, eth->addr, 6); return; }
}
static Dev* getClient(uint32_t ip) {
  for (int i = 0; i < numClients; i++) if (clients[i].ip == ip) { clients[i].lastSeen = millis(); return &clients[i]; }
  if (numClients < MAX_CLIENTS) {
    Dev* c = &clients[numClients++];
    c->ip = ip; c->blocked = c->allowed = 0; c->lastSeen = millis(); c->banned = isBannedIP(ip); c->label = "";
    getMac(ip, c->mac); return c;
  }
  return nullptr;
}

// ---------- DNS ----------
static size_t parseQuery(const uint8_t* pkt, int len, char* out, uint16_t* qtype, int* qend) {
  if (len < 13) return 0; int i = 12; size_t o = 0;
  while (i < len) { uint8_t l = pkt[i++]; if (l == 0) break; if (l & 0xC0) return 0;
    if (o + l + 1 >= 250 || i + l > len) return 0; if (o) out[o++] = '.';
    for (uint8_t k = 0; k < l; k++) out[o++] = tolower(pkt[i++]); }
  out[o] = 0; if (i + 4 > len) return 0; *qtype = (pkt[i] << 8) | pkt[i + 1]; *qend = i + 4;
  if (o > 4 && strncmp(out, "www.", 4) == 0) { memmove(out, out + 4, o - 3); o -= 4; }
  return o;
}
static int buildBlocked(int qend, uint16_t qtype, const IPAddress* ip = nullptr) {
  buf[2] = 0x81; buf[3] = 0x80; buf[6] = 0; buf[7] = (qtype == 1) ? 1 : 0; buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = 0;
  if (qtype != 1) return qend;
  // A-record rdata in network order. ip == nullptr -> sinkhole 0.0.0.0;
  // graveyard mode passes the device's own address so the SDK connects to OUR
  // :80 and receives a 204 "upload OK" instead of hammering a refused address.
  const uint8_t a0 = ip ? (*ip)[0] : 0, a1 = ip ? (*ip)[1] : 0,
                   a2 = ip ? (*ip)[2] : 0, a3 = ip ? (*ip)[3] : 0;
  const uint8_t ans[] = {0xC0,0x0C, 0,1, 0,1, 0,0,1,0x2C, 0,4, a0,a1,a2,a3};
  memcpy(buf + qend, ans, sizeof(ans)); return qend + sizeof(ans);
}
// Forward to upstream and wait for the reply that actually belongs to THIS query.
// Issue #10: after one timeout the late reply used to sit in the socket and get relayed
// to the next client (every answer shifted by one). Now: drain stale datagrams first,
// send with a fresh random txid, and only accept a reply whose txid and question
// section match. The client's own txid is restored on the way back.
// This is the plain-UDP path — kept as the fallback below the DoH path.
static int forwardUdp(int qlen, int qend) {
  upstreamCli.flush();                                   // release any half-read buffer
  while (upstreamCli.parsePacket() > 0) upstreamCli.flush();   // drop stale late replies
  const uint16_t wid = (uint16_t)esp_random();
  uint8_t q[260]; int ql = qend - 12;
  const bool haveQ = ql > 0 && ql <= (int)sizeof(q) && qend <= qlen;
  if (haveQ) memcpy(q, buf + 12, ql);
  buf[0] = wid >> 8; buf[1] = wid & 0xFF;
  upstreamCli.beginPacket(UPSTREAM, UPSTREAM_PORT); upstreamCli.write(buf, qlen); upstreamCli.endPacket();
  const uint32_t t0 = millis();
  while (millis() - t0 < 1000) {                         // deadline, not a retry count
    int sz = upstreamCli.parsePacket();
    if (sz <= 0) { delay(1); continue; }
    const bool fromUp = upstreamCli.remoteIP() == UPSTREAM && upstreamCli.remotePort() == UPSTREAM_PORT;
    int n = upstreamCli.read(buf, sizeof(buf));
    upstreamCli.flush();                                 // oversized datagram can't strand rx_buffer
    if (!fromUp || n < 12 || sz > (int)sizeof(buf)) continue;
    if (buf[0] != (wid >> 8) || buf[1] != (wid & 0xFF)) continue;
    if (haveQ && (n < 12 + ql || memcmp(buf + 12, q, ql) != 0)) continue;
    return n;
  }
  return 0;
}

// ---- DoH path (RFC 8484): POST the raw query wireformat, get raw reply bytes back.
// The DNS payload is opaque to the transport — same txid+question validation as UDP.
// Connection is kept alive between queries (per-query cost is one RTT, not one TLS
// handshake); on any failure we degrade to plain UDP below, and after 3 consecutive
// failures we back off DoH entirely for 2 minutes (auto-retry after that).
static WiFiClientSecure dohTls;
static HTTPClient dohHttp;
static bool dohInited = false;
static uint32_t dohFailStreak = 0, dohDownUntil = 0, dohOkCount = 0, dohUdpCount = 0;
static String dohStatus = "init";
static void dohFail(const char* why, int httpCode = 0) {
  dohFailStreak++;
  String w = String(why);
  if (httpCode) w += "(" + String(httpCode) + ")";   // HTTP status, or negative HTTPClient error
  dohHttp.end(); dohTls.stop(); dohInited = false;
  if (dohFailStreak >= 3) {
    dohDownUntil = millis() + 120000UL;
    dohStatus = String("down: ") + w + " (UDP fallback, retries in 2min)";
  } else {
    dohStatus = String("retrying: ") + w;
  }
}
static bool dohEnsure() {          // (re)bind the client; the TLS handshake happens on first POST
  if (dohInited) return true;
  if (millis() < dohDownUntil) return false;
  dohTls.setCACert(DOH_ROOT_CA);   // full chain validation: GlobalSign R5 -> *.alidns.com (IP SAN)
  if (!dohHttp.begin(dohTls, UPSTREAM_DOH_URL)) return false;
  dohHttp.setConnectTimeout(4000); // covers TCP + TLS handshake (first query only)
  dohHttp.setTimeout(1500);        // response once connected
  dohHttp.setReuse(true);          // keep-alive across queries
  dohHttp.addHeader("Content-Type", "application/dns-message");
  dohInited = true;
  return true;
}
static int forwardDoH(int qlen, int qend) {
  const uint16_t wid = (uint16_t)esp_random();
  uint8_t q[260]; int ql = qend - 12;
  const bool haveQ = ql > 0 && ql <= (int)sizeof(q) && qend <= qlen;
  if (haveQ) memcpy(q, buf + 12, ql);
  buf[0] = wid >> 8; buf[1] = wid & 0xFF;
  if (!dohEnsure()) return 0;
  int code = dohHttp.POST(buf, qlen);
  if (code != HTTP_CODE_OK) { dohFail(code < 0 ? "transport" : "http", code); return 0; }   // negative = HTTPClient error code (connect/TLS/send)
  int clen = dohHttp.getSize();
  WiFiClient* s = dohHttp.getStreamPtr();
  if (!s) { dohFail("no stream"); return 0; }
  int n = (clen > 0 && clen <= (int)sizeof(buf)) ? s->readBytes(buf, clen)
                                                 : s->readBytes(buf, sizeof(buf));
  if (n < 12) { dohFail("short reply"); return 0; }
  if (buf[0] != (wid >> 8) || buf[1] != (wid & 0xFF)) { dohFail("txid mismatch"); return 0; }
  if (haveQ && (n < 12 + ql || memcmp(buf + 12, q, ql) != 0)) { dohFail("question mismatch"); return 0; }
  dohFailStreak = 0; dohOkCount++;
  if (!dohStatus.startsWith("ok")) dohStatus = "ok (DoH, TLS-validated)";
  return n;
}
// Both paths rewrite buf[0..1] with a fresh random txid; the CLIENT's original txid
// is saved and restored HERE, once — the DoH path used to clobber it before falling
// through to UDP, which then "restored" the DoH txid instead of the client's
// (visible as dig's "ID mismatch" warning whenever DoH failed).
static int forwardUpstream(int qlen, int qend) {
  const uint8_t cid0 = buf[0], cid1 = buf[1];
  int n = 0;
  if (millis() >= dohDownUntil) n = forwardDoH(qlen, qend);
  if (n <= 0) { n = forwardUdp(qlen, qend); dohUdpCount++; }   // any DoH failure degrades to UDP
  if (n > 0) { buf[0] = cid0; buf[1] = cid1; }
  return n;
}
// Drain a whole RX burst per call (capped, so web/OTA still get a turn) instead of
// one packet per loop iteration. Returns true if any query was handled this call.
static bool handleDns() {
  bool did = false;
  for (int budget = 0; budget < 16; budget++) {
    int sz = dnsServer.parsePacket(); if (sz <= 0) break;
    did = true;
    IPAddress cip = dnsServer.remoteIP(); uint16_t cport = dnsServer.remotePort();
    int qlen = dnsServer.read(buf, sizeof(buf)); if (qlen < 13) continue;
    char domain[256]; uint16_t qtype = 0; int qend = qlen;
    size_t dl = parseQuery(buf, qlen, domain, &qtype, &qend);
    Dev* c = getClient((uint32_t)cip);
    bool ban = c && c->banned;
    bool blocked = ban || (blockingOn && dl && numHashes && isBlocked(domain));
    if (blocked && dl && isAllowed(domain)) { blocked = false; allowHits++; }   // allow beats block
    bool grave = blocked && !ban && dl && isTelemetry(domain);                 // answer with OUR ip
    if (dl) qlogAdd((uint32_t)cip, domain, blocked);
    int rlen;
    if (blocked) {
      IPAddress devIp = WiFi.localIP();
      rlen = grave ? buildBlocked(qend, qtype, &devIp) : buildBlocked(qend, qtype);
      totalBlocked++; if (c) c->blocked++; if (grave) graveHits++;
    }
    else         { rlen = forwardUpstream(qlen, qend);     totalAllowed++; if (c) c->allowed++; }
    if (rlen > 0) { dnsServer.beginPacket(cip, cport); dnsServer.write(buf, rlen); dnsServer.endPacket(); }
  }
  return did;
}

// ---------- web ----------
static String macStr(const uint8_t* m) { char s[18]; snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", m[0],m[1],m[2],m[3],m[4],m[5]); return String(s); }
static String jesc(const String& s) { String o; for (char ch : s) { if (ch == '"' || ch == '\\') o += '\\'; o += ch; } return o; }
// HTML text/attribute escaping for the setup portal. jesc() covers JSON (stats
// endpoint); the portal builds HTML, and its inputs — a scanned SSID, the
// submitted WiFi name — are attacker-controllable during provisioning (the
// portal AP is open, and a nearby attacker can also broadcast an SSID of their
// choosing). Without escaping both, a crafted SSID/name is reflected script
// into the setup page, the same class as the dashboard XSS fixed earlier.
static String htmlEscape(const String& s) {
  String o; o.reserve(s.length());
  for (char ch : s) {
    switch (ch) {
      case '&':  o += "&amp;";  break;
      case '<':  o += "&lt;";   break;
      case '>':  o += "&gt;";   break;
      case '"':  o += "&quot;"; break;
      case '\'': o += "&#39;";  break;
      default:   o += ch;
    }
  }
  return o;
}

#include "page.h"   // dashboard HTML (PROGMEM) — see issue #6

static String clockStr() {
  time_t t = time(nullptr); struct tm tmv; localtime_r(&t, &tmv);
  char cb[24];
  if (tmv.tm_year + 1900 >= 2021) { strftime(cb, sizeof(cb), "%m-%d(%a) %H:%M", &tmv); return String(cb); }
  return String("unsynced");
}
static void handleStats() {
  uint32_t up = millis() / 1000;
  char ut[24]; snprintf(ut, sizeof(ut), "%lud %luh %lum", up/86400, (up%86400)/3600, (up%3600)/60);
  String j = "{\"ip\":\"" + WiFi.localIP().toString() + "\",\"blocked\":" + totalBlocked + ",\"allowed\":" + totalAllowed +
             ",\"domains\":" + numHashes + ",\"rssi\":" + WiFi.RSSI() + ",\"temp\":" + String(temperatureRead(), 1) +
             ",\"heap\":" + ESP.getFreeHeap() + ",\"uptime\":\"" + ut + "\"" +
             ",\"upurl\":\"" + jesc(updateUrl) + "\",\"upiv\":" + updateIntervalH + ",\"upstat\":\"" + jesc(updateStatus) + "\",\"clock\":\"" + clockStr() + "\"" +
             ",\"blocking\":" + (blockingOn ? "true" : "false") +
             ",\"resumeIn\":" + (uint32_t)(!blockingOn && resumeAt ? (resumeAt - millis()) / 1000 : 0) +
             ",\"defcreds\":" + ((strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0) ? "true" : "false") +
             ",\"clients\":[";
  for (int i = 0; i < numClients; i++) { Dev& c = clients[i]; IPAddress ip(c.ip);
    j += (i ? "," : ""); j += "{\"ip\":\"" + ip.toString() + "\",\"mac\":\"" + macStr(c.mac) + "\",\"blocked\":" + c.blocked + ",\"allowed\":" + c.allowed + ",\"banned\":" + (c.banned?"true":"false") + "}"; }
  j += "],\"custom\":[";
  for (int i = 0; i < numCustom; i++) { j += (i ? "," : ""); j += "\"" + jesc(customDom[i]) + "\""; }
  j += "],\"allow\":[";
  for (int i = 0; i < numAllow; i++) { j += (i ? "," : ""); j += "\"" + jesc(allowDom[i]) + "\""; }
  j += "],\"allowhits\":" + String(allowHits) +
       ",\"fw\":\"" + String(FW_VER) + "\"" +
       ",\"doh\":\"" + jesc(dohStatus) + "\",\"dohok\":" + String(dohOkCount) + ",\"dohudp\":" + String(dohUdpCount) +
       ",\"grave\":" + String(graveHits) + ",\"tcount\":" + String(TELEMETRY_COUNT) +
       ",\"noiseon\":" + (noiseOn ? "true" : "false") + ",\"noise\":" + String(noiseSent) + ",\"noiserate\":" + String(noiseRate);
  j += ",\"log\":[";
  for (int k = 0; k < qlogCount && k < 60; k++) {          // newest first, capped for JSON size
    QEntry& e = qlog[(qlogHead - 1 - k + 2 * QLOG) % QLOG];
    IPAddress eip(e.ip);
    j += (k ? "," : "");
    j += "{\"d\":\"" + jesc(e.d) + "\",\"ip\":\"" + eip.toString() + "\",\"b\":" + (e.blocked ? "true" : "false") +
         ",\"age\":" + (uint32_t)((millis() - e.t) / 1000) + "}";
  }
  j += "]}";
  web.send(200, "application/json", j);
}
// Upstream shipped every state-changing/OTA endpoint with zero authentication —
// anyone on the LAN could reflash firmware or rewrite the blocklist. Gate them.
//
// Basic Auth alone isn't enough here: these are GET endpoints with side effects,
// and browsers auto-attach cached Basic Auth credentials to *any* request to an
// already-authenticated origin — including one triggered by a completely
// unrelated page the victim's browser visits later (e.g. <img src="http://
// c3adblock.local/forgetwifi">). That's CSRF, and it defeats the LAN-attacker
// threat model entirely: the attacker doesn't need network access, just to get
// the victim's browser to fire one request. A custom header can't be attached
// by a plain <img>/<form> CSRF vector (only same-origin fetch() can set it, and
// that's exactly what the dashboard's own JS does), so requiring one blocks the
// drive-by case without needing TLS, cookies, or a token endpoint.
static const char* CSRF_HEADER = "X-Requested-With";
static const char* CSRF_VALUE  = "c3-adblock";
static bool requireAuth() {
  if (web.header(CSRF_HEADER) != CSRF_VALUE) { web.send(403, "text/plain", "missing CSRF header"); return false; }
  if (web.authenticate(WEB_USER, WEB_PASS)) return true;
  web.requestAuthentication();
  return false;
}
static void handleBan() {
  if (!requireAuth()) return;
  IPAddress ip; if (ip.fromString(web.arg("ip"))) { Dev* c = getClient((uint32_t)ip); if (c) { c->banned = !c->banned; saveBanned(); } }
  web.send(200, "text/plain", "ok");
}

// ---------- blocklist swap (shared by upload + remote fetch) ----------
// Non-destructive: the LIVE list is untouched until the candidate passes
// validation (size % 5, capacity cap, sorted first<=last hash). A corrupt
// download (we saw +158 garbage bytes over TLS on a real device) can no
// longer leave the device blocking NOTHING — it falls back to the old list.
static void reopenBlocklist() {
  // Remount first: after a long streamed write + delete + rename, File handles
  // on the same mount can end up with dead seeks (every read returns the same
  // constant — verified via /dump). LittleFS.end()+begin() drops every cache;
  // the bytes on flash are fine, only the read path state was stale.
  LittleFS.end();
  LittleFS.begin(false);
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  numHashes = blocklist ? blocklist.size() / HASH_BYTES : 0;
  buildFlashIndex();
}
static void beginBlocklistSwap() {
  // Destructive on purpose: the 983KB partition cannot hold old+new lists side
  // by side (2x816KB > 983KB). Safety comes from fetchBlocklist's pass-1
  // stream validation: the old list is only deleted AFTER the new one has been
  // proven good on the wire. The dashboard /upload path keeps commit's checks.
  if (blocklist) blocklist.close();
  numHashes = 0;                        // fail-open (forward, no blocking) while swapping
  LittleFS.remove(BLOCKLIST_PATH);
  LittleFS.remove("/blocklist.new");
}
static String commitDiag = "";             // remote diagnostics via /stats.json upstat
static bool commitNewBlocklist() {
  commitDiag = "";
  File f = LittleFS.open("/blocklist.new", "r");
  size_t sz = f ? f.size() : 0;
  bool ok = sz > 0 && (sz % HASH_BYTES) == 0 && sz <= 980000;
  if (!f) commitDiag = "openfail";
  else if (sz == 0) commitDiag = "empty";
  else if (sz % HASH_BYTES) commitDiag = "sz%5=" + String(sz % HASH_BYTES);
  else if (sz > 980000) commitDiag = "toobig";
  if (ok && f) {                      // sorted sanity: first hash must be <= last
    uint8_t first[HASH_BYTES] = {0}, last[HASH_BYTES] = {0};
    size_t r1 = f.read(first, HASH_BYTES);
    bool sk = f.seek(sz - HASH_BYTES);
    size_t r2 = f.read(last, HASH_BYTES);
    if (!sk || r1 != HASH_BYTES || r2 != HASH_BYTES) {
      ok = false; commitDiag = "readfail r=" + String(r1) + "/" + String(r2) + " seek=" + String(sk);
    } else {
      uint64_t fh = unpackHash(first), lh = unpackHash(last);
      commitDiag = "f=" + String((uint32_t)fh, HEX) + " l=" + String((uint32_t)lh, HEX);
      if (fh > lh) { ok = false; commitDiag += " unsorted"; }
    }
  }
  if (f) f.close();
  if (ok) {
    if (!LittleFS.rename("/blocklist.new", BLOCKLIST_PATH)) { ok = false; commitDiag += " renamefail"; }
  } else {
    LittleFS.remove("/blocklist.new");                   // bad candidate
  }
  reopenBlocklist();
  return ok;
}

// ---------- OTA blocklist update (browser upload) ----------
// arduino-esp32 2.0.17 WebServer: a NON-multipart POST to a route registered with an
// upload callback (web.on(uri, HTTP_POST, fn, ufn)) is diverted into the library's
// "raw body" path (Parsing.cpp: _currentHandler->canRaw() is true for any handler
// with an upload fn), which invokes the upload callback with web.upload() still NULL —
// only the multipart parser (_parseForm) ever allocates it. Dereferencing it panics and
// reboots the device BEFORE any auth check runs, so an unauthenticated
// `curl -X POST http://c3adblock.local/upload` from anywhere on the LAN rebooted the
// resolver (reproduced 2026-12-19 on fw cn-2.4.0). Check the content type before
// touching web.upload(); the raw path then falls through to handleUploadDone -> 403.
static bool uploadIsMultipart() { return web.header("Content-Type").startsWith("multipart/"); }
static bool upOk = false;
static bool upAuthOk = false;
static File upFile;
static void handleUploadDone() {
  // Independent re-check, not the upAuthOk flag: that flag is only set by the upload
  // callback, which never fires for a POST without a multipart file part — a stale
  // true left over from an earlier request would answer "ok" unauthenticated.
  if (web.header(CSRF_HEADER) != CSRF_VALUE) { web.send(403, "text/plain", "missing CSRF header"); return; }
  if (!web.authenticate(WEB_USER, WEB_PASS)) { web.requestAuthentication(); return; }
  web.send(upOk ? 200 : 500, "text/plain",
           upOk ? "ok" : "rejected: empty or size not a multiple of 5 (not a blocklist.bin?)");
}
static void handleUpload() {
  if (!uploadIsMultipart()) return;          // non-multipart POST: library "raw" path, web.upload() is null
  HTTPUpload& u = web.upload();
  switch (u.status) {
    case UPLOAD_FILE_START:
      upAuthOk = web.header(CSRF_HEADER) == CSRF_VALUE && web.authenticate(WEB_USER, WEB_PASS);
      if (!upAuthOk) { Serial.println("[ota] blocklist upload: auth/CSRF check failed"); break; }
      upOk = false; beginBlocklistSwap();
      upFile = LittleFS.open("/blocklist.new", "w");
      Serial.printf("[ota] receiving %s\n", u.filename.c_str());
      break;
    case UPLOAD_FILE_WRITE:
      if (upAuthOk && upFile) upFile.write(u.buf, u.currentSize);
      break;
    case UPLOAD_FILE_END:
      if (!upAuthOk) break;
      if (upFile) upFile.close();
      upOk = commitNewBlocklist();
      Serial.printf("[ota] %s -> %u domains\n", upOk ? "OK" : "REJECTED", numHashes);
      break;
    case UPLOAD_FILE_ABORTED:
      if (!upAuthOk) break;
      if (upFile) upFile.close();
      LittleFS.remove("/blocklist.new"); reopenBlocklist();
      Serial.println("[ota] aborted");
      break;
  }
}

// ---------- remote blocklist auto-update ----------
static void loadUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "r"); if (!f) return;
  updateUrl = f.readStringUntil('\n'); updateUrl.trim();
  String iv = f.readStringUntil('\n'); iv.trim(); if (iv.length()) updateIntervalH = iv.toInt();
  f.close(); if (updateIntervalH < 1) updateIntervalH = 1;
}
static void saveUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "w"); if (!f) return;
  f.println(updateUrl); f.println(updateIntervalH); f.close();
}
// Pass-1 validator: writeToStream() feeds bytes here; we check total % 5 and
// hash monotonicity on the fly. Nothing touches the disk (the 983KB partition
// cannot hold old 816KB + new 816KB side by side — a naive 'keep the old list
// while downloading' design ENOSPCs into an empty file, verified on-device).
struct HashValidator : public Stream {
  uint8_t buf[HASH_BYTES]; int fill = 0;
  size_t total = 0; uint64_t prev = 0; bool sortedOk = true;
  uint64_t firstHash = 0, lastHash = 0;                // cross-check after commit
  size_t write(uint8_t c) override { return write(&c, 1); }
  size_t write(const uint8_t *data, size_t len) override {
    total += len;
    for (size_t i = 0; i < len; i++) {
      buf[fill++] = data[i];
      if (fill == HASH_BYTES) {
        uint64_t h = unpackHash(buf);
        if (total == HASH_BYTES) firstHash = h;
        lastHash = h;
        if (h < prev) sortedOk = false;
        prev = h; fill = 0;
      }
    }
    return len;
  }
  int available() override { return 0; }
  int read() override { return -1; }
  int peek() override { return -1; }
  void flush() override {}
  bool valid(size_t expectedMin = 600000) const {
    return sortedOk && total >= expectedMin && (total % HASH_BYTES) == 0;
  }
};

static bool fetchBlocklist(String url) {
  url.trim(); if (!url.length()) { updateStatus = "no url set"; return false; }
  Serial.printf("[remote] GET %s\n", url.c_str());

  // ---- pass 1: stream-validate, nothing written to disk ----
  size_t expected = 0; uint64_t expFirst = 0, expLast = 0;
  {
    WiFiClientSecure cs; cs.setInsecure();
    HTTPClient http; http.setTimeout(20000);
    http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
    if (!http.begin(cs, url)) { updateStatus = "begin failed"; return false; }
    int code = http.GET();
    if (code != HTTP_CODE_OK) { http.end(); updateStatus = "HTTP " + String(code); return false; }
    HashValidator vp;
    int got = http.writeToStream(&vp);
    http.end();
    // Size floor only for the baked-in CN default list (catches a truncated/garbage
    // dist push — the CN list is ~800KB, so anything far smaller means the publish
    // went wrong). Custom /setupdate URLs may legitimately be small personal lists;
    // a blanket 600KB floor made every custom-list fetch fail "validate fail".
    const size_t minBytes = (url == DEFAULT_UPDATE_URL) ? 600000 : HASH_BYTES;
    if (got < 0 || !vp.valid(minBytes)) {
      updateStatus = "validate fail (" + String(vp.total) + "B" +
                     (vp.sortedOk ? "" : ", unsorted") +
                     (vp.total % HASH_BYTES ? ", sz%5" : "") + ")";
      Serial.printf("[remote] %s\n", updateStatus.c_str());
      return false;
    }
    expected = vp.total; expFirst = vp.firstHash; expLast = vp.lastHash;
  }

  // ---- pass 2: validated — destroy the old list, download for real ----
  // Manual loop hard-capped at pass-1's exact byte count: the raw loop's content
  // is proven good (it only ever over-read trailing bytes), while writeToStream()
  // straight to a LittleFS File under a live TLS stream wrote a size-correct but
  // content-corrupt blob (verified: identical file via LAN /upload blocks fine,
  // the fetchBlocklist-written one forwards list hits).
  WiFiClientSecure cs; cs.setInsecure();
  HTTPClient http; http.setTimeout(20000);
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
  if (!http.begin(cs, url)) { updateStatus = "begin failed (pass2)"; return false; }
  int code = http.GET();
  if (code != HTTP_CODE_OK) { http.end(); updateStatus = "HTTP " + String(code) + " (pass2)"; return false; }
  beginBlocklistSwap();
  File f = LittleFS.open("/blocklist.new", "w");
  if (!f) { http.end(); updateStatus = "fs open failed"; reopenBlocklist(); return false; }
  {
    WiFiClient* stream = http.getStreamPtr();
    uint8_t b[2048]; size_t total = 0; uint32_t idle = millis();
    while (total < expected) {
      size_t avail = stream->available();
      if (avail) {
        size_t cap = sizeof(b);
        if (expected - total < cap) cap = expected - total;
        if (avail < cap) cap = avail;
        int n = stream->readBytes(b, cap);
        if (n > 0) {
          if (f.write(b, n) != (size_t)n) break;          // flash write failed
          total += n; idle = millis();
        }
      } else { if (millis() - idle > 15000) break; delay(1); }
    }
    f.close(); http.end();
    if (total != expected) {
      LittleFS.remove("/blocklist.new");
      updateStatus = "pass2 mismatch (" + String(total) + "/" + String(expected) + ")";
      Serial.printf("[remote] %s\n", updateStatus.c_str());
      reopenBlocklist();
      return false;
    }
  }
  bool ok = commitNewBlocklist();
  updateStatus = ok ? ("ok: " + String(numHashes) + " domains") : ("bad data (" + String(expected) + "B) " + commitDiag);
  Serial.printf("[remote] %s\n", updateStatus.c_str());
  return ok;
}

// ---------- firmware OTA (browser upload of firmware.bin -> reboot) ----------
static bool fwAuthOk = false;
static void handleFwUpdateDone() {
  // Independent re-check (same rationale as handleUploadDone): a stale fwAuthOk must
  // never be able to reach the ESP.restart() path on a bodyless POST.
  if (web.header(CSRF_HEADER) != CSRF_VALUE) { web.send(403, "text/plain", "missing CSRF header"); return; }
  if (!web.authenticate(WEB_USER, WEB_PASS)) { web.requestAuthentication(); return; }
  bool ok = !Update.hasError();
  web.send(ok ? 200 : 500, "text/plain", ok ? "ok, rebooting" : "firmware update failed");
  if (ok) { delay(300); ESP.restart(); }
}
static void handleFwUpload() {
  if (!uploadIsMultipart()) return;          // non-multipart POST: library "raw" path, web.upload() is null
  HTTPUpload& u = web.upload();
  if (u.status == UPLOAD_FILE_START) {
    fwAuthOk = web.header(CSRF_HEADER) == CSRF_VALUE && web.authenticate(WEB_USER, WEB_PASS);
    if (!fwAuthOk) { Serial.println("[fw-ota] auth/CSRF check failed, rejecting flash"); return; }
    Serial.printf("[fw-ota] %s\n", u.filename.c_str());
    if (!Update.begin(UPDATE_SIZE_UNKNOWN)) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_WRITE) {
    if (!fwAuthOk) return;
    if (Update.write(u.buf, u.currentSize) != u.currentSize) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_END) {
    if (!fwAuthOk) return;
    if (Update.end(true)) Serial.printf("[fw-ota] %u bytes OK\n", u.totalSize);
    else Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_ABORTED) {
    if (!fwAuthOk) return;
    Update.abort(); Serial.println("[fw-ota] aborted");
  }
}

// ---------- WiFi provisioning (captive portal) ----------
// Try provisioned NVS creds first, then the compile-time secrets.h creds as a
// fallback (so the maintainer's own device + source builders keep working). If
// neither connects, fall through to the config portal.
static bool hasCreds() {
  prefs.begin("wifi", true); bool nvs = prefs.getString("ssid", "").length() > 0; prefs.end();
  return nvs || (WIFI_SSID && *WIFI_SSID && strcmp(WIFI_SSID, "YOUR_WIFI_SSID") != 0);
}
static bool connectWiFi() {
  prefs.begin("wifi", true);
  String ss = prefs.getString("ssid", "");
  String pw = prefs.getString("pass", "");
  prefs.end();
  const char* ssid = ss.length() ? ss.c_str() : WIFI_SSID;
  const char* pass = ss.length() ? pw.c_str() : WIFI_PASS;
  if (!ssid || !*ssid || strcmp(ssid, "YOUR_WIFI_SSID") == 0) return false;  // unconfigured
  Serial.printf("WiFi: connecting to \"%s\"%s\n", ssid, ss.length() ? " (provisioned)" : " (secrets.h)");
  WiFi.mode(WIFI_STA); WiFi.setSleep(false); WiFi.setTxPower(WIFI_POWER_8_5dBm); WiFi.begin(ssid, pass);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 30000) { delay(250); Serial.print("."); }
  Serial.println();
  return WiFi.status() == WL_CONNECTED;
}

static void handlePortalRoot() {
  String html =
    "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
    "<title>C3 AdBlock setup</title>"
    "<body style='font:16px system-ui,sans-serif;max-width:420px;margin:36px auto;padding:0 16px;background:#0d1117;color:#c9d1d9'>"
    "<h2>&#128737; C3 AdBlock &mdash; WiFi setup</h2>"
    "<p style='color:#8b949e'>Pick your network and enter its password. The device restarts and joins it.</p>"
    "<form method=POST action=/wifisave>"
    "<input list=nets name=s placeholder='WiFi name' required style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<datalist id=nets>" + portalOpts + "</datalist>"
    "<input name=p type=password placeholder='Password' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<button style='width:100%;padding:12px;margin-top:8px;border-radius:6px;border:0;background:#3fb950;color:#000;font-weight:600;cursor:pointer'>Connect</button>"
    "</form></body>";
  web.send(200, "text/html", html);
}
static void handleWifiSave() {
  String ss = web.arg("s"), pw = web.arg("p");
  if (!ss.length()) { web.send(400, "text/plain", "missing WiFi name"); return; }
  prefs.begin("wifi", false); prefs.putString("ssid", ss); prefs.putString("pass", pw); prefs.end();
  web.send(200, "text/html", "<!doctype html><meta charset=utf-8><body style='font:16px system-ui;text-align:center;margin-top:60px'>"
                             "&#9989; Saved. Restarting and joining <b>" + htmlEscape(ss) + "</b>&hellip;<br><br>"
                             "Reconnect your phone to your normal WiFi, then find the box at <b>c3adblock.local</b>.</body>");
  delay(900); ESP.restart();
}
// Never returns — blocks in the portal loop until creds are saved (then reboots).
static void startConfigPortal() {
  WiFi.persistent(false);
  uint8_t mac[6]; WiFi.macAddress(mac);   // read BEFORE any mode change: after WIFI_OFF the
                                           // driver reports 00:00:00:00:00:00 (AP became -0000)
  WiFi.mode(WIFI_OFF);                    // clean radio state after a failed STA connect
  delay(150);
  char ap[24]; snprintf(ap, sizeof(ap), "C3-AdBlock-%02X%02X", mac[4], mac[5]);
  // arduino-esp32 3.x: scanning in STA mode then switching to WIFI_AP leaves the AP
  // interface "up" but not beaconing (verified: softAP()==true, clients see nothing).
  // WiFiManager-style fix: bring the AP up FIRST in AP_STA, scan on the STA side after.
  WiFi.mode(WIFI_AP);
  WiFi.setTxPower(WIFI_POWER_8_5dBm);   // this clone board's PA fails at the default 19.5dBm:
                                         // softAP reports up but never beacons. 8.5dBm is proven on-air.
  bool apUp = false;
  for (int i = 0; i < 3 && !apUp; i++) { apUp = WiFi.softAP(ap, NULL, 11); delay(400); }
  Serial.printf("[setup] softAP \"%s\": %s\n", ap, apUp ? "up" : "FAILED");
  if (!apUp) { Serial.println("[setup] radio wedged -> reboot + retry portal"); delay(500); ESP.restart(); }
  // arduino-esp32 3.x radio bug on this board: ANY WiFi.scanNetworks() call while an AP
  // interface exists leaves the radio channel-hopping forever — softAP() reports "up"
  // but never beacons (verified twice via CoreWLAN air scan: 13 networks, no ours).
  // So: no auto-scan. The portal form accepts a manually typed SSID instead.
  portalOpts = "";
  IPAddress apIP = WiFi.softAPIP();
  dnsPortal.start(53, "*", apIP);              // catch-all -> phones pop the captive portal
  web.on("/", handlePortalRoot);
  web.on("/wifisave", HTTP_POST, handleWifiSave);
  web.onNotFound(handlePortalRoot);            // any captive-portal probe -> the form
  web.begin();
  Serial.printf("\n[setup] No WiFi. Join open network \"%s\" and a setup page pops up (or http://%s)\n",
                ap, apIP.toString().c_str());
  // A configured device that merely failed to join (router rebooting, weak signal) must not
  // get stuck here: if nobody is using the portal, reboot and retry WiFi every 3 minutes.
  const bool configured = hasCreds();
  uint32_t t0 = millis();
  while (true) {
    dnsPortal.processNextRequest(); web.handleClient(); delay(2);
    if (WiFi.softAPgetStationNum() > 0) t0 = millis();          // someone is setting it up
    if (configured && millis() - t0 > 180000UL) { Serial.println("[setup] retrying WiFi"); ESP.restart(); }
  }
}

void setup() {
  Serial.begin(115200); delay(300);
  Serial.println("\n[c3-adblock] booting");
  if (!LittleFS.begin(true)) Serial.println("LittleFS FAILED");
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  if (blocklist) {
    numHashes = blocklist.size() / HASH_BYTES;
    Serial.printf("blocklist: %u domains\n", numHashes);
    buildFlashIndex();
  }
  loadCustom(); loadAllow(); loadNoiseCfg(); loadBanned(); loadUpdateCfg();
  Serial.printf("custom: %d, allow: %d, banned: %d\n", numCustom, numAllow, numBanned);
  if (numHashes) updateStatus = "loaded: " + String(numHashes) + " domains";

  // Hold BOOT at power-on to wipe saved WiFi and force the setup portal.
#if CONFIG_IDF_TARGET_ESP32C3
  const int BOOT_PIN = 9;     // C3 BOOT button
#else
  const int BOOT_PIN = 0;     // classic ESP32 BOOT button (GPIO9 is a flash pin there)
#endif
  pinMode(BOOT_PIN, INPUT_PULLUP);
  if (digitalRead(BOOT_PIN) == LOW) { delay(60);
    if (digitalRead(BOOT_PIN) == LOW) { prefs.begin("wifi", false); prefs.clear(); prefs.end();
      Serial.println("[setup] BOOT held -> cleared saved WiFi"); } }

  if (!connectWiFi()) startConfigPortal();   // portal blocks + reboots on save; returns only when connected
  Serial.printf("WiFi up: %s\n", WiFi.localIP().toString().c_str());
  { // our own resolver -> AliDNS directly: skip the router's DNS loop
    // (the router's DNS upstream IS this box, so via-router lookups bounce back)
    ip_addr_t d; IP_ADDR4(&d, 223, 5, 5, 5); dns_setserver(0, &d);
  }
  configTime(8 * 3600, 0, "ntp.aliyun.com", "ntp1.aliyun.com", "cn.pool.ntp.org");
  { prefs.begin("upd", true); lastWeeklyFetchDay = prefs.getUInt("wk", 0); prefs.end(); }
  if (MDNS.begin("c3adblock")) { MDNS.addService("http", "tcp", 80); Serial.println("dashboard: http://c3adblock.local"); }

  if (strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0)
    Serial.println("[WARN] secrets.h still has placeholder WEB_PASS/OTA_PASS — those are public "
                    "(they're in the repo's example file). Set real values before trusting this "
                    "device on a network you don't fully control.");

  dnsServer.begin(DNS_PORT); upstreamCli.begin(0); noiseSock.begin(0);
  // CSRF for requireAuth(); Host for the graveyard 204 responder; Content-Type for the
  // multipart guard in handleUpload()/handleFwUpload() (web.header() only returns collected keys)
  { const char* hdrs[] = { CSRF_HEADER, "Host", "Content-Type" }; web.collectHeaders(hdrs, 3); }
  web.on("/", []() { web.send_P(200, "text/html", PAGE); });
  web.on("/stats.json", handleStats);
  web.on("/ban", handleBan);
  web.on("/addblock", []() { if (!requireAuth()) return; addCustom(web.arg("d")); web.send(200, "text/plain", "ok"); });
  web.on("/unblock", []() { if (!requireAuth()) return; removeCustom(web.arg("d")); web.send(200, "text/plain", "ok"); });
  web.on("/setnoise", []() {
    if (!requireAuth()) return;
    if (web.hasArg("on")) { noiseOn = web.arg("on") == "1"; if (noiseOn) noiseNextAt = 0; }
    if (web.hasArg("rate")) { noiseRate = web.arg("rate").toInt(); if (noiseRate < 10) noiseRate = 10; if (noiseRate > 20000) noiseRate = 20000; }
    saveNoiseCfg();
    web.send(200, "text/plain", String(noiseOn ? "on" : "off") + " @ " + noiseRate + "/day");
  });
  web.on("/addallow", []() { if (!requireAuth()) return; addAllow(web.arg("d")); web.send(200, "text/plain", "ok"); });
  web.on("/delallow", []() { if (!requireAuth()) return; removeAllow(web.arg("d")); web.send(200, "text/plain", "ok"); });
  web.on("/pause", []() {                    // /pause?s=300  (0 or absent = indefinite)
    if (!requireAuth()) return;
    long s = web.hasArg("s") ? web.arg("s").toInt() : 0;
    blockingOn = false; resumeAt = (s > 0) ? millis() + (uint32_t)s * 1000UL : 0;
    web.send(200, "text/plain", "paused");
  });
  web.on("/resume", []() { if (!requireAuth()) return; blockingOn = true; resumeAt = 0; web.send(200, "text/plain", "resumed"); });
  web.on("/forgetwifi", []() { if (!requireAuth()) return; web.send(200, "text/plain", "cleared — rebooting into setup portal");
    prefs.begin("wifi", false); prefs.clear(); prefs.end(); delay(500); ESP.restart(); });
  web.on("/upload", HTTP_POST, handleUploadDone, handleUpload);      // blocklist OTA (auth inside handleUpload)
  web.on("/update", HTTP_POST, handleFwUpdateDone, handleFwUpload);  // firmware OTA (auth inside handleFwUpload)
  web.on("/fetchnow", []() {
    if (!requireAuth()) return;
    fetchBlocklist(updateUrl);
    bool swapWritten = updateStatus.startsWith("ok") || updateStatus.startsWith("bad data");
    web.send(200, "text/plain", updateStatus + (swapWritten ? " — rebooting to activate" : ""));
    if (swapWritten) { delay(400); ESP.restart(); }   // cold-boot reads of the
    // freshly swapped file are consistently good; live reads right after the
    // streamed write + rename return garbage on this board (clone flash).
  });
  // Diagnostic: dump live hashes at arbitrary offsets (field-debugging corrupt
  // swaps — compare against a known-good local copy of the same list).
  web.on("/dump", []() {
    if (!requireAuth()) return;
    long off = web.arg("off").toInt(); long cnt = web.arg("cnt").toInt();
    if (off < 0 || cnt < 1 || cnt > 64) { web.send(400, "text/plain", "off/cnt range"); return; }
    String s = "numHashes=" + String(numHashes) + "\n";
    for (long i = 0; i < cnt && (uint32_t)(off + i) < numHashes; i++) {
      blocklist.seek((uint32_t)(off + i) * HASH_BYTES);
      uint8_t b[HASH_BYTES]; blocklist.read(b, HASH_BYTES);
      char hex[16]; snprintf(hex, sizeof(hex), "%010llx", (unsigned long long)unpackHash(b));
      s += String(off + i) + ": " + hex + "\n";
    }
    web.send(200, "text/plain", s);
  });
  web.on("/setupdate", []() {
    if (!requireAuth()) return;
    if (web.hasArg("u")) updateUrl = web.arg("u");
    if (web.hasArg("h")) { updateIntervalH = web.arg("h").toInt(); if (updateIntervalH < 1) updateIntervalH = 1; }
    saveUpdateCfg(); web.send(200, "text/plain", "ok");
  });
  // Graveyard responder: telemetry SDKs arrive here (DNS answered OUR address).
  // Requests addressed to US (dashboard, mDNS) get the normal 404; anything whose
  // Host header belongs to a foreign (graveyard) domain gets a fast 204 No
  // Content — the SDK records a successful upload and stops retrying.
  web.onNotFound([]() {
    String host = web.header("Host"); host.toLowerCase();
    String me = WiFi.localIP().toString(); me.toLowerCase();
    const bool mine = !host.length() || host.startsWith(me) || host.startsWith("c3adblock");
    if (mine) { web.send(404, "text/plain", "not found"); return; }
    web.send(204, "text/plain", "");
  });
  web.begin();
  ArduinoOTA.setHostname("c3adblock");   // pio run -t upload --upload-port c3adblock.local
  ArduinoOTA.setPassword(OTA_PASS);      // network OTA was unauthenticated upstream
  ArduinoOTA.begin();
  Serial.printf("DNS :53 + dashboard :80 + OTA up | fw %s | upstream DoH %s (UDP fallback)\n", FW_VER, UPSTREAM_DOH_URL);
  Serial.printf("fog: %s @ %u/day (corpus %d)\n", noiseOn ? "ON" : "off", noiseRate, NOISE_COUNT);
}

void loop() {
  ArduinoOTA.handle();
  web.handleClient();
  noiseTick();
  bool busy = handleDns();
  if (!blockingOn && resumeAt && (int32_t)(millis() - resumeAt) >= 0) { blockingOn = true; resumeAt = 0; }
  if (updateUrl.length()) {
    if (ntpSynced()) {                 // fixed window: Monday >= 12:00, retry 30min on failure
      time_t nowt = time(nullptr);
      struct tm tmv; localtime_r(&nowt, &tmv);
      uint32_t eday = (uint32_t)(nowt / 86400);
      bool stale = lastWeeklyFetchDay && eday - lastWeeklyFetchDay > 8;   // missed Mondays
      if ((tmv.tm_wday == 1 || stale) && tmv.tm_hour >= 12 && lastWeeklyFetchDay != eday &&
          (lastWeeklyTryMs == 0 || millis() - lastWeeklyTryMs > 1800000UL)) {
        lastWeeklyTryMs = millis();
        fetchBlocklist(updateUrl);
        if (updateStatus.startsWith("ok") || updateStatus.startsWith("bad data")) {
          lastWeeklyFetchDay = eday;
          prefs.begin("upd", false); prefs.putUInt("wk", eday); prefs.end();
          delay(500); ESP.restart();                        // cold-boot reads are reliable
        }
      }
    } else {                           // legacy fallback: 168h millis from boot
      uint32_t now = millis();
      if (lastCheckMs == 0) lastCheckMs = now;
      else if (now - lastCheckMs >= updateIntervalH * 3600000UL) {
        lastCheckMs = now; fetchBlocklist(updateUrl);
        if (updateStatus.startsWith("ok") || updateStatus.startsWith("bad data")) { delay(500); ESP.restart(); }
      }
    }
  }
  if (!busy) delay(1);   // sleep only when idle: full speed under load, cool when quiet
}
