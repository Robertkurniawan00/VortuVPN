package shield

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxRecentEvents = 32

type BlockedEvent struct {
	Domain        string `json:"domain"`
	Category      string `json:"category"`
	Source        string `json:"source"`
	TimestampUnix int64  `json:"timestamp_unix"`
}

type Categories struct {
	Ads       bool `json:"ads"`
	Trackers  bool `json:"trackers"`
	Telemetry bool `json:"telemetry"`
	Malware   bool `json:"malware"`
}

func DefaultCategories() Categories {
	return Categories{Ads: true, Trackers: true, Telemetry: true, Malware: true}
}

type Stats struct {
	Enabled          bool           `json:"enabled"`
	BuiltInRuleCount int            `json:"built_in_rule_count"`
	CustomRuleCount  int            `json:"custom_rule_count"`
	AllowlistCount   int            `json:"allowlist_count"`
	BlockedHits      uint64         `json:"blocked_hits"`
	Categories       Categories     `json:"categories"`
	CustomDomains    []string       `json:"custom_domains,omitempty"`
	AllowlistDomains []string       `json:"allowlist_domains,omitempty"`
	RecentBlocked    []BlockedEvent `json:"recent_blocked,omitempty"`
}

type Blocklist struct {
	enabled atomic.Bool
	hits    atomic.Uint64

	mu               sync.RWMutex
	builtIn          map[string]string
	categories       Categories
	custom           map[string]struct{}
	customOrdered    []string
	allowlist        map[string]struct{}
	allowlistOrdered []string
	recentRing       [maxRecentEvents]BlockedEvent
	recentHead       int
	recentLen        int
}

var defaultThreatDomains = map[string]string{
	// Ad networks
	"doubleclick.net":          "Ad",
	"googlesyndication.com":    "Ad",
	"googleadservices.com":     "Ad",
	"adnxs.com":                "Ad",
	"criteo.com":               "Ad",
	"criteo.net":               "Ad",
	"taboola.com":              "Ad",
	"outbrain.com":             "Ad",
	"pubmatic.com":             "Ad",
	"rubiconproject.com":       "Ad",
	"openx.net":                "Ad",
	"casalemedia.com":          "Ad",
	"ads.yahoo.com":            "Ad",
	"advertising.com":          "Ad",
	"smartadserver.com":        "Ad",
	"2mdn.net":                 "Ad",
	"adservice.google.com":     "Ad",
	"adsystem.com":             "Ad",
	"advertising.amazon.com":   "Ad",
	"ads-twitter.com":          "Ad",
	"adform.net":               "Ad",
	"adroll.com":               "Ad",
	"media.net":                "Ad",
	"revcontent.com":           "Ad",
	"mgid.com":                 "Ad",
	"propellerads.com":         "Ad",
	"popads.net":               "Ad",
	"popcash.net":              "Ad",
	"exoclick.com":             "Ad",
	"unityads.unity3d.com":     "Ad",
	"applovin.com":             "Ad",
	"vungle.com":               "Ad",
	"ironsrc.com":              "Ad",
	"adcolony.com":             "Ad",
	"chartboost.com":           "Ad",
	"moatads.com":              "Ad",
	"serving-sys.com":          "Ad",
	"bidswitch.net":            "Ad",
	"rlcdn.com":                "Ad",
	"sharethrough.com":         "Ad",
	"triplelift.com":           "Ad",
	"indexww.com":              "Ad",
	"lijit.com":                "Ad",
	"yieldmo.com":              "Ad",
	"spotxchange.com":          "Ad",
	"stickyadstv.com":          "Ad",
	"33across.com":             "Ad",
	"adsrvr.org":               "Ad",
	// Trackers & Analytics
	"google-analytics.com":     "Tracker",
	"googletagmanager.com":     "Tracker",
	"scorecardresearch.com":    "Tracker",
	"hotjar.com":               "Tracker",
	"clarity.ms":               "Tracker",
	"mixpanel.com":             "Tracker",
	"amplitude.com":            "Tracker",
	"segment.io":               "Tracker",
	"segment.com":              "Tracker",
	"quantserve.com":           "Tracker",
	"omtrdc.net":               "Tracker",
	"demdex.net":               "Tracker",
	"krxd.net":                 "Tracker",
	"bluekai.com":              "Tracker",
	"exelator.com":             "Tracker",
	"mathtag.com":              "Tracker",
	"adsymptotic.com":          "Tracker",
	"tapad.com":                "Tracker",
	"branch.io":                "Tracker",
	"appsflyer.com":            "Tracker",
	"adjust.com":               "Tracker",
	"kochava.com":              "Tracker",
	"singular.net":             "Tracker",
	"braze.com":                "Tracker",
	"heapanalytics.com":        "Tracker",
	"fullstory.com":            "Tracker",
	"mouseflow.com":            "Tracker",
	"luckyorange.com":          "Tracker",
	"crazyegg.com":             "Tracker",
	"kissmetrics.com":          "Tracker",
	"newrelic.com":             "Tracker",
	"nr-data.net":              "Tracker",
	"sentry-cdn.com":           "Tracker",
	"bugsnag.com":              "Tracker",
	"chartbeat.com":            "Tracker",
	"parsely.com":              "Tracker",
	"comscore.com":             "Tracker",
	// Telemetry
	"app-measurement.com":            "Telemetry",
	"analytics.tiktok.com":           "Telemetry",
	"telemetry.microsoft.com":        "Telemetry",
	"vortex.data.microsoft.com":      "Telemetry",
	"watson.telemetry.microsoft.com": "Telemetry",
	"settings-win.data.microsoft.com":"Telemetry",
	"dc.services.visualstudio.com":   "Telemetry",
	"telemetry.mozilla.org":          "Telemetry",
	"tracking.miui.com":              "Telemetry",
	"metrics.icloud.com":             "Telemetry",
	"diagnostics.office.com":         "Telemetry",
	"log-ingestion.tiktokv.com":      "Telemetry",
	"analytics.s3.amazonaws.com":     "Telemetry",
	"telemetry.nvidia.com":           "Telemetry",
	"metrics.apple.com":              "Telemetry",
	"reports.crashlytics.com":        "Telemetry",
	"firebase-settings.crashlytics.com": "Telemetry",
	"events.data.microsoft.com":      "Telemetry",
	// Malware / Cryptominer / Test
	"eicar.org":                    "Malware",
	"malware.testing.google.test":  "Malware",
	"coinhive.com":                 "Malware",
	"coin-hive.com":                "Malware",
	"cryptoloot.pro":               "Malware",
	"jsecoin.com":                  "Malware",
	"minero.cc":                    "Malware",
	"webminepool.com":              "Malware",
	"authedmine.com":               "Malware",
}

func NewBlocklist() *Blocklist {
	b := &Blocklist{
		builtIn:    make(map[string]string, len(defaultThreatDomains)),
		categories: DefaultCategories(),
		custom:     make(map[string]struct{}),
		allowlist:  make(map[string]struct{}),
	}
	for k, v := range defaultThreatDomains {
		b.builtIn[k] = v
	}
	b.enabled.Store(true)
	return b
}

func (b *Blocklist) SetEnabled(on bool) { b.enabled.Store(on) }
func (b *Blocklist) IsEnabled() bool    { return b.enabled.Load() }

// ResetHits clears the blocked hit counter and recent blocked ring buffer.
func (b *Blocklist) ResetHits() {
	if b == nil {
		return
	}
	b.hits.Store(0)
	b.mu.Lock()
	b.recentHead = 0
	b.recentLen = 0
	for i := range b.recentRing {
		b.recentRing[i] = BlockedEvent{}
	}
	b.mu.Unlock()
}

func (b *Blocklist) SetCategories(cats Categories) {
	b.mu.Lock()
	b.categories = cats
	b.mu.Unlock()
}

func (b *Blocklist) categoryAllowedLocked(cat string) bool {
	switch cat {
	case "Ad", "Tracker/Ad":
		return b.categories.Ads
	case "Tracker":
		return b.categories.Trackers
	case "Telemetry":
		return b.categories.Telemetry
	case "Malware", "Malware-Test":
		return b.categories.Malware
	default:
		return true
	}
}

func NormalizeHost(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	return s
}

func cleanDomainSet(domains []string) ([]string, map[string]struct{}) {
	cleaned := make([]string, 0, len(domains))
	set := make(map[string]struct{}, len(domains))
	for _, raw := range domains {
		norm := NormalizeHost(raw)
		if norm == "" || strings.ContainsAny(norm, " /\\") {
			continue
		}
		if _, ok := set[norm]; !ok {
			set[norm] = struct{}{}
			cleaned = append(cleaned, norm)
		}
	}
	return cleaned, set
}

func (b *Blocklist) SetCustomDomains(domains []string) {
	cleaned, set := cleanDomainSet(domains)
	b.mu.Lock()
	b.custom = set
	b.customOrdered = cleaned
	b.mu.Unlock()
}

func (b *Blocklist) SetAllowlistDomains(domains []string) {
	cleaned, set := cleanDomainSet(domains)
	b.mu.Lock()
	b.allowlist = set
	b.allowlistOrdered = cleaned
	b.mu.Unlock()
}

func (b *Blocklist) isAllowlistedLocked(host string) bool {
	cur := host
	for cur != "" {
		if _, ok := b.allowlist[cur]; ok {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
	}
	return false
}

func (b *Blocklist) matchLocked(host string) (string, bool) {
	if b.isAllowlistedLocked(host) {
		return "", false
	}
	cur := host
	for cur != "" {
		if _, ok := b.custom[cur]; ok {
			return "Custom", true
		}
		if cat, ok := b.builtIn[cur]; ok && b.categoryAllowedLocked(cat) {
			return cat, true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
	}
	return "", false
}

// CheckHost returns true if host matches built-in threat/tracker domains or custom blocklist when enabled.
func (b *Blocklist) CheckHost(rawHost string, source string) bool {
	if b == nil || !b.enabled.Load() {
		return false
	}
	host := NormalizeHost(rawHost)
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		b.mu.RLock()
		_, ipAllowed := b.allowlist[host]
		_, ipMatched := b.custom[host]
		b.mu.RUnlock()
		if !ipAllowed && ipMatched {
			b.recordHit(host, "Custom", source)
			return true
		}
		return false
	}

	b.mu.RLock()
	cat, matched := b.matchLocked(host)
	b.mu.RUnlock()
	if !matched {
		return false
	}

	b.recordHit(host, cat, source)
	return true
}

func (b *Blocklist) recordHit(host, category, source string) {
	b.hits.Add(1)
	evt := BlockedEvent{
		Domain:        host,
		Category:      category,
		Source:        source,
		TimestampUnix: time.Now().Unix(),
	}
	b.mu.Lock()
	b.recentRing[b.recentHead] = evt
	b.recentHead = (b.recentHead + 1) % maxRecentEvents
	if b.recentLen < maxRecentEvents {
		b.recentLen++
	}
	b.mu.Unlock()
}

func (b *Blocklist) Stats() Stats {
	if b == nil {
		return Stats{}
	}
	b.mu.RLock()
	customCopy := append([]string(nil), b.customOrdered...)
	allowCopy := append([]string(nil), b.allowlistOrdered...)
	builtInCount := len(b.builtIn)
	customCount := len(b.custom)
	allowCount := len(b.allowlist)
	cats := b.categories

	recentCopy := make([]BlockedEvent, b.recentLen)
	for i := 0; i < b.recentLen; i++ {
		idx := (b.recentHead - 1 - i + maxRecentEvents) % maxRecentEvents
		recentCopy[i] = b.recentRing[idx]
	}
	b.mu.RUnlock()

	return Stats{
		Enabled:          b.enabled.Load(),
		BuiltInRuleCount: builtInCount,
		CustomRuleCount:  customCount,
		AllowlistCount:   allowCount,
		BlockedHits:      b.hits.Load(),
		Categories:       cats,
		CustomDomains:    customCopy,
		AllowlistDomains: allowCopy,
		RecentBlocked:    recentCopy,
	}
}
