package carrier

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type QuotaState struct {
	Endpoints map[string]EndpointQuota `json:"endpoints"`
}

type EndpointQuota struct {
	Count                int       `json:"count"`
	Date                 string    `json:"date"` // Format: 2006-01-02
	DisabledReason       string    `json:"disabled_reason,omitempty"`
	QuotaBlacklistedTill time.Time `json:"quota_blacklisted_till,omitempty"`
	BlacklistedTill      time.Time `json:"blacklisted_till,omitempty"`
	StatsOK              uint64    `json:"stats_ok"`
	StatsFail            uint64    `json:"stats_fail"`
}

type quotaManager struct {
	mu       sync.Mutex
	state    QuotaState
	filePath string
}

func newQuotaManager(path string) *quotaManager {
	qm := &quotaManager{
		filePath: path,
		state: QuotaState{
			Endpoints: make(map[string]EndpointQuota),
		},
	}
	qm.load()
	return qm
}

func (qm *quotaManager) load() {
	if qm.filePath == "" {
		return
	}
	f, err := os.Open(qm.filePath)
	if err != nil {
		return
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return
	}
	var state QuotaState
	if err := json.Unmarshal(b, &state); err == nil {
		if state.Endpoints == nil {
			state.Endpoints = make(map[string]EndpointQuota)
		}
		
		// Clean up old dates on load (resets everything on a new day for quotas)
		now := time.Now().UTC()
		currentDate := now.Format("2006-01-02")
		for url, ep := range state.Endpoints {
			if ep.Date != currentDate {
				// Keep only the URL, resetting all counts and blacklists because it's a new day
				state.Endpoints[url] = EndpointQuota{
					Count: 0,
					Date:  currentDate,
				}
			}
		}
		
		qm.state = state
	}
}

func (qm *quotaManager) save() {
	if qm.filePath == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(qm.filePath), 0755); err != nil {
		return
	}
	b, err := json.MarshalIndent(qm.state, "", "  ")
	if err != nil {
		return
	}
	// Atomic write
	tmp := qm.filePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err == nil {
		_ = os.Rename(tmp, qm.filePath)
	}
}

func (qm *quotaManager) incrementAndCheck(url string, limit, warnThreshold int) (reachedLimit bool, showWarn bool, currentCount int) {
	qm.mu.Lock()
	defer qm.mu.Unlock()

	now := time.Now().UTC()
	currentDate := now.Format("2006-01-02")

	ep, ok := qm.state.Endpoints[url]
	if !ok || ep.Date != currentDate {
		ep = EndpointQuota{
			Count: 0,
			Date:  currentDate,
		}
	}

	ep.Count++
	qm.state.Endpoints[url] = ep

	if ep.Count%100 == 0 || ep.Count == warnThreshold || ep.Count == limit {
		qm.save()
	}

	showWarn = ep.Count == warnThreshold
	reachedLimit = ep.Count >= limit
	currentCount = ep.Count
	return
}

func (qm *quotaManager) getStatus(url string) (int, string) {
	qm.mu.Lock()
	defer qm.mu.Unlock()
	currentDate := time.Now().UTC().Format("2006-01-02")
	ep, ok := qm.state.Endpoints[url]
	if !ok || ep.Date != currentDate {
		return 0, currentDate
	}
	return ep.Count, currentDate
}

// LoadState populates a relayEndpoint from the cached state.
func (qm *quotaManager) LoadState(url string, ep *relayEndpoint) {
	qm.mu.Lock()
	defer qm.mu.Unlock()
	
	now := time.Now().UTC()
	currentDate := now.Format("2006-01-02")
	
	state, ok := qm.state.Endpoints[url]
	if !ok {
		return
	}
	
	if state.Date != currentDate {
		// New day, state is cleared on load
		state = EndpointQuota{
			Count: 0,
			Date:  currentDate,
		}
		qm.state.Endpoints[url] = state
		qm.save()
		return
	}
	
	ep.disabledReason = state.DisabledReason
	ep.quotaBlacklistedTill = state.QuotaBlacklistedTill
	ep.blacklistedTill = state.BlacklistedTill
	ep.statsOK = state.StatsOK
	ep.statsFail = state.StatsFail
}

// UpdateState saves the current state of an endpoint to the cache.
func (qm *quotaManager) UpdateState(url string, disabledReason string, quotaBlacklistedTill, blacklistedTill time.Time, statsOK, statsFail uint64) {
	qm.mu.Lock()
	defer qm.mu.Unlock()
	
	now := time.Now().UTC()
	currentDate := now.Format("2006-01-02")
	
	state, ok := qm.state.Endpoints[url]
	if !ok || state.Date != currentDate {
		state = EndpointQuota{
			Count: 0,
			Date:  currentDate,
		}
	}
	
	state.DisabledReason = disabledReason
	state.QuotaBlacklistedTill = quotaBlacklistedTill
	state.BlacklistedTill = blacklistedTill
	state.StatsOK = statsOK
	state.StatsFail = statsFail
	
	qm.state.Endpoints[url] = state
	qm.save()
}
