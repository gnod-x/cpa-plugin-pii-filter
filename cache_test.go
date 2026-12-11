package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gnod-x/cpa-plugin-pii-filter/internal/filter"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func cacheTestKey(text string) redactionKey {
	return redactionKey{length: len(text), sum: sha256.Sum256([]byte(text))}
}

func assertCacheBounds(t *testing.T, c *redactionCache) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) > maxEntries || c.bytes > maxCachedBytes || c.bytes < 0 {
		t.Fatalf("cache exceeds limits: entries=%d bytes=%d", len(c.items), c.bytes)
	}
	if c.lru.Len() != len(c.items) {
		t.Fatalf("LRU and lookup disagree: %d != %d", c.lru.Len(), len(c.items))
	}
	storedBytes := 0
	for _, element := range c.items {
		storedBytes += len(element.Value.(redactionEntry).value.redacted)
	}
	if c.bytes != storedBytes {
		t.Fatalf("cached byte accounting = %d, actual = %d", c.bytes, storedBytes)
	}
}

func TestRedactionCacheEligibleTextScannedOnce(t *testing.T) {
	for _, size := range []int{minCacheTextBytes, minCacheTextBytes + 1, maxCacheTextBytes} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			c := newRedactionCache()
			text := strings.Repeat("x", size)
			want := cachedRedaction{hit: true, redacted: "[SECRET]"}
			calls := 0
			scan := func(input string) filter.Result {
				calls++
				if input != text {
					t.Fatal("scanner received different input")
				}
				return filter.Result{Hit: true, Redacted: want.redacted}
			}
			for range 2 {
				if got := c.redact(text, scan); got != want {
					t.Fatalf("cached output = %+v, want %+v", got, want)
				}
			}
			if calls != 1 {
				t.Fatalf("scanner called %d times, want 1", calls)
			}
			assertCacheBounds(t, c)
		})
	}
}

func TestRedactionCacheBypassesIneligibleText(t *testing.T) {
	for _, size := range []int{minCacheTextBytes - 1, maxCacheTextBytes + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			c := newRedactionCache()
			calls := 0
			scan := func(string) filter.Result {
				calls++
				return filter.Result{Hit: true, Redacted: "[SECRET]"}
			}
			for range 2 {
				if got := c.redact(strings.Repeat("x", size), scan); got != (cachedRedaction{hit: true, redacted: "[SECRET]"}) {
					t.Fatalf("bypassed output = %+v", got)
				}
			}
			if calls != 2 || len(c.items) != 0 || c.bytes != 0 {
				t.Fatalf("ineligible text cached: scans=%d entries=%d bytes=%d", calls, len(c.items), c.bytes)
			}
		})
	}
}

func TestRedactionCacheEntryLimitAndLRU(t *testing.T) {
	c := newRedactionCache()
	keys := make([]redactionKey, maxEntries+1)
	value := cachedRedaction{hit: true, redacted: strings.Repeat("x", minCacheTextBytes)}
	for i := range keys {
		keys[i] = cacheTestKey(fmt.Sprintf("synthetic entry %d", i))
		if i == maxEntries {
			if got, ok := c.get(keys[0]); !ok || got != value {
				t.Fatal("oldest entry missing before refresh")
			}
		}
		c.put(keys[i], value)
		assertCacheBounds(t, c)
	}
	if len(c.items) != maxEntries || c.bytes != maxEntries*len(value.redacted) {
		t.Fatalf("unexpected cache size: entries=%d bytes=%d", len(c.items), c.bytes)
	}
	if _, ok := c.get(keys[1]); ok {
		t.Fatal("least recently used entry survived the entry limit")
	}
	for _, key := range []redactionKey{keys[0], keys[maxEntries]} {
		if _, ok := c.get(key); !ok {
			t.Fatal("recently used entry was evicted")
		}
	}
}

func TestRedactionCacheByteLimitAndLRU(t *testing.T) {
	c := newRedactionCache()
	value := cachedRedaction{hit: true, redacted: strings.Repeat("x", maxCacheTextBytes)}
	capacity := maxCachedBytes / len(value.redacted)
	keys := make([]redactionKey, capacity+1)
	for i := range keys {
		keys[i] = cacheTestKey(fmt.Sprintf("synthetic large entry %d", i))
		if i == capacity {
			if _, ok := c.get(keys[0]); !ok {
				t.Fatal("oldest entry missing before refresh")
			}
		}
		c.put(keys[i], value)
		assertCacheBounds(t, c)
	}
	if len(c.items) != capacity || len(c.items) >= maxEntries || c.bytes != maxCachedBytes {
		t.Fatalf("byte limit did not evict independently: entries=%d bytes=%d", len(c.items), c.bytes)
	}
	if _, ok := c.get(keys[1]); ok {
		t.Fatal("least recently used entry survived the byte limit")
	}
	for _, key := range []redactionKey{keys[0], keys[capacity]} {
		if _, ok := c.get(key); !ok {
			t.Fatal("recently used entry was evicted")
		}
	}
	oversized := cacheTestKey("synthetic oversized result")
	c.put(oversized, cachedRedaction{hit: true, redacted: strings.Repeat("x", maxCachedBytes+1)})
	if _, ok := c.get(oversized); ok {
		t.Fatal("oversized result was cached")
	}
	if c.bytes != maxCachedBytes || len(c.items) != capacity {
		t.Fatal("rejected oversized result evicted useful entries")
	}
	assertCacheBounds(t, c)
}

func TestRedactionCacheCleanResultsUseNoTextBytes(t *testing.T) {
	for _, hit := range []bool{false, true} {
		t.Run(fmt.Sprintf("unchanged_hit_%t", hit), func(t *testing.T) {
			c := newRedactionCache()
			text := strings.Repeat("clean fixture ", minCacheTextBytes/len("clean fixture ")+1)
			calls := 0
			scan := func(input string) filter.Result {
				calls++
				return filter.Result{Hit: hit, Redacted: input}
			}
			for range 2 {
				if got := c.redact(text, scan); got != (cachedRedaction{}) {
					t.Fatalf("clean result retains text: %+v", got)
				}
			}
			if calls != 1 || c.bytes != 0 || len(c.items) != 1 {
				t.Fatalf("clean cache: scans=%d bytes=%d entries=%d", calls, c.bytes, len(c.items))
			}
			key := cacheTestKey(text)
			c.put(key, cachedRedaction{hit: true, redacted: "[SECRET]"})
			c.put(key, cachedRedaction{hit: false, redacted: text})
			if got, ok := c.get(key); !ok || got != (cachedRedaction{}) || c.bytes != 0 {
				t.Fatal("replacing a hit with a clean result retained text bytes")
			}
			assertCacheBounds(t, c)
		})
	}
}

func TestRedactionCacheConcurrentAccess(t *testing.T) {
	c := newRedactionCache()
	var calls atomic.Int64
	scan := func(input string) filter.Result {
		calls.Add(1)
		return filter.Result{Hit: true, Redacted: "[SECRET] " + input[len(input)-3:]}
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for worker := range 16 {
		wg.Go(func() {
			<-start
			for i := range 128 {
				text := strings.Repeat("fixture ", minCacheTextBytes/8+1) + fmt.Sprintf("%03d", (worker*17+i)%(maxEntries*2))
				got := c.redact(text, scan)
				if !got.hit || got.redacted != "[SECRET] "+text[len(text)-3:] {
					t.Error("concurrent lookup returned a different entry")
				}
				assertCacheBounds(t, c)
			}
		})
	}
	close(start)
	wg.Wait()
	if calls.Load() == 0 {
		t.Fatal("concurrent test never ran the scanner")
	}
	assertCacheBounds(t, c)
}

func TestPrivacyFilterLargeTextTwoStages(t *testing.T) {
	plugin, err := buildPlugin(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	p := plugin.Capabilities.RequestInterceptor.(*privacyFilterPlugin)
	p.bodyEdits = true
	text := strings.Repeat("fixture padding ", minCacheTextBytes/len("fixture padding ")+1) + "password: synthetic-test-pass"
	body, err := json.Marshal(map[string]any{"input": text})
	if err != nil {
		t.Fatal(err)
	}
	req := pluginapi.RequestInterceptRequest{Model: "synthetic", SourceFormat: "openai-response", Body: body}
	before, err := p.InterceptRequestBeforeAuth(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.BodyEdits) != 1 || before.Body != nil {
		t.Fatalf("before-auth: edits=%d body=%t", len(before.BodyEdits), before.Body != nil)
	}
	clean, err := applyBodyEdits(body, before.BodyEdits)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(clean), "synthetic-test-pass") || !strings.Contains(string(clean), "[SECRET]") {
		t.Fatal("before-auth did not redact the synthetic password")
	}
	warm, err := p.InterceptRequestBeforeAuth(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	warmClean, err := applyBodyEdits(body, warm.BodyEdits)
	if err != nil || string(warmClean) != string(clean) || len(warm.BodyEdits) != 1 || warm.Body != nil {
		t.Fatal("warm before-auth result differs from cold result")
	}
	req.Body = clean
	for range 2 {
		after, err := p.InterceptRequestAfterAuth(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if len(after.BodyEdits) != 0 || after.Body != nil {
			t.Fatalf("after-auth repeated redaction: edits=%d body=%t", len(after.BodyEdits), after.Body != nil)
		}
	}
	if len(p.cache.items) != 2 {
		t.Fatalf("want separate original and clean cache entries, got %d", len(p.cache.items))
	}
	assertCacheBounds(t, p.cache)
}
