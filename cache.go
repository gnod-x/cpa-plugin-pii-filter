package main

import (
	"container/list"
	"crypto/sha256"
	"strings"
	"sync"

	"github.com/gnod-x/cpa-plugin-pii-filter/internal/filter"
)

const (
	minCacheTextBytes = 4096
	maxCacheTextBytes = 1048576
	maxEntries        = 64
	maxCachedBytes    = 4 * 1024 * 1024
)

type redactionKey struct {
	length int
	sum    [32]byte
	diff   bool // The same bytes can have different meanings in a patch and plain text.
}

// Neither the key nor a clean result retains the unredacted input text.
type cachedRedaction struct {
	hit      bool
	redacted string
}

type redactionEntry struct {
	key   redactionKey
	value cachedRedaction
}

type redactionCache struct {
	mu    sync.Mutex
	lru   list.List
	items map[redactionKey]*list.Element
	bytes int
}

func newRedactionCache() *redactionCache {
	return &redactionCache{items: make(map[redactionKey]*list.Element)}
}

func (c *redactionCache) get(key redactionKey) (cachedRedaction, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.items[key]
	if !ok {
		return cachedRedaction{}, false
	}
	c.lru.MoveToFront(element)
	return element.Value.(redactionEntry).value, true
}

func (c *redactionCache) put(key redactionKey, value cachedRedaction) {
	if !value.hit {
		value.redacted = ""
	} else {
		// Own cached output even when a detector returned a substring.
		value.redacted = strings.Clone(value.redacted)
	}
	if len(value.redacted) > maxCachedBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.items[key]; ok {
		c.bytes -= len(element.Value.(redactionEntry).value.redacted)
		c.lru.Remove(element)
		delete(c.items, key)
	}
	element := c.lru.PushFront(redactionEntry{key: key, value: value})
	c.items[key] = element
	c.bytes += len(value.redacted)
	for len(c.items) > maxEntries || c.bytes > maxCachedBytes {
		oldest := c.lru.Back()
		entry := oldest.Value.(redactionEntry)
		delete(c.items, entry.key)
		c.bytes -= len(entry.value.redacted)
		c.lru.Remove(oldest)
	}
}

func (c *redactionCache) redact(text string, scan func(string) filter.Result) cachedRedaction {
	return c.redactField(text, false, scan)
}

func (c *redactionCache) redactField(text string, diff bool, scan func(string) filter.Result) cachedRedaction {
	eligible := c != nil && len(text) >= minCacheTextBytes && len(text) <= maxCacheTextBytes
	var key redactionKey
	if eligible {
		key = redactionKey{length: len(text), sum: sha256.Sum256([]byte(text)), diff: diff}
		if result, ok := c.get(key); ok {
			return result
		}
	}
	result := scan(text)
	value := cachedRedaction{hit: result.Hit && result.Redacted != text}
	if value.hit {
		value.redacted = result.Redacted
	}
	if eligible {
		c.put(key, value)
	}
	return value
}
