package exit

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// dnsCache 是一个带并发去重的 DNS 结果缓存。
//
//   - 命中且未过期：直接返回。
//   - 已过期但仍在 stale 窗口内：先返回旧结果，同时在后台刷新，避免连接被解析卡住。
//   - 同一域名的并发查询只发一次。
//
// net.Resolver 不暴露记录的 TTL，所以统一用固定的缓存时长。
type dnsCache struct {
	ttl    time.Duration
	negTTL time.Duration
	stale  time.Duration
	max    int

	mu sync.Mutex
	m  map[string]*dnsEntry
}

type dnsEntry struct {
	addrs      []netip.Addr
	err        error
	exp        time.Time
	done       chan struct{} // 非 nil 表示首次查询进行中
	refreshing bool
}

func newDNSCache(ttl time.Duration) *dnsCache {
	return &dnsCache{
		ttl:    ttl,
		negTTL: 5 * time.Second,
		stale:  10 * time.Minute,
		max:    100000,
		m:      make(map[string]*dnsEntry),
	}
}

type lookupFunc func(ctx context.Context) ([]netip.Addr, error)

func (c *dnsCache) lookup(ctx context.Context, host string, fn lookupFunc) ([]netip.Addr, error) {
	now := time.Now()
	c.mu.Lock()
	e := c.m[host]
	if e != nil && e.done == nil {
		if now.Before(e.exp) {
			addrs, err := e.addrs, e.err
			c.mu.Unlock()
			return addrs, err
		}
		if e.err == nil && now.Before(e.exp.Add(c.stale)) {
			if !e.refreshing {
				e.refreshing = true
				go c.refresh(host, fn)
			}
			addrs := e.addrs
			c.mu.Unlock()
			return addrs, nil
		}
		e = nil // 过期太久，重新查询
	}
	if e == nil {
		if len(c.m) >= c.max {
			c.evictLocked(now)
		}
		e = &dnsEntry{done: make(chan struct{})}
		c.m[host] = e
		c.mu.Unlock()
		// 查询用独立的上下文：发起者断开不应让其他等待者一起失败。
		addrs, err := fn(context.WithoutCancel(ctx))
		c.mu.Lock()
		e.addrs, e.err = addrs, err
		if err != nil {
			e.exp = time.Now().Add(c.negTTL)
		} else {
			e.exp = time.Now().Add(c.ttl)
		}
		close(e.done)
		e.done = nil
		c.mu.Unlock()
		return addrs, err
	}
	done := e.done
	c.mu.Unlock()
	select {
	case <-done:
		c.mu.Lock()
		addrs, err := e.addrs, e.err
		c.mu.Unlock()
		return addrs, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *dnsCache) refresh(host string, fn lookupFunc) {
	addrs, err := fn(context.Background())
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[host]
	if e == nil || e.done != nil {
		return
	}
	e.refreshing = false
	if err == nil {
		e.addrs, e.exp = addrs, time.Now().Add(c.ttl)
	}
	// 刷新失败时保留旧结果，等 stale 窗口结束后再作为失败处理。
}

// evictLocked 在缓存满时清理：先删过期项，仍然过满就随机删掉一部分。
func (c *dnsCache) evictLocked(now time.Time) {
	for k, e := range c.m {
		if e.done == nil && now.After(e.exp.Add(c.stale)) {
			delete(c.m, k)
		}
	}
	if len(c.m) < c.max {
		return
	}
	n := c.max / 10
	for k, e := range c.m {
		if n == 0 {
			break
		}
		if e.done == nil {
			delete(c.m, k)
			n--
		}
	}
}
