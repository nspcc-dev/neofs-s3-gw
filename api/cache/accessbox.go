package cache

import (
	"fmt"
	"time"

	"github.com/bluele/gcache"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	"go.uber.org/zap"
)

type (
	// AccessBoxCache stores an access box by its storage-specific key.
	AccessBoxCache struct {
		logger   *zap.Logger
		cache    gcache.Cache
		lifetime time.Duration
	}

	accessBoxSource uint8

	// AccessBoxCacheKey identifies an access box without allowing the legacy
	// object-address and Access Box contract ID namespaces to overlap.
	AccessBoxCacheKey struct {
		source accessBoxSource
		value  string
	}

	// Config stores expiration params for cache.
	Config struct {
		Size     int
		Lifetime time.Duration
		Logger   *zap.Logger
	}
)

const (
	// DefaultAccessBoxCacheSize is a default maximum number of entries in cache.
	DefaultAccessBoxCacheSize = 100
	// DefaultAccessBoxCacheLifetime is a default lifetime of entries in cache.
	DefaultAccessBoxCacheLifetime = 10 * time.Minute

	accessBoxSourceLegacy accessBoxSource = iota
	accessBoxSourceContract
)

// LegacyAccessBoxCacheKey returns the cache key for an access box stored as a
// NeoFS object.
func LegacyAccessBoxCacheKey(address oid.Address) AccessBoxCacheKey {
	return AccessBoxCacheKey{source: accessBoxSourceLegacy, value: address.String()}
}

// ContractAccessBoxCacheKey returns the cache key for an access box stored in
// the Access Box contract. The ID is copied so that later changes to id do not
// change the key.
func ContractAccessBoxCacheKey(id []byte) AccessBoxCacheKey {
	return AccessBoxCacheKey{source: accessBoxSourceContract, value: string(id)}
}

// DefaultAccessBoxConfig returns new default cache expiration values.
func DefaultAccessBoxConfig(logger *zap.Logger) *Config {
	return &Config{
		Size:     DefaultAccessBoxCacheSize,
		Lifetime: DefaultAccessBoxCacheLifetime,
		Logger:   logger,
	}
}

// NewAccessBoxCache creates an object of BucketCache.
func NewAccessBoxCache(config *Config) *AccessBoxCache {
	gc := gcache.New(config.Size).LRU().Expiration(config.Lifetime).Build()

	return &AccessBoxCache{cache: gc, logger: config.Logger, lifetime: config.Lifetime}
}

// Get returns a cached object.
func (o *AccessBoxCache) Get(key AccessBoxCacheKey) *accessbox.Box {
	entry, err := o.cache.Get(key)
	if err != nil {
		return nil
	}

	result, ok := entry.(*accessbox.Box)
	if !ok {
		o.logger.Warn("invalid cache entry type", zap.String("actual", fmt.Sprintf("%T", entry)),
			zap.String("expected", fmt.Sprintf("%T", result)))
		return nil
	}

	return result
}

// Put stores an object to cache.
func (o *AccessBoxCache) Put(key AccessBoxCacheKey, box *accessbox.Box) error {
	return o.cache.Set(key, box)
}

// PutUntil stores an object in cache no later than until. It is useful for
// entries whose source has a fixed expiry, such as Access Box contract records.
// An already expired entry is deliberately not cached.
func (o *AccessBoxCache) PutUntil(key AccessBoxCacheKey, box *accessbox.Box, until time.Time) error {
	lifetime := min(time.Until(until), o.lifetime)
	if lifetime <= 0 {
		return nil
	}

	return o.cache.SetWithExpire(key, box, lifetime)
}
