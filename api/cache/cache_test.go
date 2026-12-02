package cache

import (
	"testing"
	"time"

	"github.com/nspcc-dev/neofs-s3-gw/api/data"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	cidtest "github.com/nspcc-dev/neofs-sdk-go/container/id/test"
	oidtest "github.com/nspcc-dev/neofs-sdk-go/object/id/test"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestAccessBoxCacheType(t *testing.T) {
	logger, observedLog := getObservedLogger()
	cache := NewAccessBoxCache(DefaultAccessBoxConfig(logger))

	addr := oidtest.Address()
	key := LegacyAccessBoxCacheKey(addr)
	box := &accessbox.Box{}

	err := cache.Put(key, box)
	require.NoError(t, err)
	val := cache.Get(key)
	require.Equal(t, box, val)
	require.Equal(t, 0, observedLog.Len())

	err = cache.cache.Set(key, "tmp")
	require.NoError(t, err)
	assertInvalidCacheEntry(t, cache.Get(key), observedLog)
}

func TestAccessBoxCacheSourceAwareKeys(t *testing.T) {
	cache := NewAccessBoxCache(DefaultAccessBoxConfig(zap.NewNop()))

	legacyKey := LegacyAccessBoxCacheKey(oidtest.Address())
	contractKey := ContractAccessBoxCacheKey([]byte(legacyKey.value))
	legacyBox := &accessbox.Box{}
	contractBox := &accessbox.Box{Namespace: "contract"}

	require.NoError(t, cache.Put(legacyKey, legacyBox))
	require.NoError(t, cache.Put(contractKey, contractBox))
	require.Same(t, legacyBox, cache.Get(legacyKey))
	require.Same(t, contractBox, cache.Get(contractKey))
}

func TestAccessBoxCachePutUntilExpired(t *testing.T) {
	cache := NewAccessBoxCache(DefaultAccessBoxConfig(zap.NewNop()))
	key := ContractAccessBoxCacheKey([]byte("contract ID"))

	require.NoError(t, cache.PutUntil(key, &accessbox.Box{}, time.Now().Add(-time.Second)))
	require.Nil(t, cache.Get(key))
}

func TestAccessBoxCachePutUntilCapsConfiguredLifetime(t *testing.T) {
	cache := NewAccessBoxCache(&Config{
		Size:     DefaultAccessBoxCacheSize,
		Lifetime: 100 * time.Millisecond,
		Logger:   zap.NewNop(),
	})
	key := ContractAccessBoxCacheKey([]byte("contract ID"))

	require.NoError(t, cache.PutUntil(key, &accessbox.Box{}, time.Now().Add(time.Hour)))
	require.NotNil(t, cache.Get(key))
	require.Eventually(t, func() bool { return cache.Get(key) == nil }, time.Second, 20*time.Millisecond)
}

func TestAccessBoxCachePutUntilCapsAtContractExpiry(t *testing.T) {
	cache := NewAccessBoxCache(&Config{
		Size:     DefaultAccessBoxCacheSize,
		Lifetime: time.Hour,
		Logger:   zap.NewNop(),
	})
	key := ContractAccessBoxCacheKey([]byte("contract ID"))

	require.NoError(t, cache.PutUntil(key, &accessbox.Box{}, time.Now().Add(100*time.Millisecond)))
	require.NotNil(t, cache.Get(key))
	require.Eventually(t, func() bool { return cache.Get(key) == nil }, time.Second, 20*time.Millisecond)
}

func TestBucketsCacheType(t *testing.T) {
	logger, observedLog := getObservedLogger()
	cache := NewBucketCache(DefaultBucketConfig(logger))

	bktInfo := &data.BucketInfo{Name: "bucket"}
	var namespace string

	err := cache.Put(bktInfo)
	require.NoError(t, err)
	val := cache.Get(bktInfo.Name, namespace)
	require.Equal(t, bktInfo, val)
	require.Equal(t, 0, observedLog.Len())

	err = cache.cache.Set(bucketCacheKey(bktInfo.Name, namespace), "tmp")
	require.NoError(t, err)
	assertInvalidCacheEntry(t, cache.Get(bktInfo.Name, namespace), observedLog)
}

func TestObjectNamesCacheType(t *testing.T) {
	logger, observedLog := getObservedLogger()
	cfg := DefaultObjectsNameConfig(logger)
	cfg.Lifetime = time.Minute
	cache := NewObjectsNameCache(cfg)

	key := "name"
	info := &data.ComprehensiveObjectInfo{ID: oidtest.ID(), TagSet: map[string]string{"k": "v"}}

	err := cache.Put(key, info)
	require.NoError(t, err)
	val := cache.Get(key)
	require.Equal(t, info, val)
	require.Equal(t, 0, observedLog.Len())

	err = cache.cache.Set(key, "tmp")
	require.NoError(t, err)
	assertInvalidCacheEntry(t, cache.Get(key), observedLog)
}

func TestObjectNamesCacheDisabled(t *testing.T) {
	cache := NewObjectsNameCache(DefaultObjectsNameConfig(zap.NewNop()))
	require.False(t, cache.Enabled())

	require.NoError(t, cache.Put("name", &data.ComprehensiveObjectInfo{ID: oidtest.ID()}))
	require.Nil(t, cache.Get("name"))
	require.False(t, cache.Delete("name"))
}

func TestObjectCacheType(t *testing.T) {
	logger, observedLog := getObservedLogger()
	cache := New(DefaultObjectsConfig(logger))

	addr := oidtest.Address()

	extObjInfo := &data.ExtendedObjectInfo{
		ObjectInfo: &data.ObjectInfo{
			ID:  addr.Object(),
			CID: addr.Container(),
		},
		NodeVersion: &data.NodeVersion{
			FilePath:      "obj",
			IsUnversioned: true,
		},
		IsLatest: true,
	}

	err := cache.PutObject(extObjInfo)
	require.NoError(t, err)
	val := cache.GetObject(addr)
	require.Equal(t, extObjInfo, val)
	require.Equal(t, 0, observedLog.Len())

	err = cache.cache.Set(addr, "tmp")
	require.NoError(t, err)
	assertInvalidCacheEntry(t, cache.GetObject(addr), observedLog)
}

func TestObjectsListCacheType(t *testing.T) {
	logger, observedLog := getObservedLogger()
	cache := NewObjectsListCache(DefaultObjectsListConfig(logger))

	cnrID := cidtest.ID()
	key := ObjectsListKey{cid: cnrID, prefix: "obj"}
	versions := []*data.NodeVersion{{OID: oidtest.ID()}}

	err := cache.PutVersions(key, versions)
	require.NoError(t, err)
	val := cache.GetVersions(key)
	require.Equal(t, versions, val)
	require.Equal(t, 0, observedLog.Len())

	err = cache.cache.Set(key, "tmp")
	require.NoError(t, err)
	assertInvalidCacheEntry(t, cache.GetVersions(key), observedLog)

	err = cache.cache.Set("key", "tmp")
	require.NoError(t, err)
	cache.CleanCacheEntriesContainingObject(key.prefix, cnrID)
	require.Equal(t, 2, observedLog.Len())
	require.Equal(t, observedLog.All()[1].Message, "invalid cache key type")
}

func TestObjectInfoCacheType(t *testing.T) {
	logger, observedLog := getObservedLogger()
	cache := NewSystemCache(DefaultSystemConfig(logger))

	key := "key"
	objInfo := &data.ObjectInfo{Name: key}

	err := cache.PutObject(key, objInfo)
	require.NoError(t, err)
	val := cache.GetObject(key)
	require.Equal(t, objInfo, val)
	require.Equal(t, 0, observedLog.Len())

	err = cache.cache.Set(key, "tmp")
	require.NoError(t, err)
	assertInvalidCacheEntry(t, cache.GetObject(key), observedLog)
}

func assertInvalidCacheEntry(t *testing.T, val any, observedLog *observer.ObservedLogs) {
	require.Nil(t, val)
	require.Equal(t, 1, observedLog.Len())
	require.Equal(t, observedLog.All()[0].Message, "invalid cache entry type")
}

func getObservedLogger() (*zap.Logger, *observer.ObservedLogs) {
	loggerCore, observedLog := observer.New(zap.WarnLevel)
	return zap.New(loggerCore), observedLog
}
