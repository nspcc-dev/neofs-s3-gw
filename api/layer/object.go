package layer

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/minio/sio"
	"github.com/nspcc-dev/neofs-s3-gw/api"
	"github.com/nspcc-dev/neofs-s3-gw/api/cache"
	"github.com/nspcc-dev/neofs-s3-gw/api/data"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3errors"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3headers"
	"github.com/nspcc-dev/neofs-sdk-go/client"
	apistatus "github.com/nspcc-dev/neofs-sdk-go/client/status"
	"github.com/nspcc-dev/neofs-sdk-go/container"
	"github.com/nspcc-dev/neofs-sdk-go/object"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	"github.com/nspcc-dev/neofs-sdk-go/version"
	"go.uber.org/zap"
)

type (
	getParams struct {
		// payload range
		rng PayloadRange

		oid     oid.ID
		bktInfo *data.BucketInfo
	}

	// ListObjectsParamsCommon contains common parameters for ListObjectsV1 and ListObjectsV2.
	ListObjectsParamsCommon struct {
		BktInfo   *data.BucketInfo
		Delimiter string
		Encode    string
		MaxKeys   int
		Prefix    string
	}

	// ListObjectsParamsV1 contains params for ListObjectsV1.
	ListObjectsParamsV1 struct {
		ListObjectsParamsCommon
		Marker string
	}

	// ListObjectsParamsV2 contains params for ListObjectsV2.
	ListObjectsParamsV2 struct {
		ListObjectsParamsCommon
		ContinuationToken string
		StartAfter        string
		FetchOwner        bool
	}

	allObjectParams struct {
		Bucket            *data.BucketInfo
		Delimiter         string
		Prefix            string
		MaxKeys           int
		Marker            string
		ContinuationToken string
	}

	prefixSearchResult struct {
		ID                oid.ID
		FilePath          string
		CreationTimestamp int64
		IsDeleteMarker    bool
		DecryptedSize     int64
		PayloadSize       int64
		PayloadChecksum   string
	}

	versioningContainerIDSearchResult struct {
		ID                oid.ID
		FilePath          string
		CreationTimestamp int64
		IsDeleteMarker    bool
	}

	allVersionsSearchResult struct {
		ID                oid.ID
		FilePath          string
		CreationTimestamp int64
		PayloadSize       int64
		IsDeleteMarker    bool
		IsVersioned       bool
	}

	// PartSearchResult contains some part metadata.
	PartSearchResult struct {
		ID                oid.ID
		CreationTimestamp int64
		Checksum          string
		PartNumber        int64
	}

	// LinkingObjectSearchResult contains search result for multiparted linking object.
	LinkingObjectSearchResult struct {
		ID              oid.ID
		MultipartUpload string
	}

	multipartHeadObjectParams struct {
		PutObject         PutObjectParams
		PayloadHash       hash.Hash
		PayloadLength     uint64
		VersioningEnabled bool
		SplitFirstID      oid.ID
		SplitPreviousID   oid.ID
		DecryptedSize     *int64
	}
)

func (a prefixSearchResult) isNewerThan(b prefixSearchResult) bool {
	return a.CreationTimestamp > b.CreationTimestamp
}

// objectHead returns all object's headers.
func (n *layer) objectHead(ctx context.Context, bktInfo *data.BucketInfo, idObj oid.ID) (*object.Object, error) {
	prm := PrmObjectRead{
		Container:  bktInfo.CID,
		Object:     idObj,
		WithHeader: true,
	}

	n.prepareAuthParameters(ctx, &prm.PrmAuth, bktInfo.Owner)

	res, err := n.neoFS.ReadObject(ctx, prm)
	if err != nil {
		return nil, err
	}

	return res.Head, nil
}

// initializes payload reader of the NeoFS object.
// Zero range corresponds to full payload.
func (n *layer) initObjectPayloadReader(ctx context.Context, p getParams) (PayloadReadCloser, error) {
	prm := PrmObjectRead{
		Container:    p.bktInfo.CID,
		Object:       p.oid,
		WithPayload:  true,
		PayloadRange: p.rng,
	}

	n.prepareAuthParameters(ctx, &prm.PrmAuth, p.bktInfo.Owner)

	res, err := n.neoFS.ReadObject(ctx, prm)
	if err != nil {
		return nil, err
	}

	return res.Payload, nil
}

// initializes payload reader of the NeoFS object.
// Zero range corresponds to full payload.
func (n *layer) initObjectReader(ctx context.Context, p getParams) (*object.Object, PayloadReadCloser, error) {
	prm := PrmObjectRead{
		Container:    p.bktInfo.CID,
		Object:       p.oid,
		WithHeader:   true,
		WithPayload:  true,
		PayloadRange: p.rng,
	}

	n.prepareAuthParameters(ctx, &prm.PrmAuth, p.bktInfo.Owner)

	res, err := n.neoFS.ReadObject(ctx, prm)
	if err != nil {
		return nil, nil, err
	}

	return res.Head, res.Payload, nil
}

// objectGet returns an object with payload in the object.
func (n *layer) objectGet(ctx context.Context, bktInfo *data.BucketInfo, objID oid.ID) (*object.Object, error) {
	prm := PrmObjectRead{
		Container:   bktInfo.CID,
		Object:      objID,
		WithHeader:  true,
		WithPayload: true,
	}

	n.prepareAuthParameters(ctx, &prm.PrmAuth, bktInfo.Owner)

	res, err := n.neoFS.ReadObject(ctx, prm)
	if err != nil {
		return nil, err
	}

	defer res.Payload.Close()

	payload, err := io.ReadAll(res.Payload)
	if err != nil {
		return nil, fmt.Errorf("read full object payload: %w", err)
	}

	res.Head.SetPayload(payload)
	return res.Head, nil
}

// MimeByFilePath detect mime type by file path extension.
func MimeByFilePath(path string) string {
	ext := filepath.Ext(path)
	if len(ext) == 0 {
		return ""
	}
	return mime.TypeByExtension(ext)
}

func encryptionReader(r io.Reader, size uint64, key []byte) (io.Reader, uint64, error) {
	encSize, err := sio.EncryptedSize(size)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to compute enc size: %w", err)
	}

	r, err = sio.EncryptReader(r, sio.Config{MinVersion: sio.Version20, MaxVersion: sio.Version20, Key: key, CipherSuites: []byte{sio.AES_GCM}})
	if err != nil {
		return nil, 0, fmt.Errorf("couldn't create encrypter: %w", err)
	}

	return r, encSize, nil
}

// PutObject stores object into NeoFS, took payload from io.Reader.
//
// Returns [ErrMetaEmptyParameterValue] error if any attribute parameter is empty.
func (n *layer) PutObject(ctx context.Context, p *PutObjectParams) (*data.ExtendedObjectInfo, error) {
	owner := n.Owner(ctx)

	var err error

	newVersion := &data.NodeVersion{
		FilePath:      p.Object,
		IsUnversioned: !p.BktInfo.Settings.VersioningEnabled(),
	}

	r := p.Reader
	var encMeta data.EncryptionMeta
	if p.Encryption.Enabled() {
		encMeta, err = newEncryptionMeta(p.Encryption, p.Size)
		if err != nil {
			return nil, fmt.Errorf("build encryption meta: %w", err)
		}

		var encSize uint64
		if r, encSize, err = encryptionReader(p.Reader, uint64(p.Size), p.Encryption.Key()); err != nil {
			return nil, fmt.Errorf("create encrypter: %w", err)
		}
		p.Size = int64(encSize)
	}

	// This search is pinned to the container revision and stays ahead of anything
	// that reads r. It is the only point where an outdated view of the container can
	// be noticed while the payload is still untouched and the request replayable.
	oldVersions, oldVersionsErr := n.searchAllVersionsInNeoFS(ctx, p.BktInfo, p.Object, true, true)
	if oldVersionsErr != nil && !errors.Is(oldVersionsErr, ErrNodeNotFound) {
		n.log.Warn("search old object versions failed",
			zap.String("object", p.Object),
			zap.String("bucket", p.BktInfo.Name),
			zap.Stringer("cid", p.BktInfo.CID),
			zap.Error(oldVersionsErr))

		if errors.Is(oldVersionsErr, apistatus.ErrContainerRevisionMismatch) {
			return nil, fmt.Errorf("%w: %w", ErrStaleBucketInfo, oldVersionsErr)
		}

		return nil, fmt.Errorf("search all versions in neofs: %w", oldVersionsErr)
	}

	if r != nil {
		if len(p.Header[api.ContentType]) == 0 {
			if contentType := MimeByFilePath(p.Object); len(contentType) == 0 {
				d := newDetector(r)
				if contentType, err := d.Detect(); err == nil {
					p.Header[api.ContentType] = contentType
				}
				r = d.MultiReader()
			} else {
				p.Header[api.ContentType] = contentType
			}
		}
	}

	for _, v := range p.Header {
		if v == "" {
			return nil, ErrMetaEmptyParameterValue
		}
	}

	for k, v := range p.Tags {
		p.Header[s3headers.NeoFSSystemMetadataTagPrefix+k] = s3headers.EncodeTagValue(v)
	}

	prm := PrmObjectCreate{
		Container:         p.BktInfo.CID,
		Creator:           owner,
		PayloadSize:       uint64(p.Size),
		Filepath:          p.Object,
		Payload:           r,
		CreationTime:      TimeNow(ctx),
		Attributes:        p.Header,
		ContainerRevision: p.BktInfo.Revision,
	}

	if p.BktInfo.Settings.VersioningEnabled() {
		prm.Attributes[s3headers.AttributeVersioningState] = data.VersioningEnabled
		oldVersions = nil
	}

	if p.Encryption.Enabled() {
		prm.Attributes[s3headers.AttributeEncryptionMeta] = packEncryptionMeta(encMeta)
	}

	var (
		id   oid.ID
		hash []byte
	)

	if hasChecksumTrailer(p.Trailer) && prm.Payload != nil {
		id, hash, err = n.objectPutWithTrailer(ctx, prm, p.BktInfo, p.Trailer)
	} else {
		id, hash, err = n.objectPutAndHash(ctx, prm, p.BktInfo)
	}
	if err != nil {
		return nil, err
	}

	var wg sync.WaitGroup

	if len(oldVersions) > 0 {
		wg.Go(func() {
			for _, ver := range oldVersions {
				// skip new added object.
				if ver.ID == id {
					continue
				}

				if err = n.objectDelete(ctx, p.BktInfo, ver.ID); err != nil {
					// only log.
					n.log.Warn(
						"failed to delete old object",
						zap.String("object", p.Object),
						zap.String("bucket", p.BktInfo.Name),
						zap.Stringer("cid", p.BktInfo.CID),
						zap.Stringer("oid", ver.ID),
						zap.Error(err),
					)
				}
			}
		})
	}

	reqInfo := api.GetReqInfo(ctx)
	n.log.Debug("put object",
		zap.String("reqId", reqInfo.RequestID),
		zap.String("bucket", p.BktInfo.Name), zap.Stringer("cid", p.BktInfo.CID),
		zap.String("object", p.Object), zap.Stringer("oid", id), zap.Int64("size", p.Size))

	newVersion.OID = id
	newVersion.ETag = hex.EncodeToString(hash)

	if p.Lock != nil && p.Lock.Retention != nil {
		putLockInfoPrms := &PutLockInfoParams{
			ObjVersion: &ObjectVersion{
				BktInfo:    p.BktInfo,
				ObjectName: p.Object,
			},
			NewLock: p.Lock,
		}

		if p.BktInfo.Settings.VersioningEnabled() {
			putLockInfoPrms.ObjVersion.VersionID = id.String()
		}

		if err = n.PutLockInfo(ctx, putLockInfoPrms); err != nil {
			return nil, err
		}
	}

	n.cache.DeleteObjectName(p.BktInfo.CID, p.Object)

	objInfo := &data.ObjectInfo{
		ID:  id,
		CID: p.BktInfo.CID,

		Owner:       owner,
		Bucket:      p.BktInfo.Name,
		Name:        p.Object,
		Size:        p.Size,
		Created:     prm.CreationTime,
		Headers:     p.Header,
		ContentType: p.Header[api.ContentType],
		HashSum:     newVersion.ETag,
	}

	extendedObjInfo := &data.ExtendedObjectInfo{
		ObjectInfo:  objInfo,
		NodeVersion: newVersion,
	}

	n.cache.PutObject(owner, extendedObjInfo)

	wg.Wait()

	return extendedObjInfo, nil
}

func (n *layer) prepareMultipartHeadObject(ctx context.Context, prm multipartHeadObjectParams) (*object.Object, error) {
	var (
		err   error
		p     = prm.PutObject
		owner = n.Owner(ctx)
	)

	if p.Encryption.Enabled() {
		var (
			encMeta data.EncryptionMeta
			decSize = p.Size
		)

		if prm.DecryptedSize != nil {
			decSize = *prm.DecryptedSize
		}

		encMeta, err = newEncryptionMeta(p.Encryption, decSize)
		if err != nil {
			return nil, fmt.Errorf("build encryption meta: %w", err)
		}

		p.Header[s3headers.AttributeEncryptionMeta] = packEncryptionMeta(encMeta)

		var encSize uint64
		if _, encSize, err = encryptionReader(p.Reader, uint64(decSize), p.Encryption.Key()); err != nil {
			return nil, fmt.Errorf("create encrypter: %w", err)
		}
		p.Size = int64(encSize)
	}

	var headerObject object.Object
	headerObject.SetContainerID(p.BktInfo.CID)
	headerObject.SetType(object.TypeRegular)
	headerObject.SetOwner(owner)

	currentVersion := version.Current()
	headerObject.SetVersion(&currentVersion)

	attributes := make([]object.Attribute, 0, len(p.Header))
	for k, v := range p.Header {
		if v == "" {
			return nil, ErrMetaEmptyParameterValue
		}

		attributes = append(attributes, object.NewAttribute(k, v))
	}

	creationTime := TimeNow(ctx)
	if creationTime.IsZero() {
		creationTime = time.Now()
	}
	attributes = append(attributes, object.NewAttribute(object.AttributeTimestamp, strconv.FormatInt(creationTime.Unix(), 10)))

	// The header is not created via CreateObject, so it needs its own nonce.
	nonce := make([]byte, objectNonceSize)
	_, _ = rand.Read(nonce)
	attributes = append(attributes, object.NewAttribute(s3headers.AttributeObjectNonce, base64.StdEncoding.EncodeToString(nonce)))

	if p.Object != "" {
		attributes = append(attributes, object.NewAttribute(object.AttributeFilePath, p.Object))
	}

	if prm.VersioningEnabled {
		attributes = append(attributes, object.NewAttribute(s3headers.AttributeVersioningState, data.VersioningEnabled))
	}

	headerObject.SetAttributes(attributes...)

	if !prm.SplitFirstID.IsZero() {
		headerObject.SetFirstID(prm.SplitFirstID)
	}
	if !prm.SplitPreviousID.IsZero() {
		headerObject.SetPreviousID(prm.SplitPreviousID)
	}

	multipartHeader, err := n.neoFS.FinalizeObjectWithPayloadChecksums(ctx, headerObject, prm.PayloadHash, prm.PayloadLength)
	if err != nil {
		return nil, fmt.Errorf("FinalizeObjectWithPayloadChecksums: %w", err)
	}

	return multipartHeader, nil
}

// searchAllVersionsInNeoFS returns all version of object by its objectName.
//
// Returns ErrNodeNotFound if zero objects found.
func (n *layer) searchAllVersionsInNeoFS(ctx context.Context, bkt *data.BucketInfo, objectName string, onlyUnversioned, pinContainerRevision bool) ([]allVersionsSearchResult, error) {
	searchResults, _, err := n.searchAllVersionsInNeoFSWithCursor(ctx, bkt, objectName, onlyUnversioned, nil, false, pinContainerRevision)

	return searchResults, err
}

func (n *layer) searchAllVersionsInNeoFSWithCursor(ctx context.Context, bkt *data.BucketInfo, objectName string, onlyUnversioned bool, cursor *string, isObjectNamePrefix, pinContainerRevision bool) ([]allVersionsSearchResult, string, error) {
	var (
		filters             = make(object.SearchFilters, 0, 4)
		returningAttributes = []string{
			object.AttributeFilePath,
			object.AttributeTimestamp,
			s3headers.AttributeVersioningState,
			object.FilterPayloadSize,
			s3headers.AttributeDeleteMarker,
		}

		opts              client.SearchObjectsOptions
		searchResultItems []client.SearchResultItem
		nextCursor        string
		err               error
	)

	attachTokenToParams(ctx, bkt.Owner, &opts)

	if pinContainerRevision {
		opts.AttachContainerRevision(bkt.Revision)
	}

	matchType := object.MatchCommonPrefix
	if len(objectName) > 0 && !isObjectNamePrefix {
		matchType = object.MatchStringEqual
	}

	filters.AddFilter(object.AttributeFilePath, objectName, matchType)
	filters.AddTypeFilter(object.MatchStringEqual, object.TypeRegular)
	filters.AddFilter(s3headers.MetaType, "", object.MatchNotPresent)

	if onlyUnversioned {
		filters.AddFilter(s3headers.AttributeVersioningState, "", object.MatchNotPresent)
	}

	if cursor != nil {
		searchResultItems, nextCursor, err = n.neoFS.SearchObjectsV2WithCursor(ctx, bkt.CID, filters, returningAttributes, *cursor, opts)
		if err != nil {
			if errors.Is(err, apistatus.ErrObjectAccessDenied) {
				return nil, "", s3errors.GetAPIError(s3errors.ErrAccessDenied)
			}

			n.dropBucketCacheOnRevisionMismatch(bkt, err)

			return nil, "", fmt.Errorf("search object version: %w", err)
		}
	} else {
		searchResultItems, err = n.neoFS.SearchObjectsV2(ctx, bkt.CID, filters, returningAttributes, opts)
		if err != nil {
			if errors.Is(err, apistatus.ErrObjectAccessDenied) {
				return nil, "", s3errors.GetAPIError(s3errors.ErrAccessDenied)
			}

			n.dropBucketCacheOnRevisionMismatch(bkt, err)

			return nil, "", fmt.Errorf("search object version: %w", err)
		}
	}

	if len(searchResultItems) == 0 {
		return nil, "", ErrNodeNotFound
	}

	var searchResults = make([]allVersionsSearchResult, 0, len(searchResultItems))

	for _, item := range searchResultItems {
		var psr = allVersionsSearchResult{
			ID:       item.ID,
			FilePath: item.Attributes[0],
		}

		if item.Attributes[1] != "" {
			psr.CreationTimestamp, err = strconv.ParseInt(item.Attributes[1], 10, 64)
			if err != nil {
				return nil, "", fmt.Errorf("invalid creation timestamp %s: %w", item.Attributes[1], err)
			}
		}

		psr.IsVersioned = item.Attributes[2] == data.VersioningEnabled

		if item.Attributes[3] != "" {
			psr.PayloadSize, err = strconv.ParseInt(item.Attributes[3], 10, 64)
			if err != nil {
				return nil, "", fmt.Errorf("invalid payload size %s: %w", item.Attributes[3], err)
			}
		}

		psr.IsDeleteMarker = item.Attributes[4] != ""

		searchResults = append(searchResults, psr)
	}

	sortFunc := func(a, b allVersionsSearchResult) int {
		if c := cmp.Compare(a.FilePath, b.FilePath); c != 0 { // direct order.
			return c
		}

		if c := cmp.Compare(b.CreationTimestamp, a.CreationTimestamp); c != 0 { // reverse order.
			return c
		}

		// It is a temporary decision. We can't figure out what object was first and what the second right now.
		return b.ID.Compare(a.ID) // reverse order.
	}

	slices.SortFunc(searchResults, sortFunc)

	return searchResults, nextCursor, nil
}

func (n *layer) comprehensiveSearchAllVersionsInNeoFS(ctx context.Context, bkt *data.BucketInfo, objectName string) ([]allVersionsSearchResult, oid.ID, *data.LockInfo, error) {
	var (
		filters             = make(object.SearchFilters, 0, 7)
		returningAttributes = []string{
			object.AttributeFilePath,
			object.AttributeTimestamp,
			s3headers.AttributeVersioningState,
			s3headers.AttributeDeleteMarker,
			s3headers.MetaType,
			object.AttributeAssociatedObject,
			s3headers.AttributeLockMeta,
		}

		opts client.SearchObjectsOptions
	)

	attachTokenToParams(ctx, bkt.Owner, &opts)

	if len(objectName) > 0 {
		filters.AddFilter(object.AttributeFilePath, objectName, object.MatchStringEqual)
	} else {
		filters.AddFilter(object.AttributeFilePath, "", object.MatchCommonPrefix)
	}

	searchResultItems, err := n.neoFS.SearchObjectsV2(ctx, bkt.CID, filters, returningAttributes, opts)
	if err != nil {
		if errors.Is(err, apistatus.ErrObjectAccessDenied) {
			return nil, oid.ID{}, nil, s3errors.GetAPIError(s3errors.ErrAccessDenied)
		}

		return nil, oid.ID{}, nil, fmt.Errorf("search object version: %w", err)
	}

	if len(searchResultItems) == 0 {
		return nil, oid.ID{}, nil, ErrNodeNotFound
	}

	var (
		searchResults   = make([]allVersionsSearchResult, 0, len(searchResultItems))
		locksByVersions = make(map[string][]locksSearchResult)
		lockInfo        *data.LockInfo
		tagsObjectOID   allVersionsSearchResult
		tagsByVersion   = make(map[string]allVersionsSearchResult)
	)

	sortFunc := func(a, b allVersionsSearchResult) int {
		if c := cmp.Compare(b.CreationTimestamp, a.CreationTimestamp); c != 0 { // reverse order.
			return c
		}

		// It is a temporary decision. We can't figure out what object was first and what the second right now.
		return b.ID.Compare(a.ID) // reverse order.
	}

	for _, item := range searchResultItems {
		var psr = allVersionsSearchResult{
			ID:       item.ID,
			FilePath: item.Attributes[0],
		}

		if item.Attributes[1] != "" {
			psr.CreationTimestamp, err = strconv.ParseInt(item.Attributes[1], 10, 64)
			if err != nil {
				return nil, oid.ID{}, nil, fmt.Errorf("invalid creation timestamp %s: %w", item.Attributes[1], err)
			}
		}

		var version = item.Attributes[5]

		switch item.Attributes[4] {
		case s3headers.TypeTags:
			tagResult, ok := tagsByVersion[version]
			if !ok || psr.CreationTimestamp > tagResult.CreationTimestamp {
				tagsByVersion[version] = psr
			}
			continue
		default:
			// lock meta object.
			if item.Attributes[6] != "" {
				var lsr = locksSearchResult{
					ID:                item.ID,
					FilePath:          item.Attributes[0],
					CreationTimestamp: psr.CreationTimestamp,
				}

				if err = extractLockDataFromAttrubute(&lsr, item.Attributes[6]); err != nil {
					return nil, oid.ID{}, nil, fmt.Errorf("extract lock data from attrubute: %w", err)
				}

				if _, ok := locksByVersions[version]; !ok {
					locksByVersions[version] = make([]locksSearchResult, 1)
				}

				locksByVersions[version] = append(locksByVersions[version], lsr)
				continue
			}
		}

		psr.IsVersioned = item.Attributes[2] == data.VersioningEnabled
		psr.IsDeleteMarker = item.Attributes[3] != ""

		searchResults = append(searchResults, psr)
	}

	// Only tag and lock objects are left of the removed object.
	if len(searchResults) == 0 {
		return nil, oid.ID{}, nil, ErrNodeNotFound
	}

	slices.SortFunc(searchResults, sortFunc)

	var firstID = searchResults[0].ID.EncodeToString()
	var lockVersions []locksSearchResult

	// Tags and locks are always stored with AssociatedObject = OID string, regardless of versioning.
	tagsObjectOID = tagsByVersion[firstID]
	lockVersions = locksByVersions[firstID]

	slices.SortFunc(lockVersions, locksSearchResultsSortFunc)
	lockInfo = extractLockInfoFromSearch(lockVersions)

	return searchResults, tagsObjectOID.ID, lockInfo, nil
}

func (n *layer) searchTagsAndLocksInNeoFS(ctx context.Context, bkt *data.BucketInfo, objectName, objectVersion string) (oid.ID, *data.LockInfo, error) {
	var (
		filters             = make(object.SearchFilters, 0, 4)
		returningAttributes = []string{
			object.AttributeFilePath,
			object.AttributeTimestamp,
			s3headers.MetaType,
			s3headers.AttributeLockMeta,
		}

		opts client.SearchObjectsOptions
	)

	attachTokenToParams(ctx, bkt.Owner, &opts)

	if len(objectName) > 0 {
		filters.AddFilter(object.AttributeFilePath, objectName, object.MatchStringEqual)
	} else {
		filters.AddFilter(object.AttributeFilePath, "", object.MatchCommonPrefix)
	}

	filters.AddFilter(object.AttributeAssociatedObject, objectVersion, object.MatchStringEqual)

	searchResultItems, err := n.neoFS.SearchObjectsV2(ctx, bkt.CID, filters, returningAttributes, opts)
	if err != nil {
		if errors.Is(err, apistatus.ErrObjectAccessDenied) {
			return oid.ID{}, nil, s3errors.GetAPIError(s3errors.ErrAccessDenied)
		}

		return oid.ID{}, nil, fmt.Errorf("search object version: %w", err)
	}

	if len(searchResultItems) == 0 {
		return oid.ID{}, nil, nil
	}

	var (
		tagResult         locksSearchResult
		lockSearchResults = make([]locksSearchResult, 0, len(searchResultItems))
	)

	for _, item := range searchResultItems {
		var psr = locksSearchResult{
			ID:       item.ID,
			FilePath: item.Attributes[0],
		}

		if item.Attributes[1] != "" {
			psr.CreationTimestamp, err = strconv.ParseInt(item.Attributes[1], 10, 64)
			if err != nil {
				return oid.ID{}, nil, fmt.Errorf("invalid creation timestamp %s: %w", item.Attributes[1], err)
			}
		}

		switch item.Attributes[2] {
		case s3headers.TypeTags:
			if psr.CreationTimestamp > tagResult.CreationTimestamp {
				tagResult = psr
			}
		default:
			// it is a regular object, skip it.
			if item.Attributes[3] == "" {
				continue
			}

			// lock meta object.
			if err = extractLockDataFromAttrubute(&psr, item.Attributes[3]); err != nil {
				return oid.ID{}, nil, fmt.Errorf("extract lock data from attrubute: %w", err)
			}

			lockSearchResults = append(lockSearchResults, psr)
		}
	}

	slices.SortFunc(lockSearchResults, locksSearchResultsSortFunc)
	lock := extractLockInfoFromSearch(lockSearchResults)

	return tagResult.ID, lock, nil
}

// searchAllVersionsInNeoFS returns all version of object by its objectName.
//
// Returns ErrNodeNotFound if zero objects found.
func (n *layer) searchAllVersionsInNeoFSByPrefix(ctx context.Context, bkt *data.BucketInfo, prefix, cursor string, maxKeys int) ([]prefixSearchResult, string, error) {
	var (
		filters             = make(object.SearchFilters, 0, 3)
		returningAttributes = []string{
			object.AttributeFilePath,
			object.AttributeTimestamp,
			s3headers.AttributeDeleteMarker,
			s3headers.AttributeEncryptionMeta,
			object.FilterPayloadSize,
			object.FilterPayloadChecksum,
		}

		opts client.SearchObjectsOptions
	)

	attachTokenToParams(ctx, bkt.Owner, &opts)

	if maxKeys <= 0 || maxKeys > 1000 {
		maxKeys = 1000
	}

	opts.SetCount(uint32(maxKeys))

	filters.AddFilter(object.AttributeFilePath, prefix, object.MatchCommonPrefix)
	filters.AddTypeFilter(object.MatchStringEqual, object.TypeRegular)
	filters.AddFilter(s3headers.MetaType, "", object.MatchNotPresent)

	searchResultItems, nextCursor, err := n.neoFS.SearchObjectsV2WithCursor(ctx, bkt.CID, filters, returningAttributes, cursor, opts)
	if err != nil {
		if errors.Is(err, apistatus.ErrObjectAccessDenied) {
			return nil, "", s3errors.GetAPIError(s3errors.ErrAccessDenied)
		}

		return nil, "", fmt.Errorf("search objects: %w", err)
	}

	if len(searchResultItems) == 0 {
		return nil, "", ErrNodeNotFound
	}

	var searchResults = make([]prefixSearchResult, 0, len(searchResultItems))

	for _, item := range searchResultItems {
		var psr = prefixSearchResult{
			ID:       item.ID,
			FilePath: item.Attributes[0],
		}

		if item.Attributes[1] != "" {
			psr.CreationTimestamp, err = strconv.ParseInt(item.Attributes[1], 10, 64)
			if err != nil {
				return nil, "", fmt.Errorf("invalid creation timestamp %s: %w", item.Attributes[1], err)
			}
		}

		psr.IsDeleteMarker = item.Attributes[2] != ""

		encMeta, err := unpackEncryptionMeta(item.Attributes[3])
		if err != nil {
			return nil, "", fmt.Errorf("unmarshal encryption meta: %w", err)
		}

		if encMeta != nil && encMeta.DecryptedSize != 0 {
			psr.DecryptedSize = encMeta.DecryptedSize
		}

		if item.Attributes[4] != "" {
			psr.PayloadSize, err = strconv.ParseInt(item.Attributes[4], 10, 64)
			if err != nil {
				return nil, "", fmt.Errorf("invalid payload size %s: %w", item.Attributes[4], err)
			}
		}

		if psr.DecryptedSize > 0 {
			psr.PayloadSize = psr.DecryptedSize
		}

		psr.PayloadChecksum = item.Attributes[5]

		searchResults = append(searchResults, psr)
	}

	sortFunc := func(a, b prefixSearchResult) int {
		if c := cmp.Compare(a.FilePath, b.FilePath); c != 0 { // direct order.
			return c
		}

		if c := cmp.Compare(b.CreationTimestamp, a.CreationTimestamp); c != 0 { // reverse order.
			return c
		}

		// It is a temporary decision. We can't figure out what object was first and what the second right now.
		return b.ID.Compare(a.ID) // reverse order.
	}

	slices.SortFunc(searchResults, sortFunc)

	return searchResults, nextCursor, nil
}

func (n *layer) searchLatestVersionsByPrefix(ctx context.Context, p allObjectParams) ([]prefixSearchResult, string, error) {
	var (
		batch          = make(map[string]prefixSearchResult, p.MaxKeys)
		searchedPage   []prefixSearchResult
		nextCursor     = p.ContinuationToken
		seachPageSize  = 1000
		err            error
		generateCursor bool

		// isBatchDone == true means we collected `maxKeys` objects to the response.
		isBatchDone bool
		startAfter  string
	)

	if p.ContinuationToken != "" {
		if startAfter, err = extractFilePath(p.ContinuationToken); err != nil {
			return nil, "", s3errors.GetAPIError(s3errors.ErrIncorrectContinuationToken)
		}
	}

	for len(batch) < p.MaxKeys {
		searchedPage, nextCursor, err = n.searchAllVersionsInNeoFSByPrefix(ctx, p.Bucket, p.Prefix, nextCursor, seachPageSize)
		if err != nil {
			if errors.Is(err, apistatus.ErrObjectAccessDenied) {
				return nil, "", s3errors.GetAPIError(s3errors.ErrAccessDenied)
			}

			return nil, "", fmt.Errorf("get all versions by prefix: %w", err)
		}

		for _, pageItem := range searchedPage {
			filePath := displayPath(pageItem.FilePath, p.Prefix, p.Delimiter)

			// The common prefix was returned on the previous page, all its objects must be skipped.
			if filePath == startAfter {
				continue
			}

			// Another version of the item or another object of the common prefix from the current batch.
			if v, ok := batch[filePath]; ok {
				if pageItem.isNewerThan(v) {
					batch[filePath] = pageItem
				}

				continue
			}

			// We collect unique items to response.
			if !isBatchDone {
				batch[filePath] = pageItem
				isBatchDone = len(batch) == p.MaxKeys
			} else {
				// We already collected `maxKeys` objects. Despite it, current page has items for the next request.
				// We must shift cursor to the end of the current batch.
				generateCursor = true
			}
		}

		if len(nextCursor) == 0 {
			break
		}
	}

	// There are more items to search. We should look into the next page. It may contain objects from current batch.
	if len(nextCursor) != 0 {
		// It is possible we have to take more than the one extra pages. But as minimum one must be checked.
		var oneMorePage = true
		for oneMorePage {
			oneMorePage = false

			searchedPage, nextCursor, err = n.searchAllVersionsInNeoFSByPrefix(ctx, p.Bucket, p.Prefix, nextCursor, seachPageSize)
			if err != nil {
				if errors.Is(err, apistatus.ErrObjectAccessDenied) {
					return nil, "", s3errors.GetAPIError(s3errors.ErrAccessDenied)
				}

				return nil, "", fmt.Errorf("get all versions by prefix: %w", err)
			}

			// searchedPage sorted by object.AttributeFilePath. If the last element from the extra page is presented in
			// current bath we should check another page in advice to find all versions of objects.
			if l := len(searchedPage); l > 0 {
				filePath := displayPath(searchedPage[l-1].FilePath, p.Prefix, p.Delimiter)
				_, oneMorePage = batch[filePath]
			}

			for _, result := range searchedPage {
				filePath := displayPath(result.FilePath, p.Prefix, p.Delimiter)
				existing, ok := batch[filePath]

				// We don't need new items which out of current batch.
				if !ok {
					// But it means there are not covered items and they must be retrieved in the next request.
					generateCursor = true
					continue
				}

				// Try to get the latest version of the object from this page.
				if result.isNewerThan(existing) {
					batch[filePath] = result
				}
			}

			if len(nextCursor) == 0 {
				break
			}
		}
	}

	items := slices.Collect(maps.Values(batch))
	sortFunc := func(a, b prefixSearchResult) int {
		return cmp.Compare(a.FilePath, b.FilePath)
	}

	slices.SortFunc(items, sortFunc)

	// We did some manipulations with pages, we must to send to the client actual point to start from the next request.
	if len(nextCursor) != 0 || generateCursor {
		nextCursor = generateContinuationToken(displayPath(items[len(items)-1].FilePath, p.Prefix, p.Delimiter))
	}

	return items, nextCursor, nil
}

func displayPath(filePath string, prefix, delimiter string) string {
	if dirName := tryDirectoryName(filePath, prefix, delimiter); len(dirName) != 0 {
		return dirName
	}

	return filePath
}

// objectDelete puts tombstone object into neofs.
func (n *layer) objectDelete(ctx context.Context, bktInfo *data.BucketInfo, idObj oid.ID) error {
	prm := PrmObjectDelete{
		Container: bktInfo.CID,
		Object:    idObj,
	}

	n.prepareAuthParameters(ctx, &prm.PrmAuth, bktInfo.Owner)

	n.cache.DeleteObject(oid.NewAddress(bktInfo.CID, idObj))

	err := n.neoFS.DeleteObject(ctx, prm)

	reqInfo := api.GetReqInfo(ctx)
	n.log.Debug("delete object",
		zap.String("reqId", reqInfo.RequestID),
		zap.String("bucket", bktInfo.Name),
		zap.Stringer("cid", bktInfo.CID),
		zap.Stringer("oid", idObj),
		zap.Error(err),
	)

	return err
}

// objectPutAndHash prepare auth parameters and invoke neofs.CreateObject.
// Returns object ID and payload sha256 hash.
func (n *layer) objectPutAndHash(ctx context.Context, prm PrmObjectCreate, bktInfo *data.BucketInfo) (oid.ID, []byte, error) {
	n.prepareAuthParameters(ctx, &prm.PrmAuth, bktInfo.Owner)
	hash := sha256.New()

	if prm.Payload != nil {
		prm.Payload = io.TeeReader(prm.Payload, hash)
	}

	id, err := n.neoFS.CreateObject(ctx, prm)
	if err != nil {
		n.dropBucketCacheOnRevisionMismatch(bktInfo, err)

		return oid.ID{}, nil, err
	}
	return id, hash.Sum(nil), nil
}

// objectPutWithTrailer stores an object whose checksum comes in a trailer,
// after the payload. Object attributes are sent ahead of the payload, so the
// payload is read before they are: up to one object is buffered and stored as
// a single object, a larger payload is stored as a split chain whose parent
// header is formed after the payload is read. Returns object ID and payload
// sha256 hash.
func (n *layer) objectPutWithTrailer(ctx context.Context, prm PrmObjectCreate, bktInfo *data.BucketInfo, trailer http.Header) (oid.ID, []byte, error) {
	var (
		chunk        *[]byte
		returnToPool bool
	)

	// Memory cost: the header with the checksum attributes is sent before
	// the payload and the trailer comes after it, so the payload is buffered
	// here: PayloadSize+1 bytes, or one max object size buffer for larger
	// payloads. Without a trailer the payload is streamed if the internal
	// slicer is off; if it is on, the slicer buffers it once more, so a
	// trailer upload holds twice as much as one without a trailer.
	if prm.PayloadSize < uint64(n.neoFS.MaxObjectSize()/2) {
		// A byte more makes the read reach the end of the body, where the
		// trailer is verified, without slicing.
		c := make([]byte, prm.PayloadSize+1)
		chunk = &c
	} else {
		chunk = n.buffers.Get().(*[]byte)
		returnToPool = true
	}

	if returnToPool {
		defer n.buffers.Put(chunk)
	}

	var (
		cnr             *container.Container
		firstID, prevID oid.ID
		measured        []object.MeasuredObject
		total           uint64
		payloadHash     = sha256.New()
	)

	for {
		var (
			nBts    int
			readErr error
		)
		for nBts < len(*chunk) && readErr == nil {
			var k int
			k, readErr = prm.Payload.Read((*chunk)[nBts:])
			nBts += k
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return oid.ID{}, nil, fmt.Errorf("read payload chunk: %w", readErr)
		}

		if readErr != nil && len(measured) == 0 {
			copyChecksumTrailer(prm.Attributes, trailer)
			prm.Payload = bytes.NewReader((*chunk)[:nBts])
			prm.PayloadSize = uint64(nBts)

			return n.objectPutAndHash(ctx, prm, bktInfo)
		}

		if nBts > 0 {
			if cnr == nil {
				var err error
				if cnr, err = n.neoFS.Container(ctx, bktInfo.CID); err != nil {
					return oid.ID{}, nil, fmt.Errorf("get container by ID=%s: %w", bktInfo.CID, err)
				}
			}

			child := PrmObjectCreate{
				Container:         bktInfo.CID,
				Creator:           prm.Creator,
				CreationTime:      prm.CreationTime,
				Payload:           bytes.NewReader((*chunk)[:nBts]),
				PayloadSize:       uint64(nBts),
				ContainerRevision: prm.ContainerRevision,
				Multipart: &Multipart{
					PayloadHash:     sha256.New(),
					ContainerPolicy: cnr.PlacementPolicy(),
				},
			}
			child.Multipart.PayloadHash.Write((*chunk)[:nBts])
			payloadHash.Write((*chunk)[:nBts])

			if !firstID.IsZero() {
				child.Multipart.SplitFirstID = &firstID
				child.Multipart.SplitPreviousID = &prevID
			}

			id, err := n.multipartObjectPut(ctx, child, bktInfo)
			if err != nil {
				n.dropBucketCacheOnRevisionMismatch(bktInfo, err)
				return oid.ID{}, nil, fmt.Errorf("put payload chunk: %w", err)
			}

			if firstID.IsZero() {
				firstID = id
			}
			prevID = id
			total += uint64(nBts)

			var mObj object.MeasuredObject
			mObj.SetObjectID(id)
			mObj.SetObjectSize(uint32(nBts))
			measured = append(measured, mObj)
		}

		if readErr != nil {
			break
		}
	}

	copyChecksumTrailer(prm.Attributes, trailer)

	header, err := n.prepareMultipartHeadObject(ctx, multipartHeadObjectParams{
		PutObject: PutObjectParams{
			BktInfo: bktInfo,
			Object:  prm.Filepath,
			Header:  prm.Attributes,
			Size:    int64(total),
		},
		PayloadHash:   payloadHash,
		PayloadLength: total,
	})
	if err != nil {
		return oid.ID{}, nil, err
	}

	// The last element of the chain has no payload and carries the header.
	last := PrmObjectCreate{
		Container:         bktInfo.CID,
		Creator:           prm.Creator,
		CreationTime:      prm.CreationTime,
		Payload:           bytes.NewReader(nil),
		ContainerRevision: prm.ContainerRevision,
		Multipart: &Multipart{
			SplitFirstID:    &firstID,
			SplitPreviousID: &prevID,
			HeaderObject:    header,
			PayloadHash:     sha256.New(),
			ContainerPolicy: cnr.PlacementPolicy(),
		},
	}

	lastID, err := n.multipartObjectPut(ctx, last, bktInfo)
	if err != nil {
		n.dropBucketCacheOnRevisionMismatch(bktInfo, err)
		return oid.ID{}, nil, fmt.Errorf("put last chain element: %w", err)
	}

	var mObj object.MeasuredObject
	mObj.SetObjectID(lastID)
	measured = append(measured, mObj)

	var link object.Link
	link.SetObjects(measured)

	linkPrm := PrmObjectCreate{
		Container:         bktInfo.CID,
		Creator:           prm.Creator,
		CreationTime:      prm.CreationTime,
		ContainerRevision: prm.ContainerRevision,
		Multipart: &Multipart{
			HeaderObject: header,
			SplitFirstID: &firstID,
			Link:         &link,
		},
	}

	if _, err = n.multipartObjectPut(ctx, linkPrm, bktInfo); err != nil {
		n.dropBucketCacheOnRevisionMismatch(bktInfo, err)
		return oid.ID{}, nil, fmt.Errorf("put link object: %w", err)
	}

	return header.GetID(), payloadHash.Sum(nil), nil
}

// hasChecksumTrailer tells whether trailer declares a checksum.
func hasChecksumTrailer(trailer http.Header) bool {
	for _, name := range api.ChecksumObjectHeaders {
		if _, ok := trailer[name]; ok {
			return true
		}
	}

	return false
}

// copyChecksumTrailer stores the verified checksums of trailer in attributes.
func copyChecksumTrailer(attributes map[string]string, trailer http.Header) {
	for _, name := range api.ChecksumObjectHeaders {
		if value := trailer.Get(name); value != "" {
			attributes[name] = value
		}
	}
}

// multipartObjectPut writes only Multipart hash collection.
// It doesn't calculate hash from payload, it already calculated in prm.Multipart.PayloadHash, if required.
func (n *layer) multipartObjectPut(ctx context.Context, prm PrmObjectCreate, bktInfo *data.BucketInfo) (oid.ID, error) {
	n.prepareAuthParameters(ctx, &prm.PrmAuth, bktInfo.Owner)

	id, err := n.neoFS.CreateObject(ctx, prm)
	if err != nil {
		return oid.ID{}, err
	}
	return id, nil
}

// ListObjectsV1 returns objects in a bucket for requests of Version 1.
func (n *layer) ListObjectsV1(ctx context.Context, p *ListObjectsParamsV1) (*ListObjectsInfoV1, error) {
	var result ListObjectsInfoV1

	prm := allObjectParams{
		Bucket:    p.BktInfo,
		Delimiter: p.Delimiter,
		Prefix:    p.Prefix,
		MaxKeys:   p.MaxKeys,
		Marker:    p.Marker,
	}

	if p.Marker != "" {
		filePath, err := url.PathUnescape(p.Marker)
		if err != nil {
			return nil, s3errors.GetAPIError(s3errors.ErrInvalidArgument)
		}

		prm.ContinuationToken = generateContinuationToken(filePath)
	}

	objects, next, err := n.getLatestObjectsVersions(ctx, prm)
	if err != nil {
		return nil, err
	}

	if next != "" {
		result.IsTruncated = true
		result.NextMarker, err = extractFilePath(next)
		if err != nil {
			return nil, err
		}
	}

	result.Prefixes, result.Objects = triageObjects(objects)

	return &result, nil
}

func generateContinuationToken(filePath string) string {
	var id oid.ID
	for i := range id {
		id[i] = 255
	}

	return generateAdjustedContinuationToken(filePath, id)
}

func generateAdjustedContinuationToken(filePath string, id oid.ID) string {
	cursorBuf := bytes.NewBuffer(nil)
	cursorBuf.Write([]byte(object.AttributeFilePath))
	cursorBuf.WriteByte(0x00)
	cursorBuf.Write([]byte(filePath))
	cursorBuf.WriteByte(0x00)
	cursorBuf.Write(id[:])

	return base64.StdEncoding.EncodeToString(cursorBuf.Bytes())
}

func extractFilePath(continuationToken string) (string, error) {
	nextMarker, err := base64.StdEncoding.DecodeString(continuationToken)
	if err != nil {
		return "", err
	}

	parts := bytes.SplitN(nextMarker, []byte{0x00}, 2)
	if len(parts) != 2 {
		return "", fmt.Errorf("invalid marker, expected 2 parts, got %d", len(parts))
	}

	// The rest is the FilePath value, a 0x00 separator and the object ID.
	if len(parts[1]) < oid.Size+1 {
		return "", fmt.Errorf("invalid marker, too short value part: %d", len(parts[1]))
	}

	filePath := parts[1][0 : len(parts[1])-oid.Size-1]
	return string(filePath), nil
}

// ListObjectsV2 returns objects in a bucket for requests of Version 2.
func (n *layer) ListObjectsV2(ctx context.Context, p *ListObjectsParamsV2) (*ListObjectsInfoV2, error) {
	var result ListObjectsInfoV2

	prm := allObjectParams{
		Bucket:            p.BktInfo,
		Delimiter:         p.Delimiter,
		Prefix:            p.Prefix,
		MaxKeys:           p.MaxKeys,
		Marker:            p.StartAfter,
		ContinuationToken: p.ContinuationToken,
	}

	if prm.ContinuationToken == "" && prm.Marker != "" {
		prm.ContinuationToken = generateContinuationToken(prm.Marker)
	}

	objects, next, err := n.getLatestObjectsVersions(ctx, prm)
	if err != nil {
		return nil, err
	}

	if next != "" {
		result.IsTruncated = true
		result.NextContinuationToken = next
	}

	result.Prefixes, result.Objects = triageObjects(objects)

	return &result, nil
}

func (n *layer) getLatestObjectsVersions(ctx context.Context, p allObjectParams) (objects []data.ObjectListResponseContent, next string, err error) {
	if p.MaxKeys == 0 {
		return nil, "", nil
	}

	owner := n.Owner(ctx)
	cacheKey := cache.CreateObjectsListCacheKey(p.Bucket.CID, p.Prefix, true)
	nodeVersions := n.cache.GetList(owner, cacheKey)

	var latestVersions []prefixSearchResult

	if nodeVersions == nil {
		latestVersions, next, err = n.searchLatestVersionsByPrefix(ctx, p)
		if err != nil {
			if errors.Is(err, ErrNodeNotFound) {
				return nil, "", nil
			}

			return nil, "", err
		}
	}

	if len(latestVersions) == 0 {
		return nil, "", nil
	}

	sortFunc := func(a, b prefixSearchResult) int {
		return cmp.Compare(a.FilePath, b.FilePath)
	}

	slices.SortFunc(latestVersions, sortFunc)
	existed := make(map[string]struct{}, len(nodeVersions)) // to squash the same directories

	for _, ver := range latestVersions {
		if shouldSkip(ver, p, existed) {
			continue
		}

		var oi *data.ObjectListResponseContent

		if oi = tryDirectoryFromObject(p.Prefix, p.Delimiter, ver.FilePath); oi == nil {
			oi = &data.ObjectListResponseContent{
				ID:      ver.ID,
				Owner:   p.Bucket.Owner,
				Created: time.Unix(ver.CreationTimestamp, 0),
				Name:    ver.FilePath,
				Size:    ver.PayloadSize,
				HashSum: ver.PayloadChecksum,
			}
		} else {
			oi.ID = ver.ID
		}

		objects = append(objects, *oi)
	}

	slices.SortFunc(objects, func(a, b data.ObjectListResponseContent) int {
		return cmp.Compare(a.Name, b.Name)
	})

	return
}

func (n *layer) getAllObjectsVersions(ctx context.Context, bkt *data.BucketInfo, prefix, cursor, delimiter string) (map[string][]*data.ExtendedObjectInfo, string, error) {
	searchResults, nextCursor, err := n.searchAllVersionsInNeoFSWithCursor(ctx, bkt, prefix, false, &cursor, true, false)
	if err != nil {
		return nil, "", err
	}

	versions := make(map[string][]*data.ExtendedObjectInfo, len(searchResults))

	for _, ver := range searchResults {
		oi := &data.ObjectInfo{}

		if ver.IsDeleteMarker {
			oi.ID = ver.ID
			oi.Name = ver.FilePath
			oi.Size = ver.PayloadSize
			oi.Owner = bkt.Owner
			oi.Created = time.Unix(ver.CreationTimestamp, 0)
			oi.IsDeleteMarker = true
		} else {
			nv := data.NodeVersion{
				OID:      ver.ID,
				FilePath: prefix,
			}

			nv.IsUnversioned = !ver.IsVersioned

			if oi = n.objectInfoFromObjectsCacheOrNeoFS(ctx, bkt, &nv, prefix, delimiter); oi == nil {
				continue
			}
		}

		eoi := &data.ExtendedObjectInfo{
			ObjectInfo: oi,
			NodeVersion: &data.NodeVersion{
				OID:            oi.ID,
				Timestamp:      uint64(oi.Created.Unix()),
				ETag:           "",
				FilePath:       oi.Name,
				IsUnversioned:  !ver.IsVersioned,
				IsDeleteMarker: oi.IsDeleteMarker,
			},
		}

		objVersions, ok := versions[oi.Name]
		if !ok {
			objVersions = []*data.ExtendedObjectInfo{eoi}
		} else if !oi.IsDir {
			objVersions = append(objVersions, eoi)
		}
		versions[oi.Name] = objVersions
	}

	return versions, nextCursor, nil
}

func IsSystemHeader(key string) bool {
	_, ok := api.SystemMetadata[key]
	return ok || strings.HasPrefix(key, s3headers.NeoFSSystemMetadataPrefix) || strings.HasPrefix(key, "__NEOFS__")
}

func shouldSkip(result prefixSearchResult, p allObjectParams, existed map[string]struct{}) bool {
	if result.IsDeleteMarker {
		return true
	}

	filePath := result.FilePath
	if dirName := tryDirectoryName(result.FilePath, p.Prefix, p.Delimiter); len(dirName) != 0 {
		filePath = dirName
	}
	if _, ok := existed[filePath]; ok {
		return true
	}

	existed[filePath] = struct{}{}
	return false
}

func triageObjects(allObjects []data.ObjectListResponseContent) (prefixes []string, objects []data.ObjectListResponseContent) {
	for _, ov := range allObjects {
		if ov.IsDir {
			prefixes = append(prefixes, ov.Name)
		} else {
			objects = append(objects, ov)
		}
	}

	return
}

func triageExtendedObjects(allObjects []*data.ExtendedObjectInfo) (prefixes []string, objects []*data.ExtendedObjectInfo) {
	for _, ov := range allObjects {
		if ov.ObjectInfo.IsDir {
			prefixes = append(prefixes, ov.ObjectInfo.Name)
		} else {
			objects = append(objects, ov)
		}
	}

	return
}

func (n *layer) objectInfoFromObjectsCacheOrNeoFS(ctx context.Context, bktInfo *data.BucketInfo, node *data.NodeVersion, prefix, delimiter string) (oi *data.ObjectInfo) {
	if oiDir := tryDirectory(bktInfo, node, prefix, delimiter); oiDir != nil {
		return oiDir
	}

	owner := n.Owner(ctx)
	if extInfo := n.cache.GetObject(owner, oid.NewAddress(bktInfo.CID, node.OID)); extInfo != nil {
		return extInfo.ObjectInfo
	}

	meta, err := n.objectHead(ctx, bktInfo, node.OID)
	if err != nil {
		n.log.Warn("could not fetch object meta", zap.Error(err))
		return nil
	}

	oi, err = objectInfoFromMeta(bktInfo, meta)
	if err != nil {
		n.log.Warn("could not unpack object meta", zap.Error(err))
		return nil
	}
	n.cache.PutObject(owner, &data.ExtendedObjectInfo{ObjectInfo: oi, NodeVersion: node})

	return oi
}

func tryDirectory(bktInfo *data.BucketInfo, node *data.NodeVersion, prefix, delimiter string) *data.ObjectInfo {
	dirName := tryDirectoryName(node.FilePath, prefix, delimiter)
	if len(dirName) == 0 {
		return nil
	}

	return &data.ObjectInfo{
		ID:             node.OID, // to use it as continuation token
		CID:            bktInfo.CID,
		IsDir:          true,
		IsDeleteMarker: node.IsDeleteMarker,
		Bucket:         bktInfo.Name,
		Name:           dirName,
	}
}

func tryDirectoryFromObject(prefix, delimiter string, filePath string) *data.ObjectListResponseContent {
	dirName := tryDirectoryName(filePath, prefix, delimiter)
	if len(dirName) == 0 {
		return nil
	}

	return &data.ObjectListResponseContent{
		IsDir: true,
		Name:  dirName,
	}
}

// tryDirectoryName forms directory name by prefix and delimiter.
// If node isn't a directory empty string is returned.
// This function doesn't check if node has a prefix. It must do a caller.
func tryDirectoryName(filePath string, prefix, delimiter string) string {
	if len(delimiter) == 0 {
		return ""
	}

	tail := strings.TrimPrefix(filePath, prefix)
	index := strings.Index(tail, delimiter)
	if index >= 0 {
		return prefix + tail[:index+1]
	}

	return ""
}

func extractLockDataFromAttrubute(lsr *locksSearchResult, attributeValue string) error {
	fields := make(map[string]string)
	if err := json.Unmarshal([]byte(attributeValue), &fields); err != nil {
		return fmt.Errorf("unmarshal lock meta fields: %w", err)
	}

	lsr.IsComplianceMode = fields[s3headers.FieldComplianceMode] == "true"

	if fields[s3headers.FieldRetentionUntilMode] != "" {
		ts, err := strconv.ParseInt(fields[s3headers.FieldRetentionUntilMode], 10, 64)
		if err != nil {
			return fmt.Errorf("invalid retention until time: %w", err)
		}

		lsr.RetentionUntilMode = time.Unix(ts, 0).UTC()
	}

	return nil
}

// DeleteObjectMetaFiles removes all metafiles for.
func (n *layer) DeleteObjectMetaFiles(ctx context.Context, p *ObjectVersion) error {
	fs := make(object.SearchFilters, 0, 4)
	fs.AddFilter(object.AttributeFilePath, p.ObjectName, object.MatchStringEqual)
	fs.AddFilter(s3headers.MetaType, "", object.MatchStringNotEqual)
	fs.AddTypeFilter(object.MatchStringEqual, object.TypeRegular)
	if p.VersionID != "" {
		fs.AddFilter(object.AttributeAssociatedObject, p.VersionID, object.MatchStringEqual)
	}

	var opts client.SearchObjectsOptions
	attachTokenToParams(ctx, p.BktInfo.Owner, &opts)

	res, err := n.neoFS.SearchObjectsV2(ctx, p.BktInfo.CID, fs, nil, opts)
	if err != nil {
		if errors.Is(err, apistatus.ErrObjectAccessDenied) {
			return s3errors.GetAPIError(s3errors.ErrAccessDenied)
		}

		return fmt.Errorf("search object version: %w", err)
	}

	if len(res) == 0 {
		return nil
	}

	for i := range res {
		if err = n.objectDelete(ctx, p.BktInfo, res[i].ID); err != nil {
			// only log.
			n.log.Warn("couldn't delete meta object", zap.Stringer("oid", res[i].ID), zap.Stringer("cid", p.BktInfo.CID), zap.Error(err))
		}
	}

	n.cache.DeleteTagging(objectTaggingCacheKey(p))

	return nil
}

// searchEverythingForRemove returns all object versions and metadata files related to objectName.
//
// Returns ErrNodeNotFound if zero objects found.
func (n *layer) searchEverythingForRemove(ctx context.Context, bkt *data.BucketInfo, objectName string, onlyUnversioned bool) ([]oid.ID, error) {
	var (
		filters             = make(object.SearchFilters, 0, 3)
		returningAttributes = []string{
			object.AttributeFilePath,
		}

		opts client.SearchObjectsOptions
	)

	attachTokenToParams(ctx, bkt.Owner, &opts)

	filters.AddFilter(object.AttributeFilePath, objectName, object.MatchStringEqual)
	filters.AddTypeFilter(object.MatchStringEqual, object.TypeRegular)

	if onlyUnversioned {
		filters.AddFilter(s3headers.AttributeVersioningState, "", object.MatchNotPresent)
	}

	searchResultItems, err := n.neoFS.SearchObjectsV2(ctx, bkt.CID, filters, returningAttributes, opts)
	if err != nil {
		if errors.Is(err, apistatus.ErrObjectAccessDenied) {
			return nil, s3errors.GetAPIError(s3errors.ErrAccessDenied)
		}

		return nil, fmt.Errorf("search object version: %w", err)
	}

	if len(searchResultItems) == 0 {
		return nil, ErrNodeNotFound
	}

	var oids = make([]oid.ID, 0, len(searchResultItems))

	for _, item := range searchResultItems {
		oids = append(oids, item.ID)
	}

	return oids, nil
}

// HeadObject get object header.
func (n *layer) HeadObject(ctx context.Context, bktInfo *data.BucketInfo, idObj oid.ID) (*object.Object, error) {
	return n.objectHead(ctx, bktInfo, idObj)
}

// GetObjectInfoByID returns object metadata by its NeoFS object ID.
func (n *layer) GetObjectInfoByID(ctx context.Context, bktInfo *data.BucketInfo, idObj oid.ID) (*data.ObjectInfo, error) {
	meta, err := n.objectHead(ctx, bktInfo, idObj)
	if err != nil {
		return nil, err
	}

	return objectInfoFromMeta(bktInfo, meta)
}
