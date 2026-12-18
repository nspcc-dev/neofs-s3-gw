package layer

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neofs-s3-gw/api"
	"github.com/nspcc-dev/neofs-s3-gw/api/data"
	"github.com/nspcc-dev/neofs-s3-gw/api/layer/encryption"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3errors"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3headers"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	"github.com/nspcc-dev/neofs-sdk-go/client"
	apistatus "github.com/nspcc-dev/neofs-sdk-go/client/status"
	cid "github.com/nspcc-dev/neofs-sdk-go/container/id"
	"github.com/nspcc-dev/neofs-sdk-go/eacl"
	"github.com/nspcc-dev/neofs-sdk-go/netmap"
	"github.com/nspcc-dev/neofs-sdk-go/object"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/nspcc-dev/neofs-sdk-go/user"
	"go.uber.org/zap"
)

type (
	EventListener interface {
		Subscribe(context.Context, string, MsgHandler) error
		Listen(context.Context)
	}

	MsgHandler interface {
		HandleMessage(context.Context, *nats.Msg) error
	}

	MsgHandlerFunc func(context.Context, *nats.Msg) error

	layer struct {
		neoFS NeoFS
		log   *zap.Logger
		// used in case of user wants to do something like anonymous.
		// Typical using is a flag --no-sign-request in aws-cli.
		anonymous   user.ID
		resolver    Resolver
		ncontroller EventListener
		cache       *Cache
		buffers     *sync.Pool
	}

	Config struct {
		ChainAddress string
		Caches       *CachesConfig
		GateKey      *keys.PrivateKey
		Anonymous    user.ID
		Resolver     Resolver
	}

	// GetObjectParams stores object get request parameters.
	GetObjectParams struct {
		Range      *RangeParams
		ObjectInfo *data.ObjectInfo
		BucketInfo *data.BucketInfo
		Writer     io.Writer
		Encryption encryption.Params
		Part       *Part
	}

	// HeadObjectParams stores object head request parameters.
	HeadObjectParams struct {
		BktInfo                   *data.BucketInfo
		Object                    string
		VersionID                 string
		IsBucketVersioningEnabled bool
	}

	// ShortInfoParams stores necessary info to get actual obj info in versioned container for non versioned request.
	ShortInfoParams struct {
		CID             cid.ID
		Owner           user.ID
		Object          string
		FindNullVersion bool
	}

	// ObjectVersion stores object version info.
	ObjectVersion struct {
		BktInfo    *data.BucketInfo
		ObjectName string
		VersionID  string
	}

	// Resolver allows to map container ID by container name.
	Resolver interface {
		ResolveCID(ctx context.Context, containerName, namespace string) (cid.ID, error)
	}

	// RangeParams stores range header request parameters.
	RangeParams struct {
		Start uint64
		End   uint64
	}

	// PutObjectParams stores object put request parameters.
	PutObjectParams struct {
		BktInfo    *data.BucketInfo
		Object     string
		Size       int64
		Reader     io.Reader
		Header     map[string]string
		Lock       *data.ObjectLock
		Encryption encryption.Params
		Tags       map[string]string
		// Trailer is the checksum trailer of Reader, see [api.BodyTrailer].
		// Its checksums are stored with the object.
		Trailer http.Header
	}

	DeleteObjectParams struct {
		BktInfo  *data.BucketInfo
		Objects  []*VersionedObject
		Settings *data.BucketSettings
	}

	// PutSettingsParams stores object copy request parameters.
	PutSettingsParams struct {
		BktInfo  *data.BucketInfo
		Settings *data.BucketSettings
	}

	// PutCORSParams stores PutCORS request parameters.
	PutCORSParams struct {
		BktInfo *data.BucketInfo
		Reader  io.Reader
	}

	// CopyObjectParams stores object copy request parameters.
	CopyObjectParams struct {
		SrcObject  *data.ObjectInfo
		ScrBktInfo *data.BucketInfo
		DstBktInfo *data.BucketInfo
		DstObject  string
		SrcSize    int64
		Header     map[string]string
		Range      *RangeParams
		Lock       *data.ObjectLock
		Encryption encryption.Params
	}
	// CreateBucketParams stores bucket create request parameters.
	CreateBucketParams struct {
		Name               string
		Policy             PlacementPolicy
		EACL               *eacl.Table
		SessionTokenV2     *session.Token
		LocationConstraint string
		ObjectLockEnabled  bool
	}
	// PutBucketACLParams stores put bucket acl request parameters.
	PutBucketACLParams struct {
		BktInfo        *data.BucketInfo
		EACL           *eacl.Table
		SessionTokenV2 *session.Token
	}
	// DeleteBucketParams stores delete bucket request parameters.
	DeleteBucketParams struct {
		BktInfo        *data.BucketInfo
		SessionTokenV2 *session.Token
	}

	// ListObjectVersionsParams stores list objects versions parameters.
	ListObjectVersionsParams struct {
		BktInfo         *data.BucketInfo
		Delimiter       string
		KeyMarker       string
		MaxKeys         int
		Prefix          string
		VersionIDMarker string
		Encode          string
	}

	// VersionedObject stores info about objects to delete.
	VersionedObject struct {
		Name              string
		VersionID         string
		DeleteMarkVersion string
		DeleteMarkerEtag  string
		Error             error
	}

	// GetObjectWithPayloadReaderParams describes params for Client.GetObjectWithPayloadReader.
	GetObjectWithPayloadReaderParams struct {
		Owner   user.ID
		BktInfo *data.BucketInfo
		Object  oid.ID
		// Range of the payload to read. Zero value means full payload.
		Range PayloadRange
	}

	// ObjectWithPayloadReader is a response for Client.GetObjectWithPayloadReader.
	ObjectWithPayloadReader struct {
		Head       *object.Object
		Payload    PayloadReadCloser
		ObjectInfo *data.ObjectInfo
	}

	PlacementPolicy struct {
		Version     int                    `json:"version"`
		Placement   netmap.PlacementPolicy `json:"placement"`
		Consistency string                 `json:"consistency"`
	}

	// Client provides S3 API client interface.
	Client interface {
		Initialize(ctx context.Context, c EventListener) error

		PutBucketSettings(ctx context.Context, p *PutSettingsParams) error

		PutBucketCORS(ctx context.Context, p *PutCORSParams) error
		GetBucketCORS(ctx context.Context, bktInfo *data.BucketInfo) (*data.CORSConfiguration, error)
		DeleteBucketCORS(ctx context.Context, bktInfo *data.BucketInfo) error

		ListBuckets(ctx context.Context) ([]*data.BucketInfo, error)
		GetBucketInfo(ctx context.Context, name string) (*data.BucketInfo, error)
		GetBucketACL(ctx context.Context, bktInfo *data.BucketInfo) (*BucketACL, error)
		PutBucketACL(ctx context.Context, p *PutBucketACLParams) error
		CreateBucket(ctx context.Context, p *CreateBucketParams) (*data.BucketInfo, error)
		DeleteBucket(ctx context.Context, p *DeleteBucketParams) error

		GetObject(ctx context.Context, p *GetObjectParams) error
		GetObjectWithPayloadReader(ctx context.Context, p *GetObjectWithPayloadReaderParams) (*ObjectWithPayloadReader, error)
		GetObjectInfo(ctx context.Context, p *HeadObjectParams) (*data.ObjectInfo, error)
		GetObjectInfoByID(ctx context.Context, bktInfo *data.BucketInfo, idObj oid.ID) (*data.ObjectInfo, error)
		GetExtendedObjectInfo(ctx context.Context, p *HeadObjectParams) (*data.ExtendedObjectInfo, error)
		ComprehensiveObjectInfo(ctx context.Context, p *HeadObjectParams) (*data.ComprehensiveObjectInfo, error)
		DropObjectNameCache(bktInfo *data.BucketInfo, objName string)
		GetIDForVersioningContainer(ctx context.Context, p *ShortInfoParams) (oid.ID, error)

		GetLockInfo(ctx context.Context, obj *ObjectVersion) (*data.LockInfo, error)
		PutLockInfo(ctx context.Context, p *PutLockInfoParams) error

		GetBucketTagging(ctx context.Context, bktInfo *data.BucketInfo) (map[string]string, error)
		PutBucketTagging(ctx context.Context, bktInfo *data.BucketInfo, tagSet map[string]string) error
		DeleteBucketTagging(ctx context.Context, bktInfo *data.BucketInfo) error

		GetObjectTagging(ctx context.Context, p *GetObjectTaggingParams) (string, map[string]string, error)
		PutObjectTagging(ctx context.Context, p *PutObjectTaggingParams) error
		DeleteObjectTagging(ctx context.Context, p *ObjectVersion) error

		PutObject(ctx context.Context, p *PutObjectParams) (*data.ExtendedObjectInfo, error)
		HeadObject(ctx context.Context, bktInfo *data.BucketInfo, idObj oid.ID) (*object.Object, error)
		CopyObject(ctx context.Context, p *CopyObjectParams) (*data.ExtendedObjectInfo, error)

		ListObjectsV1(ctx context.Context, p *ListObjectsParamsV1) (*ListObjectsInfoV1, error)
		ListObjectsV2(ctx context.Context, p *ListObjectsParamsV2) (*ListObjectsInfoV2, error)
		ListObjectVersions(ctx context.Context, p *ListObjectVersionsParams) (*ListObjectVersionsInfo, error)

		DeleteObjects(ctx context.Context, p *DeleteObjectParams) []*VersionedObject

		CreateMultipartUpload(ctx context.Context, p *CreateMultipartParams) (string, error)
		CompleteMultipartUpload(ctx context.Context, p *CompleteMultipartParams) (*UploadData, *data.ExtendedObjectInfo, error)
		UploadPart(ctx context.Context, p *UploadPartParams) (string, error)
		UploadPartCopy(ctx context.Context, p *UploadCopyParams) (*data.ObjectInfo, error)
		ListMultipartUploads(ctx context.Context, p *ListMultipartUploadsParams) (*ListMultipartUploadsInfo, error)
		AbortMultipartUpload(ctx context.Context, p *UploadInfoParams) error
		ListParts(ctx context.Context, p *ListPartsParams) (*ListPartsInfo, error)

		PutBucketNotificationConfiguration(ctx context.Context, p *PutBucketNotificationConfigurationParams) error
		GetBucketNotificationConfiguration(ctx context.Context, bktInfo *data.BucketInfo) (*data.NotificationConfiguration, error)

		// Compound methods for optimizations

		// SearchLinkingObject searches link object for corresponding parentID.
		SearchLinkingObject(ctx context.Context, bktInfo *data.BucketInfo, parentID oid.ID) (LinkingObjectSearchResult, error)

		// GetLinkingObject gets linking object.
		GetLinkingObject(ctx context.Context, bktInfo *data.BucketInfo, linkObjID oid.ID) (object.Link, error)

		// GetMultipartParts finds linking object and extracts payload parts (ignoring first and last meta parts) as []object.MeasuredObject.
		GetMultipartParts(ctx context.Context, bktInfo *data.BucketInfo, parentID oid.ID) ([]object.MeasuredObject, string, error)

		// SearchParts search parts metadata.
		SearchParts(ctx context.Context, bktInfo *data.BucketInfo, uploadID string) ([]PartSearchResult, error)
	}

	authAssigner interface {
		WithSessionTokenV2(st session.Token)
	}
)

const (
	tagPrefix = "S3-Tag-"

	AESEncryptionAlgorithm = "AES256"
	AESKeySize             = 32

	PlacementPolicyV1 = 1
)

var (
	// ErrNodeNotFound is returned in case of not found error.
	ErrNodeNotFound = errors.New("not found")

	// ErrNodeAccessDenied is returned in case of access denied error.
	ErrNodeAccessDenied = errors.New("access denied")

	// ErrPartListIsEmpty is returned if no parts available for the upload.
	ErrPartListIsEmpty = errors.New("part list is empty")
)

func (t *VersionedObject) String() string {
	return t.Name + ":" + t.VersionID
}

func (f MsgHandlerFunc) HandleMessage(ctx context.Context, msg *nats.Msg) error {
	return f(ctx, msg)
}

// NewLayer creates an instance of a layer. It checks credentials
// and establishes gRPC connection with the node.
func NewLayer(log *zap.Logger, neoFS NeoFS, config *Config) Client {
	buffers := sync.Pool{}
	buffers.New = func() any {
		b := make([]byte, neoFS.MaxObjectSize())
		return &b
	}

	return &layer{
		neoFS:     neoFS,
		log:       log,
		anonymous: config.Anonymous,
		resolver:  config.Resolver,
		cache:     NewCache(config.Caches),
		buffers:   &buffers,
	}
}

func (n *layer) Initialize(ctx context.Context, c EventListener) error {
	if n.IsNotificationEnabled() {
		return fmt.Errorf("already initialized")
	}

	// todo add notification handlers (e.g. for lifecycles)

	c.Listen(ctx)

	n.ncontroller = c
	return nil
}

func (n *layer) IsNotificationEnabled() bool {
	return n.ncontroller != nil
}

// IsAuthenticatedRequest checks if access box exists in the current request.
func IsAuthenticatedRequest(ctx context.Context) bool {
	_, ok := ctx.Value(api.BoxData).(*accessbox.Box)
	return ok
}

// TimeNow returns client time from request or time.Now().
func TimeNow(ctx context.Context) time.Time {
	if now, ok := ctx.Value(api.ClientTime).(time.Time); ok {
		return now
	}

	return time.Now()
}

// Owner returns owner id from session token v2 or from client owner.
func (n *layer) Owner(ctx context.Context) user.ID {
	bd, ok := ctx.Value(api.BoxData).(*accessbox.Box)
	if !ok || bd == nil || bd.Gate == nil {
		return n.anonymous
	}

	if bd.Gate.SessionTokenV2 != nil {
		return bd.Gate.SessionTokenV2.OriginalIssuer()
	}

	return n.anonymous
}

// Owner returns the owner ID (from session token v2) and the owner's namespace.
func (n *layer) OwnerAndNamespace(ctx context.Context) (user.ID, string) {
	bd, ok := ctx.Value(api.BoxData).(*accessbox.Box)
	if !ok || bd == nil || bd.Gate == nil {
		return n.anonymous, ""
	}

	if bd.Gate.SessionTokenV2 != nil {
		return bd.Gate.SessionTokenV2.OriginalIssuer(), bd.Namespace
	}

	return n.anonymous, ""
}

func (n *layer) prepareAuthParameters(ctx context.Context, prm *PrmAuth, bktOwner user.ID) {
	bd, ok := ctx.Value(api.BoxData).(*accessbox.Box)
	if !ok || bd == nil || bd.Gate == nil {
		return
	}

	if bd.Gate.SessionTokenV2 != nil {
		prm.SessionTokenV2 = bd.Gate.SessionTokenV2
	}
}

func attachTokenToParams(ctx context.Context, bktOwner user.ID, params authAssigner) {
	bd, ok := ctx.Value(api.BoxData).(*accessbox.Box)
	if !ok || bd == nil || bd.Gate == nil {
		return
	}

	if bd.Gate.SessionTokenV2 != nil {
		params.WithSessionTokenV2(*bd.Gate.SessionTokenV2)
	}
}

// GetBucketInfo returns bucket info by name.
func (n *layer) GetBucketInfo(ctx context.Context, name string) (*data.BucketInfo, error) {
	name, err := url.QueryUnescape(name)
	if err != nil {
		return nil, fmt.Errorf("unescape bucket name: %w", err)
	}

	_, namespace := n.OwnerAndNamespace(ctx)

	if bktInfo := n.cache.GetBucket(name, namespace); bktInfo != nil {
		return bktInfo, nil
	}

	containerID, err := n.ResolveBucket(ctx, name, namespace)
	if err != nil {
		n.log.Debug("bucket not found", zap.Error(err))
		return nil, s3errors.GetAPIError(s3errors.ErrNoSuchBucket)
	}

	return n.containerInfo(ctx, containerID, namespace)
}

// GetBucketACL returns bucket acl info by name.
func (n *layer) GetBucketACL(ctx context.Context, bktInfo *data.BucketInfo) (*BucketACL, error) {
	var eACL = n.cache.GetBucketACL(bktInfo.CID)

	if eACL != nil {
		return &BucketACL{Info: bktInfo, EACL: eACL}, nil
	}
	eACL, err := n.GetContainerEACL(ctx, bktInfo.CID)
	if err != nil {
		return nil, fmt.Errorf("get container eacl: %w", err)
	}
	n.cache.PutBucketACL(bktInfo.CID, eACL)

	return &BucketACL{
		Info: bktInfo,
		EACL: eACL,
	}, nil
}

// PutBucketACL puts bucket acl by name.
func (n *layer) PutBucketACL(ctx context.Context, param *PutBucketACLParams) error {
	return n.setContainerEACLTable(ctx, param.BktInfo, param.EACL, param.SessionTokenV2)
}

// ListBuckets returns all user containers. The name of the bucket is a container
// id. Timestamp is omitted since it is not saved in neofs container.
func (n *layer) ListBuckets(ctx context.Context) ([]*data.BucketInfo, error) {
	return n.containerList(ctx)
}

// GetObjectWithPayloadReader returns object head and payload Reader.
func (n *layer) GetObjectWithPayloadReader(ctx context.Context, p *GetObjectWithPayloadReaderParams) (*ObjectWithPayloadReader, error) {
	head, payload, err := n.initObjectReader(ctx, getParams{bktInfo: p.BktInfo, oid: p.Object, rng: p.Range})
	if err != nil {
		if errors.Is(err, ErrObjectOutOfRange) {
			return nil, s3errors.GetAPIError(s3errors.ErrInvalidRange)
		}

		return nil, fmt.Errorf("init object reader: %w", err)
	}

	objInfo, err := objectInfoFromMeta(p.BktInfo, head)
	if err != nil {
		return nil, fmt.Errorf("object info from meta: %w", err)
	}

	return &ObjectWithPayloadReader{
		Head:       head,
		Payload:    payload,
		ObjectInfo: objInfo,
	}, nil
}

// GetObject from storage.
func (n *layer) GetObject(ctx context.Context, p *GetObjectParams) error {
	var params getParams

	params.oid = p.ObjectInfo.ID
	params.bktInfo = p.BucketInfo

	var decReader *encryption.Decrypter
	if p.Encryption.Enabled() {
		var err error

		if p.Part != nil {
			var encRange *encryption.Range
			if p.Range != nil {
				encRange = &encryption.Range{Start: p.Range.Start, End: p.Range.End}
			}

			decReader, err = encryption.NewDecrypter(p.Encryption, uint64(p.Part.Size), encRange)
			if err != nil {
				return fmt.Errorf("creating part decrypter: %w", err)
			}
		} else {
			multipartParts, _, err := n.GetMultipartParts(ctx, p.BucketInfo, p.ObjectInfo.ID)
			if err != nil {
				if !errors.Is(err, ErrLinkingObjectNotFound) {
					return fmt.Errorf("get multipart parts: %w", err)
				}
			}

			decReader, err = getDecrypter(p, multipartParts)
			if err != nil {
				return fmt.Errorf("creating decrypter: %w", err)
			}
		}
		params.rng = NewPayloadRange(decReader.EncryptedOffset(), decReader.EncryptedLength())
	} else {
		if p.Range != nil {
			if p.Range.Start > p.Range.End {
				panic("invalid range")
			}
			params.rng = NewPayloadRange(p.Range.Start, p.Range.End-p.Range.Start+1)
		}
	}

	payload, err := n.initObjectPayloadReader(ctx, params)
	if err != nil {
		return fmt.Errorf("init object payload reader: %w", err)
	}

	var written int64
	if decReader != nil {
		if err = decReader.SetReader(payload); err != nil {
			return fmt.Errorf("set reader to decrypter: %w", err)
		}
		r := io.LimitReader(decReader, int64(decReader.DecryptedLength()))
		written, err = io.Copy(p.Writer, r)
	} else {
		written, err = WritePayload(p.Writer, payload)
	}

	if err != nil {
		if decReader != nil {
			return fmt.Errorf("copy object payload written: '%d', decLength: '%d', params.ln: '%d' : %w", written, decReader.DecryptedLength(), params.rng.Second, err)
		}
		return fmt.Errorf("copy object payload written: '%d': %w", written, err)
	}

	return nil
}

func getDecrypter(p *GetObjectParams, multipartParts []object.MeasuredObject) (*encryption.Decrypter, error) {
	var encRange *encryption.Range
	if p.Range != nil {
		encRange = &encryption.Range{Start: p.Range.Start, End: p.Range.End}
	}

	if len(multipartParts) == 0 {
		return encryption.NewDecrypter(p.Encryption, uint64(p.ObjectInfo.Size), encRange)
	}

	if p.ObjectInfo.EncryptionMeta == nil {
		return nil, fmt.Errorf("missing encryption metadata")
	}
	decryptedObjectSize := uint64(p.ObjectInfo.EncryptionMeta.DecryptedSize)

	sizes := make([]uint64, len(multipartParts))
	for i, part := range multipartParts {
		sizes[i] = uint64(part.ObjectSize())
	}

	return encryption.NewMultipartDecrypter(p.Encryption, decryptedObjectSize, sizes, encRange)
}

// GetObjectInfo returns meta information about the object.
func (n *layer) GetObjectInfo(ctx context.Context, p *HeadObjectParams) (*data.ObjectInfo, error) {
	extendedObjectInfo, err := n.GetExtendedObjectInfo(ctx, p)
	if err != nil {
		return nil, err
	}

	return extendedObjectInfo.ObjectInfo, nil
}

// GetExtendedObjectInfo returns meta information and corresponding info about the object.
func (n *layer) GetExtendedObjectInfo(ctx context.Context, p *HeadObjectParams) (*data.ExtendedObjectInfo, error) {
	var (
		id  oid.ID
		err error
	)

	versions, err := n.searchAllVersionsInNeoFS(ctx, p.BktInfo, p.Object, p.VersionID == data.UnversionedObjectVersionID, false)
	if err != nil {
		if errors.Is(err, ErrNodeNotFound) {
			if len(p.VersionID) == 0 {
				err = s3errors.GetAPIError(s3errors.ErrNoSuchKey)
			} else {
				err = s3errors.GetAPIError(s3errors.ErrNoSuchVersion)
			}
		}
		return nil, err
	}

	if len(p.VersionID) == 0 || p.VersionID == data.UnversionedObjectVersionID {
		if versions[0].IsDeleteMarker {
			if len(p.VersionID) == 0 {
				return nil, s3errors.GetAPIError(s3errors.ErrNoSuchKey)
			}
			return nil, s3errors.GetAPIError(s3errors.ErrNoSuchVersion)
		}

		id = versions[0].ID
	} else {
		var foundVersion *allVersionsSearchResult

		if p.BktInfo.Settings.VersioningEnabled() {
			for _, version := range versions {
				if version.ID.EncodeToString() == p.VersionID {
					foundVersion = &version
					break
				}
			}
		} else {
			// If versioning is not enabled, user "should see" only last version of uploaded object.
			if versions[0].ID.EncodeToString() == p.VersionID {
				foundVersion = &versions[0]
			}
		}

		if foundVersion == nil {
			return nil, s3errors.GetAPIError(s3errors.ErrNoSuchVersion)
		}

		id = foundVersion.ID
	}

	meta, err := n.objectHead(ctx, p.BktInfo, id) // latest version.
	if err != nil {
		return nil, fmt.Errorf("get head failed: %w", err)
	}

	objInfo, err := objectInfoFromMeta(p.BktInfo, meta)
	if err != nil {
		return nil, fmt.Errorf("object info from meta: %w", err)
	}

	extObjInfo := &data.ExtendedObjectInfo{
		ObjectInfo:  objInfo,
		NodeVersion: &data.NodeVersion{},
	}

	reqInfo := api.GetReqInfo(ctx)
	n.log.Debug("get object",
		zap.String("reqId", reqInfo.RequestID),
		zap.String("bucket", p.BktInfo.Name),
		zap.Stringer("cid", p.BktInfo.CID),
		zap.String("object", objInfo.Name),
		zap.Stringer("oid", objInfo.ID))

	return extObjInfo, nil
}

func (n *layer) ComprehensiveObjectInfo(ctx context.Context, p *HeadObjectParams) (*data.ComprehensiveObjectInfo, error) {
	var (
		id            oid.ID
		tagsObjectOID oid.ID
		err           error
		versions      []allVersionsSearchResult

		tagSet         = make(map[string]string)
		lockInfo       *data.LockInfo
		isEmptyVersion = len(p.VersionID) == 0
		isNullVersion  = p.VersionID == data.UnversionedObjectVersionID
		header         *object.Object
	)

	if isEmptyVersion {
		if cached := n.cache.GetObjectByName(n.Owner(ctx), p.BktInfo.CID, p.Object); cached != nil {
			if p.IsBucketVersioningEnabled {
				p.VersionID = cached.ID.String()
			}

			tagSet = maps.Clone(cached.TagSet)
			if tagSet == nil {
				tagSet = make(map[string]string)
			}

			return &data.ComprehensiveObjectInfo{
				ID:           cached.ID,
				TagSet:       tagSet,
				HasTagObject: cached.HasTagObject,
				LockInfo:     cached.LockInfo,
			}, nil
		}
	}

	if isEmptyVersion || isNullVersion {
		versions, tagsObjectOID, lockInfo, err = n.comprehensiveSearchAllVersionsInNeoFS(ctx, p.BktInfo, p.Object)
		if err != nil {
			if errors.Is(err, ErrNodeNotFound) {
				if isEmptyVersion {
					return nil, s3errors.GetAPIError(s3errors.ErrNoSuchKey)
				}

				return nil, s3errors.GetAPIError(s3errors.ErrNoSuchVersion)
			}

			return nil, err
		}

		if isEmptyVersion {
			if versions[0].IsDeleteMarker {
				return nil, s3errors.GetAPIError(s3errors.ErrNoSuchKey)
			}
		}

		id = versions[0].ID

		if p.IsBucketVersioningEnabled {
			p.VersionID = id.String()
		}
	} else {
		if err = id.DecodeString(p.VersionID); err != nil {
			return nil, s3errors.GetAPIError(s3errors.ErrNoSuchVersion)
		}

		if header, err = n.objectHead(ctx, p.BktInfo, id); err != nil {
			if errors.Is(err, apistatus.ErrObjectNotFound) {
				return nil, s3errors.GetAPIError(s3errors.ErrNoSuchVersion)
			}

			return nil, fmt.Errorf("head version %s: %w", p.VersionID, err)
		}

		for _, attr := range header.Attributes() {
			if after, ok := strings.CutPrefix(attr.Key(), s3headers.NeoFSSystemMetadataTagPrefix); ok {
				tagSet[after] = s3headers.DecodeTagValue(attr.Value())
			}
		}

		tagsObjectOID, lockInfo, err = n.searchTagsAndLocksInNeoFS(ctx, p.BktInfo, p.Object, p.VersionID)
		if err != nil {
			return nil, err
		}
	}

	if !tagsObjectOID.IsZero() {
		tagSet, err = n.getTagsByOID(ctx, p.BktInfo, tagsObjectOID)
		if err != nil {
			if !errors.Is(err, ErrNodeNotFound) {
				return nil, fmt.Errorf("get tags: %w", err)
			}
		}
	}

	reqInfo := api.GetReqInfo(ctx)
	n.log.Debug("get object",
		zap.String("reqId", reqInfo.RequestID),
		zap.String("bucket", p.BktInfo.Name),
		zap.Stringer("cid", p.BktInfo.CID),
		zap.String("object", p.Object),
		zap.Stringer("oid", id))

	var objInfo *data.ObjectInfo
	if header != nil {
		objInfo, err = objectInfoFromMeta(p.BktInfo, header)
		if err != nil {
			return nil, fmt.Errorf("object info from meta: %w", err)
		}
	}

	if isEmptyVersion {
		n.cache.PutObjectByName(n.Owner(ctx), p.BktInfo.CID, p.Object, &data.ComprehensiveObjectInfo{
			ID:           id,
			TagSet:       maps.Clone(tagSet),
			HasTagObject: !tagsObjectOID.IsZero(),
			LockInfo:     lockInfo,
		})
	}

	return &data.ComprehensiveObjectInfo{
		ID:           id,
		TagSet:       tagSet,
		HasTagObject: !tagsObjectOID.IsZero(),
		LockInfo:     lockInfo,
		ObjectInfo:   objInfo,
	}, nil
}

// GetIDForVersioningContainer returns actual oid.ID for object in versioned container.
func (n *layer) GetIDForVersioningContainer(ctx context.Context, p *ShortInfoParams) (oid.ID, error) {
	id, _, err := n.getIDForVersioningContainer(ctx, p, false)
	return id, err
}

// getIDForVersioningContainer returns actual oid.ID for object in versioned container.
// If withTagObjects is set, IDs of tag meta objects of the returned version are
// fetched by the same search and returned as well.
func (n *layer) getIDForVersioningContainer(ctx context.Context, p *ShortInfoParams, withTagObjects bool) (oid.ID, []oid.ID, error) {
	var (
		filters             = make(object.SearchFilters, 0, 3)
		returningAttributes = []string{
			object.AttributeFilePath,
			object.AttributeTimestamp,
			s3headers.AttributeDeleteMarker,
		}

		opts client.SearchObjectsOptions
	)

	if withTagObjects {
		returningAttributes = append(returningAttributes, s3headers.MetaType, object.AttributeAssociatedObject)
	}

	attachTokenToParams(ctx, p.Owner, &opts)

	filters.AddFilter(object.AttributeFilePath, p.Object, object.MatchStringEqual)
	filters.AddTypeFilter(object.MatchStringEqual, object.TypeRegular)
	if !withTagObjects {
		filters.AddFilter(s3headers.MetaType, "", object.MatchNotPresent)
	}

	if !p.FindNullVersion {
		filters.AddFilter(s3headers.AttributeVersioningState, data.VersioningEnabled, object.MatchStringEqual)
	}

	ids, err := n.neoFS.SearchObjectsV2(ctx, p.CID, filters, returningAttributes, opts)
	if err != nil {
		if errors.Is(err, apistatus.ErrObjectAccessDenied) {
			return oid.ID{}, nil, s3errors.GetAPIError(s3errors.ErrAccessDenied)
		}

		return oid.ID{}, nil, fmt.Errorf("search objects: %w", err)
	}

	if len(ids) == 0 {
		return oid.ID{}, nil, ErrNodeNotFound
	}

	var (
		searchResults   = make([]versioningContainerIDSearchResult, 0, len(ids))
		tagIDsByVersion = make(map[string][]oid.ID)
	)

	for _, item := range ids {
		if withTagObjects {
			switch item.Attributes[3] {
			case s3headers.TypeTags:
				tagIDsByVersion[item.Attributes[4]] = append(tagIDsByVersion[item.Attributes[4]], item.ID)
				continue
			case "":
				// the object itself.
			default:
				// skip other meta objects, e.g. locks.
				continue
			}
		}

		var psr = versioningContainerIDSearchResult{
			ID:       item.ID,
			FilePath: item.Attributes[0],
		}

		if item.Attributes[1] != "" {
			psr.CreationTimestamp, err = strconv.ParseInt(item.Attributes[1], 10, 64)
			if err != nil {
				return oid.ID{}, nil, fmt.Errorf("invalid creation timestamp %s: %w", item.Attributes[1], err)
			}
		}

		psr.IsDeleteMarker = item.Attributes[2] != ""

		searchResults = append(searchResults, psr)
	}

	if len(searchResults) == 0 {
		return oid.ID{}, nil, ErrNodeNotFound
	}

	sortFunc := func(a, b versioningContainerIDSearchResult) int {
		if c := cmp.Compare(b.CreationTimestamp, a.CreationTimestamp); c != 0 { // reverse order.
			return c
		}

		// It is a temporary decision. We can't figure out what object was first and what the second right now.
		return b.ID.Compare(a.ID) // reverse order.
	}

	slices.SortFunc(searchResults, sortFunc)

	if searchResults[0].IsDeleteMarker {
		return oid.ID{}, nil, ErrNodeNotFound
	}

	id := searchResults[0].ID

	return id, tagIDsByVersion[id.EncodeToString()], nil
}

// CopyObject from one bucket into another bucket.
func (n *layer) CopyObject(ctx context.Context, p *CopyObjectParams) (*data.ExtendedObjectInfo, error) {
	pr, pw := io.Pipe()

	go func() {
		err := n.GetObject(ctx, &GetObjectParams{
			ObjectInfo: p.SrcObject,
			Writer:     pw,
			Range:      p.Range,
			BucketInfo: p.ScrBktInfo,
			Encryption: p.Encryption,
		})

		if err = pw.CloseWithError(err); err != nil {
			n.log.Error("could not get object", zap.Error(err))
		}
	}()

	return n.PutObject(ctx, &PutObjectParams{
		BktInfo:    p.DstBktInfo,
		Object:     p.DstObject,
		Size:       p.SrcSize,
		Reader:     pr,
		Header:     p.Header,
		Encryption: p.Encryption,
	})
}

func (n *layer) deleteObject(ctx context.Context, bkt *data.BucketInfo, settings *data.BucketSettings, obj *VersionedObject) *VersionedObject {
	// Specific version ID passed, drop it.
	if len(obj.VersionID) > 0 && obj.VersionID != data.UnversionedObjectVersionID {
		// Simple single ID deletion.
		var deleteOID oid.ID

		if err := deleteOID.DecodeString(obj.VersionID); err != nil {
			obj.Error = fmt.Errorf("decode version: %w", err)
			return obj
		}

		if obj.Error = n.objectDelete(ctx, bkt, deleteOID); obj.Error != nil {
			return obj
		}

		n.cache.DeleteObjectName(bkt.CID, obj.Name)

		ov := ObjectVersion{
			BktInfo:    bkt,
			ObjectName: obj.Name,
			VersionID:  obj.VersionID,
		}

		if err := n.DeleteObjectMetaFiles(ctx, &ov); err != nil {
			// only log
			n.log.Warn(
				"couldn't delete object meta files",
				zap.Error(err),
				zap.Stringer("cid", bkt.CID),
				zap.String("object", obj.Name),
				zap.String("version", obj.VersionID),
			)
		}

		return obj
	}

	if settings.VersioningEnabled() && len(obj.VersionID) == 0 {
		// No version specified -> add deletion marker.
		var markerOID oid.ID
		markerOID, obj.Error = n.putDeleteMarker(ctx, bkt, obj.Name)
		obj.DeleteMarkVersion = markerOID.EncodeToString()

		n.cache.DeleteObjectName(bkt.CID, obj.Name)
		return obj
	}

	versions, err := n.searchEverythingForRemove(ctx, bkt, obj.Name, settings.VersioningEnabled() || settings.VersioningSuspended())
	if err != nil {
		if errors.Is(err, ErrNodeNotFound) {
			obj.Error = nil
		} else {
			obj.Error = fmt.Errorf("search versions: %w", err)
		}

		return obj
	}

	for _, id := range versions {
		if obj.Error = n.objectDelete(ctx, bkt, id); obj.Error != nil {
			if errors.Is(obj.Error, apistatus.ErrObjectAlreadyRemoved) {
				obj.Error = nil
				continue
			}

			// only log.
			n.log.Error(
				"could not delete object",
				zap.Error(obj.Error),
				zap.Stringer("oid", id),
				zap.Stringer("cid", bkt.CID),
				zap.String("object", obj.Name),
			)
		}
	}
	if settings.VersioningSuspended() {
		// Return unversioned ID.
		obj.VersionID = data.UnversionedObjectVersionID
	}
	n.cache.DeleteObjectName(bkt.CID, obj.Name)

	return obj
}

func (n *layer) DropObjectNameCache(bktInfo *data.BucketInfo, objName string) {
	n.cache.DeleteObjectName(bktInfo.CID, objName)
}

// IsErrObjectGone checks whether err means that the object no longer exists.
func IsErrObjectGone(err error) bool {
	return errors.Is(err, apistatus.ErrObjectNotFound) || errors.Is(err, apistatus.ErrObjectAlreadyRemoved)
}

// DeleteObjects from the storage.
func (n *layer) DeleteObjects(ctx context.Context, p *DeleteObjectParams) []*VersionedObject {
	var nextFailed = len(p.Objects)

	for i, obj := range p.Objects {
		p.Objects[i] = n.deleteObject(ctx, p.BktInfo, p.Settings, obj)
		if ctx.Err() != nil { // Trying other objects won't help.
			nextFailed = i + 1
			break
		}
	}

	for ; nextFailed < len(p.Objects); nextFailed++ {
		p.Objects[nextFailed].Error = ctx.Err()
	}

	return p.Objects
}

func (n *layer) CreateBucket(ctx context.Context, p *CreateBucketParams) (*data.BucketInfo, error) {
	bktInfo, err := n.GetBucketInfo(ctx, p.Name)
	if err != nil {
		if s3errors.IsS3Error(err, s3errors.ErrNoSuchBucket) {
			return n.createContainer(ctx, p)
		}
		return nil, err
	}

	if p.SessionTokenV2 != nil && (*p.SessionTokenV2).OriginalIssuer() == bktInfo.Owner {
		return nil, s3errors.GetAPIError(s3errors.ErrBucketAlreadyOwnedByYou)
	}

	return nil, s3errors.GetAPIError(s3errors.ErrBucketAlreadyExists)
}

func (n *layer) ResolveBucket(ctx context.Context, name, namespace string) (cid.ID, error) {
	cnrID, err := cid.DecodeString(name)
	if err != nil {
		if cnrID, err = n.resolver.ResolveCID(ctx, name, namespace); err != nil {
			return cid.ID{}, err
		}

		reqInfo := api.GetReqInfo(ctx)
		n.log.Info("resolve bucket", zap.String("reqId", reqInfo.RequestID), zap.String("bucket", name), zap.Stringer("cid", cnrID))
	}

	return cnrID, nil
}

func (n *layer) DeleteBucket(ctx context.Context, p *DeleteBucketParams) error {
	var (
		filters = make(object.SearchFilters, 0, 2)
		opts    client.SearchObjectsOptions
	)

	opts.SetCount(1) // Enough for the purpose.
	attachTokenToParams(ctx, p.BktInfo.Owner, &opts)

	filters.AddTypeFilter(object.MatchStringEqual, object.TypeRegular)
	filters.AddFilter(s3headers.MetaType, "", object.MatchNotPresent)

	objects, err := n.neoFS.SearchObjectsV2(ctx, p.BktInfo.CID, filters, []string{object.FilterType}, opts)
	if err != nil {
		return err
	}

	// there are only Regular objects in slice.
	if len(objects) != 0 {
		return s3errors.GetAPIError(s3errors.ErrBucketNotEmpty)
	}

	n.cache.DeleteBucket(p.BktInfo.Name, p.BktInfo.Namespace)
	return n.neoFS.DeleteContainer(ctx, p.BktInfo.CID, p.SessionTokenV2)
}

func (n *layer) putDeleteMarker(ctx context.Context, bktInfo *data.BucketInfo, objectName string) (oid.ID, error) {
	var (
		ts     = strconv.FormatInt(time.Now().Unix(), 10)
		params = PutObjectParams{
			BktInfo: bktInfo,
			Object:  objectName,
			Reader:  bytes.NewReader(nil),
			Header: map[string]string{
				s3headers.AttributeDeleteMarker: ts,
			},
		}
	)

	extendedObjectInfo, err := n.PutObject(ctx, &params)
	if err != nil {
		return oid.ID{}, fmt.Errorf("save delete marker object: %w", err)
	}

	return extendedObjectInfo.ObjectInfo.ID, nil
}

// SearchLinkingObject searches link object for corresponding parentID.
func (n *layer) SearchLinkingObject(ctx context.Context, bktInfo *data.BucketInfo, parentID oid.ID) (LinkingObjectSearchResult, error) {
	var (
		opts                client.SearchObjectsOptions
		filters             = make(object.SearchFilters, 0, 3)
		returningAttributes = []string{
			object.FilterParentID,
			s3headers.MultipartUpload,
		}
	)

	opts.SetCount(1)
	attachTokenToParams(ctx, bktInfo.Owner, &opts)

	filters.AddParentIDFilter(object.MatchStringEqual, parentID)
	filters.AddTypeFilter(object.MatchStringEqual, object.TypeLink)

	searchResultItems, err := n.neoFS.SearchObjectsV2(ctx, bktInfo.CID, filters, returningAttributes, opts)
	if err != nil {
		if errors.Is(err, apistatus.ErrObjectAccessDenied) {
			return LinkingObjectSearchResult{}, s3errors.GetAPIError(s3errors.ErrAccessDenied)
		}

		return LinkingObjectSearchResult{}, fmt.Errorf("search object version: %w", err)
	}

	// No results or empty UploadID.
	if len(searchResultItems) == 0 || searchResultItems[0].Attributes[1] == "" {
		return LinkingObjectSearchResult{}, nil
	}

	var psr = LinkingObjectSearchResult{
		ID:              searchResultItems[0].ID,
		MultipartUpload: searchResultItems[0].Attributes[1],
	}

	return psr, nil
}

// GetLinkingObject gets linking object.
func (n *layer) GetLinkingObject(ctx context.Context, bktInfo *data.BucketInfo, linkObjID oid.ID) (object.Link, error) {
	pl, err := n.GetObjectWithPayloadReader(ctx, &GetObjectWithPayloadReaderParams{
		Owner:   bktInfo.Owner,
		BktInfo: bktInfo,
		Object:  linkObjID,
	})

	if err != nil {
		return object.Link{}, err
	}

	raw, err := io.ReadAll(pl.Payload)
	if err != nil {
		return object.Link{}, err
	}

	var link object.Link
	if err = link.Unmarshal(raw); err != nil {
		return object.Link{}, err
	}

	return link, nil
}

// SearchLinkingObject searches link object for corresponding parentID.
func (n *layer) SearchParts(ctx context.Context, bktInfo *data.BucketInfo, uploadID string) ([]PartSearchResult, error) {
	var (
		opts                client.SearchObjectsOptions
		filters             = make(object.SearchFilters, 0, 2)
		returningAttributes = []string{
			s3headers.MultipartUpload,
			object.AttributeTimestamp,
			object.FilterPayloadChecksum,
			s3headers.MultipartPartNumber,
		}
	)

	attachTokenToParams(ctx, bktInfo.Owner, &opts)

	filters.AddFilter(s3headers.MultipartUpload, uploadID, object.MatchStringEqual)
	filters.AddTypeFilter(object.MatchStringEqual, object.TypeRegular)

	searchResultItems, err := n.neoFS.SearchObjectsV2(ctx, bktInfo.CID, filters, returningAttributes, opts)
	if err != nil {
		if errors.Is(err, apistatus.ErrObjectAccessDenied) {
			return nil, s3errors.GetAPIError(s3errors.ErrAccessDenied)
		}

		return nil, fmt.Errorf("search object version: %w", err)
	}

	if len(searchResultItems) == 0 {
		return nil, nil
	}

	var searchResults = make([]PartSearchResult, 0, len(searchResultItems))

	for _, item := range searchResultItems {
		var psr = PartSearchResult{
			ID:       item.ID,
			Checksum: item.Attributes[2],
		}

		if item.Attributes[1] != "" {
			psr.CreationTimestamp, err = strconv.ParseInt(item.Attributes[1], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid creation timestamp %s: %w", item.Attributes[1], err)
			}
		}

		if item.Attributes[3] != "" {
			psr.PartNumber, err = strconv.ParseInt(item.Attributes[3], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid part number %s: %w", item.Attributes[3], err)
			}
		}

		searchResults = append(searchResults, psr)
	}

	sortFunc := func(a, b PartSearchResult) int {
		if c := cmp.Compare(a.PartNumber, b.PartNumber); c != 0 { // direct order
			return c
		}

		return cmp.Compare(b.CreationTimestamp, a.CreationTimestamp) // revese order
	}

	slices.SortFunc(searchResults, sortFunc)

	return searchResults, nil
}
