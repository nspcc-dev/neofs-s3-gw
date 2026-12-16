package layer

import (
	"context"
	"errors"
	"fmt"
	"hash"
	"io"
	"time"

	"github.com/nspcc-dev/neofs-sdk-go/client"
	"github.com/nspcc-dev/neofs-sdk-go/container"
	"github.com/nspcc-dev/neofs-sdk-go/container/acl"
	cid "github.com/nspcc-dev/neofs-sdk-go/container/id"
	neofscrypto "github.com/nspcc-dev/neofs-sdk-go/crypto"
	"github.com/nspcc-dev/neofs-sdk-go/eacl"
	"github.com/nspcc-dev/neofs-sdk-go/netmap"
	"github.com/nspcc-dev/neofs-sdk-go/object"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/nspcc-dev/neofs-sdk-go/user"
)

// PrmContainerCreate groups parameters of NeoFS.CreateContainer operation.
type PrmContainerCreate struct {
	// NeoFS identifier of the container creator.
	Creator user.ID

	// Container placement policy.
	Policy PlacementPolicy

	// Name for the container.
	Name string

	// CreationTime value for Timestamp attribute
	CreationTime time.Time

	// Token of the container's creation session. Nil means session absence.
	SessionTokenV2 *session.Token

	// Basic ACL of the container.
	BasicACL acl.Basic

	// Attributes for optional parameters.
	AdditionalAttributes [][2]string

	// Namespace for bucket.
	Namespace string
}

// ContainerPutExecutor puts container.
type ContainerPutExecutor interface {
	ContainerPut(ctx context.Context, cont container.Container, signer neofscrypto.Signer, prm client.PrmContainerPut) (cid.ID, error)
}

// PrmAuth groups authentication parameters for the NeoFS operation.
type PrmAuth struct {
	SessionTokenV2 *session.Token
}

// PayloadRangeMode identifies the type of range.
type PayloadRangeMode uint8

const (
	// PayloadRangeNone means no range, full object.
	PayloadRangeNone PayloadRangeMode = iota
	// PayloadRangeOffsetLength interprets values as offset and length.
	PayloadRangeOffsetLength
	// PayloadRangeBounds interprets a byte range from first to last, inclusive.
	PayloadRangeBounds
	// PayloadRangeFrom interprets a byte range from first to the end of the payload.
	PayloadRangeFrom
	// PayloadRangeSuffix interprets the last length bytes of the payload.
	PayloadRangeSuffix
)

// ErrObjectOutOfRange is returned when the requested payload range can not be satisfied.
var ErrObjectOutOfRange = errors.New("out of range")

// PayloadRange describes a payload range independently of its full length. The
// zero value corresponds to the full payload.
type PayloadRange struct {
	First  uint64
	Second uint64
	Mode   PayloadRangeMode
}

// NewPayloadRange returns an offset-length payload range.
func NewPayloadRange(off, ln uint64) PayloadRange {
	return PayloadRange{First: off, Second: ln, Mode: PayloadRangeOffsetLength}
}

// NewPayloadRangeBounds returns a payload range with inclusive bounds, it
// corresponds to the "bytes=first-last" HTTP range.
func NewPayloadRangeBounds(first, last uint64) PayloadRange {
	return PayloadRange{First: first, Second: last, Mode: PayloadRangeBounds}
}

// NewPayloadRangeFrom returns a payload range from first to the payload end, it
// corresponds to the "bytes=first-" HTTP range.
func NewPayloadRangeFrom(first uint64) PayloadRange {
	return PayloadRange{First: first, Mode: PayloadRangeFrom}
}

// NewPayloadRangeSuffix returns a payload suffix range of the given length, it
// corresponds to the "bytes=-length" HTTP range.
func NewPayloadRangeSuffix(ln uint64) PayloadRange {
	return PayloadRange{First: ln, Mode: PayloadRangeSuffix}
}

// IsSet reports whether the range is configured.
func (r PayloadRange) IsSet() bool {
	return r.Mode != PayloadRangeNone
}

// Resolve converts the range into offset-length form using the full payload
// length and validates the result.
func (r PayloadRange) Resolve(payloadLen uint64) (uint64, uint64, error) {
	var off, ln uint64

	switch r.Mode {
	case PayloadRangeNone:
		ln = payloadLen
	case PayloadRangeOffsetLength:
		off, ln = r.First, r.Second
		if ln == 0 {
			if off != 0 {
				return 0, 0, ErrObjectOutOfRange
			}
			ln = payloadLen
		}
	case PayloadRangeBounds:
		if r.First > r.Second || r.First >= payloadLen {
			return 0, 0, ErrObjectOutOfRange
		}
		last := min(r.Second, payloadLen-1)
		off, ln = r.First, last-r.First+1
	case PayloadRangeFrom:
		if r.First >= payloadLen {
			return 0, 0, ErrObjectOutOfRange
		}
		off, ln = r.First, payloadLen-r.First
	case PayloadRangeSuffix:
		if r.First == 0 {
			return 0, 0, ErrObjectOutOfRange
		}
		ln = min(r.First, payloadLen)
		off = payloadLen - ln
	default:
		return 0, 0, fmt.Errorf("unsupported payload range mode %d", r.Mode)
	}

	if ln != 0 && (off >= payloadLen || payloadLen-off < ln) {
		return 0, 0, ErrObjectOutOfRange
	}

	return off, ln, nil
}

// PrmObjectRead groups parameters of NeoFS.ReadObject operation.
type PrmObjectRead struct {
	// Authentication parameters.
	PrmAuth

	// Container to read the object header from.
	Container cid.ID

	// ID of the object for which to read the header.
	Object oid.ID

	// Flag to read object header.
	WithHeader bool

	// Flag to read object payload. False overlaps payload range.
	WithPayload bool

	// Range of the object payload to be read. Zero value means full payload.
	PayloadRange PayloadRange
}

// GetObject groups parameters of NeoFS.ReadObject operation.
type GetObject struct {
	// Authentication parameters.
	PrmAuth

	// Container to read the object header from.
	Container cid.ID

	// ID of the object for which to read the header.
	Object oid.ID
}

// PayloadReadCloser is a streaming object payload reader with direct write support.
type PayloadReadCloser interface {
	io.ReadCloser
	io.WriterTo
}

// WritePayload writes the rest of the payload to w via [io.ReaderFrom] if
// possible. HTTP responses need this for vectored writes.
func WritePayload(w io.Writer, payload PayloadReadCloser) (int64, error) {
	if rf, ok := w.(io.ReaderFrom); ok {
		return rf.ReadFrom(payload)
	}
	return payload.WriteTo(w)
}

// ObjectPart represents partially read NeoFS object.
type ObjectPart struct {
	// Object header with optional in-memory payload part.
	Head *object.Object

	// Object payload part encapsulated in a streaming primitive.
	// Returns ErrAccessDenied on read access violation.
	Payload PayloadReadCloser
}

// PrmObjectCreate groups parameters of NeoFS.CreateObject operation.
type PrmObjectCreate struct {
	// Authentication parameters.
	PrmAuth

	// Container to store the object.
	Container cid.ID

	// NeoFS identifier of the object creator.
	Creator user.ID

	// Key-value object attributes.
	Attributes map[string]string

	// Value for Timestamp attribute (optional).
	CreationTime time.Time

	// Object expiration time (optional).
	ExpirationTime time.Time

	// ID to lock (optional).
	Locked oid.ID

	// Full payload size.
	PayloadSize uint64

	// Associated filepath (optional).
	Filepath string

	// Container revision to pin for the request. Zero means no pin.
	ContainerRevision uint64

	// Object payload encapsulated in io.Reader primitive.
	Payload io.Reader

	Multipart *Multipart
}

// MultipartHashes describe hash collection for multipart uploads.
type MultipartHashes struct {
	// Hash contains hash for the payload of the whole "big" multipart uploaded object.
	Hash hash.Hash
}

// Multipart contains info for local object slicing inside s3-gate during multipart upload operation.
type Multipart struct {
	// MultipartHashes contains hashes for the multipart object payload calculation (optional).
	MultipartHashes *MultipartHashes
	// SplitPreviousID contains [oid.ID] of previous object in chain (optional).
	SplitPreviousID *oid.ID
	// SplitFirstID contains [oid.ID] of the first object in chain (The first object has nil here).
	SplitFirstID *oid.ID
	// HeaderObject is a virtual representation of complete multipart object (optional). It is used to set Parent in
	// linking object.
	HeaderObject *object.Object
	// Link contains info for linking object.
	Link *object.Link
	// PayloadHash contains precalculated hash for object.
	PayloadHash hash.Hash
	// Storage policy of the container to upload data into. Ignored if Link is set.
	ContainerPolicy netmap.PlacementPolicy
}

// PrmObjectDelete groups parameters of NeoFS.DeleteObject operation.
type PrmObjectDelete struct {
	// Authentication parameters.
	PrmAuth

	// Container to delete the object from.
	Container cid.ID

	// Identifier of the removed object.
	Object oid.ID
}

// ErrAccessDenied is returned from NeoFS in case of access violation.
var ErrAccessDenied = errors.New("access denied")

// ErrMetaEmptyParameterValue describes situation when meta parameter was passed but with empty value.
var ErrMetaEmptyParameterValue = errors.New("meta empty parameter value")

// ErrTooManyObjectForDeletion is returned if user is trying to delete to many objects per request.
var ErrTooManyObjectForDeletion = errors.New("to many objects for deletion")

// ErrDecodeUserID is returned if [user.ID] decode failed.
var ErrDecodeUserID = errors.New("decode user.ID failed")

// ErrInapplicablePolicy is returned if the placement policy can't be satisfied by the current network map.
var ErrInapplicablePolicy = errors.New("inapplicable placement policy")

// ErrStaleBucketInfo is returned when an object write was into container, which
// state is changed. It is only returned if the object payload is still untouched.
var ErrStaleBucketInfo = errors.New("stale bucket info")

// NeoFS represents virtual connection to NeoFS network.
type NeoFS interface {
	// CreateContainer creates and saves parameterized container in NeoFS.
	// It sets 'Timestamp' attribute to the current time.
	// It returns the ID of the saved container.
	//
	// Created container follows basic ACL passed, EACL is passed as well if set.
	//
	// It returns exactly one non-zero value. It returns any error encountered which
	// prevented the container from being created.
	CreateContainer(context.Context, PrmContainerCreate, eacl.Table) (cid.ID, error)

	// Container reads a container from NeoFS by ID.
	//
	// It returns exactly one non-nil value. It returns any error encountered which
	// prevented the container from being read.
	Container(context.Context, cid.ID) (*container.Container, error)

	// UserContainers reads a list of the containers owned by the specified user.
	//
	// It returns exactly one non-nil value. It returns any error encountered which
	// prevented the containers from being listed.
	UserContainers(context.Context, user.ID) ([]cid.ID, error)

	// SetContainerEACL saves the eACL table of the container in NeoFS. The
	// extended ACL is modified within session if session token is not nil.
	// The request is pinned to the given container revision, which must be
	// positive.
	//
	// It returns any error encountered which prevented the eACL from being saved.
	SetContainerEACL(context.Context, eacl.Table, *session.Token, uint64) error

	// ContainerEACL reads the container eACL from NeoFS by the container ID.
	//
	// It returns exactly one non-nil value. It returns any error encountered which
	// prevented the eACL from being read.
	ContainerEACL(context.Context, cid.ID) (*eacl.Table, error)

	// DeleteContainer marks the container to be removed from NeoFS by ID.
	// Request is sent within session if the session token is specified.
	// Successful return does not guarantee actual removal.
	//
	// It returns any error encountered which prevented the removal request from being sent.
	DeleteContainer(context.Context, cid.ID, *session.Token) error

	// ReadObject reads a part of the object from the NeoFS container by identifier.
	// Exact part is returned according to the parameters:
	//   * with header only: empty payload (both in-mem and reader parts are nil);
	//   * with payload only: header is nil (zero range means full payload);
	//   * with header and payload: full in-mem object, payload reader is nil.
	//
	// WithHeader or WithPayload is true.
	//
	// It returns ErrObjectOutOfRange if the requested range is unsatisfiable.
	//
	// Payload reader should be closed if it is no longer needed.
	//
	// It returns ErrAccessDenied on read access violation.
	//
	// It returns exactly one non-nil value. It returns any error encountered which
	// prevented the object header from being read.
	ReadObject(context.Context, PrmObjectRead) (*ObjectPart, error)

	// CreateObject creates and saves a parameterized object in the NeoFS container.
	// It sets 'Timestamp' attribute to the current time.
	// It returns the ID of the saved object.
	//
	// Creation time should be written into the object (UTC).
	//
	// It returns ErrAccessDenied on write access violation.
	//
	// It returns exactly one non-zero value. It returns any error encountered which
	// prevented the container from being created.
	CreateObject(context.Context, PrmObjectCreate) (oid.ID, error)

	// FinalizeObjectWithPayloadChecksums fills and signs header object for complete multipart object.
	FinalizeObjectWithPayloadChecksums(context.Context, object.Object, hash.Hash, uint64) (*object.Object, error)

	// DeleteObject marks the object to be removed from the NeoFS container by identifier.
	// Successful return does not guarantee actual removal.
	//
	// It returns ErrAccessDenied on remove access violation.
	//
	// It returns any error encountered which prevented the removal request from being sent.
	DeleteObject(context.Context, PrmObjectDelete) error

	// MaxObjectSize returns configured payload size limit for object slicing when enabled.
	MaxObjectSize() int64

	// CurrentEpoch returns current epoch.
	CurrentEpoch() uint64

	// SearchObjectsV2 searches objects with corresponding filters and return objectID with requested attributes.
	//
	// It returns ErrAccessDenied on search access violation.
	SearchObjectsV2(context.Context, cid.ID, object.SearchFilters, []string, client.SearchObjectsOptions) ([]client.SearchResultItem, error)

	// SearchObjectsV2WithCursor searches objects with corresponding filters and return objectID with requested attributes. It uses cursor to start from required point.
	//
	// It returns ErrAccessDenied on search access violation.
	SearchObjectsV2WithCursor(ctx context.Context, cid cid.ID, filters object.SearchFilters, attributes []string, cursor string, opts client.SearchObjectsOptions) ([]client.SearchResultItem, string, error)

	// SetContainerAttribute sets corresponding container attribute. It requires session token with VerbContainerSetAttribute verb.
	// The container must be at cnrRevision, otherwise apistatus.ErrContainerRevisionMismatch is returned.
	SetContainerAttribute(ctx context.Context, cid cid.ID, attributeName, attributeValue string, sessionTokenV2 *session.Token, cnrRevision uint64) error

	// RemoveContainerAttribute removes corresponding container attribute. It requires session token with VerbContainerRemoveAttribute verb.
	// The container must be at cnrRevision, otherwise apistatus.ErrContainerRevisionMismatch is returned.
	RemoveContainerAttribute(ctx context.Context, cid cid.ID, attributeName string, sessionTokenV2 *session.Token, cnrRevision uint64) error
}

// WritePayload writes bts to each available hash.
func (h *MultipartHashes) WritePayload(bts []byte) error {
	for _, hash := range []hash.Hash{h.Hash} {
		if hash == nil {
			continue
		}

		if _, err := hash.Write(bts); err != nil {
			return fmt.Errorf("write hash: %w", err)
		}
	}

	return nil
}
