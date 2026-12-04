package layer

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nspcc-dev/neofs-s3-gw/api"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3headers"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	"github.com/nspcc-dev/neofs-sdk-go/checksum"
	"github.com/nspcc-dev/neofs-sdk-go/client"
	apistatus "github.com/nspcc-dev/neofs-sdk-go/client/status"
	"github.com/nspcc-dev/neofs-sdk-go/container"
	cid "github.com/nspcc-dev/neofs-sdk-go/container/id"
	neofscrypto "github.com/nspcc-dev/neofs-sdk-go/crypto"
	"github.com/nspcc-dev/neofs-sdk-go/eacl"
	"github.com/nspcc-dev/neofs-sdk-go/object"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/nspcc-dev/neofs-sdk-go/user"
)

type TestNeoFS struct {
	NeoFS

	objectsMutex *sync.RWMutex
	objects      map[string]*object.Object
	containers   map[string]*container.Container
	eaclTables   map[string]*eacl.Table
	currentEpoch uint64
	currentTime  int64
	signer       neofscrypto.Signer
	readCounter  atomic.Int64

	searchRevisionMismatch int
	maxObjectSize          int64
}

// SetMaxObjectSize overrides the default 64 MB object size limit.
func (t *TestNeoFS) SetMaxObjectSize(size int64) {
	t.maxObjectSize = size
}

func (t *TestNeoFS) SetSearchRevisionMismatch(n int) {
	t.searchRevisionMismatch = n
}

// containerRevision returns the revision of the stored container, zero for an
// unknown one.
func (t *TestNeoFS) containerRevision(id cid.ID) uint64 {
	cnr, ok := t.containers[id.EncodeToString()]
	if !ok {
		return 0
	}

	return cnr.Revision()
}

func (t *TestNeoFS) setContainerRevision(cnr *container.Container, revision uint64) {
	m := cnr.ProtoMessage()
	m.Revision = revision

	// Test containers often carry an empty placement policy, which does not pass
	// decoding. It is dropped for the round trip and put back afterwards.
	policy := cnr.PlacementPolicy()
	m.PlacementPolicy = nil

	b := make([]byte, m.MarshaledSize())
	m.MarshalStable(b)

	if err := cnr.Unmarshal(b); err != nil {
		panic(fmt.Errorf("set container revision: %w", err))
	}

	cnr.SetPlacementPolicy(policy)
}

func (t *TestNeoFS) ReadObjectCalls() int64 {
	return t.readCounter.Load()
}

type mockPayloadReadCloser struct {
	io.Reader
}

func (m mockPayloadReadCloser) Close() error {
	return nil
}

func (m mockPayloadReadCloser) WriteTo(w io.Writer) (int64, error) {
	if wt, ok := m.Reader.(io.WriterTo); ok {
		return wt.WriteTo(w)
	}

	return io.Copy(w, m.Reader)
}

type searchedItem struct {
	SearchResultItem client.SearchResultItem
	FilePath         string
}

const (
	objectNonceSize = 8
)

func NewTestNeoFS(signer neofscrypto.Signer) *TestNeoFS {
	return &TestNeoFS{
		objectsMutex: &sync.RWMutex{},
		objects:      make(map[string]*object.Object),
		containers:   make(map[string]*container.Container),
		eaclTables:   make(map[string]*eacl.Table),
		currentTime:  time.Now().Unix(),
		signer:       signer,
	}
}

func (t *TestNeoFS) CurrentEpoch() uint64 {
	return t.currentEpoch
}

func (t *TestNeoFS) Objects() []*object.Object {
	t.objectsMutex.RLock()
	defer t.objectsMutex.RUnlock()
	res := make([]*object.Object, 0, len(t.objects))

	for _, obj := range t.objects {
		res = append(res, obj)
	}

	return res
}

func (t *TestNeoFS) AddObject(key string, obj *object.Object) {
	t.objectsMutex.Lock()
	t.objects[key] = obj
	t.objectsMutex.Unlock()
}

func (t *TestNeoFS) ContainerID(name, namespace string) (cid.ID, error) {
	for id, cnr := range t.containers {
		if dom := cnr.ReadDomain(); namespace != "" {
			if dom.Name() == name+"."+namespace {
				return cid.DecodeString(id)
			}
		}

		if cnr.Name() == name {
			return cid.DecodeString(id)
		}
	}
	return cid.ID{}, fmt.Errorf("not found")
}

func (t *TestNeoFS) CreateContainer(ctx context.Context, prm PrmContainerCreate, table eacl.Table) (cid.ID, error) {
	var cnr container.Container
	cnr.Init()
	cnr.SetOwner(prm.Creator)
	cnr.SetPlacementPolicy(prm.Policy.Placement)
	cnr.SetBasicACL(prm.BasicACL)

	creationTime := prm.CreationTime
	if creationTime.IsZero() {
		creationTime = time.Now()
	}
	cnr.SetCreationTime(creationTime)

	if prm.Name != "" {
		var (
			d    container.Domain
			name = prm.Name
		)

		if prm.Namespace != "" {
			name = prm.Name + "." + prm.Namespace
		}

		d.SetName(name)

		cnr.WriteDomain(d)
		cnr.SetName(prm.Name)
	}

	for i := range prm.AdditionalAttributes {
		cnr.SetAttribute(prm.AdditionalAttributes[i][0], prm.AdditionalAttributes[i][1])
	}

	b := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, b)

	id := cid.NewFromMarshalledContainer(b)
	t.setContainerRevision(&cnr, initialContainerRevision)
	t.containers[id.EncodeToString()] = &cnr

	if !table.IsZero() {
		table.SetCID(id)
		t.eaclTables[id.EncodeToString()] = &table
	}

	return id, nil
}

func (t *TestNeoFS) DeleteContainer(_ context.Context, cnrID cid.ID, _ *session.Token) error {
	delete(t.containers, cnrID.EncodeToString())

	return nil
}

func (t *TestNeoFS) Container(_ context.Context, id cid.ID) (*container.Container, error) {
	for k, v := range t.containers {
		if k == id.EncodeToString() {
			return v, nil
		}
	}

	return nil, fmt.Errorf("container not found %s", id)
}

func (t *TestNeoFS) UserContainers(_ context.Context, _ user.ID) ([]cid.ID, error) {
	var res []cid.ID
	for k := range t.containers {
		idCnr, err := cid.DecodeString(k)
		if err != nil {
			return nil, err
		}
		res = append(res, idCnr)
	}

	return res, nil
}

func (t *TestNeoFS) ReadObject(ctx context.Context, prm PrmObjectRead) (*ObjectPart, error) {
	t.readCounter.Add(1)

	addr := oid.NewAddress(prm.Container, prm.Object)

	sAddr := addr.EncodeToString()

	t.objectsMutex.RLock()
	defer t.objectsMutex.RUnlock()
	obj, ok := t.objects[sAddr]
	if !ok {
		// trying to find linking object.
		for _, o := range t.objects {
			parentID := o.GetParentID()
			if parentID.IsZero() {
				continue
			}

			if parentID != prm.Object {
				continue
			}

			if len(o.Children()) == 0 {
				continue
			}

			// linking object is found.
			objPart, err := t.constructMupltipartObject(ctx, prm.Container, o)
			if err != nil {
				return nil, err
			}

			obj = objPart.Head

			pl, err := io.ReadAll(objPart.Payload)
			if err != nil {
				return nil, err
			}

			obj.SetPayload(pl)
			ok = true
			break
		}
	}

	if !ok {
		return nil, apistatus.ErrObjectNotFound
	}

	owner := getOwner(ctx)
	if obj.Owner() != owner {
		return nil, ErrAccessDenied
	}

	payload := obj.Payload()

	if prm.PayloadRange.IsSet() {
		off, ln, err := prm.PayloadRange.Resolve(uint64(len(payload)))
		if err != nil {
			return nil, err
		}

		payload = payload[off : off+ln]
	}

	return &ObjectPart{
		Head:    obj,
		Payload: mockPayloadReadCloser{Reader: bytes.NewReader(payload)},
	}, nil
}

func (t *TestNeoFS) GetObject(ctx context.Context, prm GetObject) (*ObjectPart, error) {
	var prmObjectRead = PrmObjectRead{
		PrmAuth:     prm.PrmAuth,
		Container:   prm.Container,
		Object:      prm.Object,
		WithHeader:  true,
		WithPayload: true,
	}

	return t.ReadObject(ctx, prmObjectRead)
}

func (t *TestNeoFS) constructMupltipartObject(ctx context.Context, containerID cid.ID, linkingObject *object.Object) (*ObjectPart, error) {
	if linkingObject.GetParentID().IsZero() {
		return nil, fmt.Errorf("linking object is invalid")
	}

	var (
		addr           oid.Address
		headObject     = linkingObject.Parent()
		payloadReaders = make([]io.Reader, 0, len(linkingObject.Children()))
		childList      = linkingObject.Children()
	)

	addr.SetContainer(containerID)

	for _, c := range childList {
		addr.SetObject(c)

		objPart, err := t.ReadObject(ctx, PrmObjectRead{
			Container: containerID,
			Object:    c,
		})

		if err != nil {
			return nil, fmt.Errorf("child read: %w", err)
		}

		payloadReaders = append(payloadReaders, objPart.Payload)
	}

	return &ObjectPart{
		Head:    headObject,
		Payload: mockPayloadReadCloser{Reader: io.MultiReader(payloadReaders...)},
	}, nil
}

func (t *TestNeoFS) CreateObject(_ context.Context, prm PrmObjectCreate) (oid.ID, error) {
	if prm.ContainerRevision != 0 && prm.ContainerRevision != t.containerRevision(prm.Container) {
		return oid.ID{}, apistatus.ErrContainerRevisionMismatch
	}

	b := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, b)
	id := oid.NewFromObjectHeaderBinary(b)

	attrs := make([]object.Attribute, 0)

	// Deliberately ignore `prm.CreationTime` here, it's based on time.Now()
	// which leads to duplicate timestamps in different object versions and
	// this breaks many tests.
	var a = object.NewAttribute(object.AttributeTimestamp, strconv.FormatInt(t.currentTime, 10))
	attrs = append(attrs, a)
	t.currentTime++

	if prm.Filepath != "" {
		a = object.NewAttribute(object.AttributeFilePath, prm.Filepath)
		attrs = append(attrs, a)
	}

	for k, v := range prm.Attributes {
		if v == "" {
			return oid.ID{}, fmt.Errorf("empty value of attribute %s", k)
		}

		a = object.NewAttribute(k, v)
		attrs = append(attrs, a)
	}

	nonce := make([]byte, objectNonceSize)
	_, _ = rand.Read(nonce)
	objectNonceAttr := object.NewAttribute(s3headers.AttributeObjectNonce, base64.StdEncoding.EncodeToString(nonce))
	attrs = append(attrs, objectNonceAttr)
	attrs = append(attrs, object.NewAttribute("__NEOFS__SOME_SYSTEM_ATTRIBUTE", "SOME_VALUE"))

	obj := object.New(prm.Container, prm.Creator)
	obj.SetID(id)
	obj.SetPayloadSize(prm.PayloadSize)
	obj.SetAttributes(attrs...)
	obj.SetCreationEpoch(t.currentEpoch)
	t.currentEpoch++

	if !prm.ExpirationTime.IsZero() {
		if err := obj.SetExpirationTime(prm.ExpirationTime); err != nil {
			return oid.ID{}, fmt.Errorf("set expiration time: %w", err)
		}
	}

	if prm.Multipart != nil {
		if prm.Multipart.SplitPreviousID != nil {
			obj.SetPreviousID(*prm.Multipart.SplitPreviousID)
		}

		if prm.Multipart.SplitFirstID != nil {
			obj.SetFirstID(*prm.Multipart.SplitFirstID)
		}

		if prm.Multipart.HeaderObject != nil {
			obj.SetParent(prm.Multipart.HeaderObject)

			if hid := prm.Multipart.HeaderObject.GetID(); !hid.IsZero() {
				obj.SetParentID(hid)
			}
		}

		if prm.Multipart.Link != nil {
			obj.WriteLink(*prm.Multipart.Link)
			prm.Payload = bytes.NewReader(obj.Payload())
			obj.SetPayloadSize(uint64(len(obj.Payload())))

			var (
				addr    oid.Address
				payload []byte
			)

			for _, e := range prm.Multipart.Link.Objects() {
				addr = oid.NewAddress(prm.Container, e.ObjectID())

				t.objectsMutex.RLock()
				if partialObject, ok := t.objects[addr.EncodeToString()]; ok {
					payload = append(payload, partialObject.Payload()...)
				}
				t.objectsMutex.RUnlock()
			}

			pid := prm.Multipart.HeaderObject.GetID()
			if id.IsZero() {
				return oid.ID{}, errors.New("HeaderObject id is not set")
			}

			realHeaderObj := object.New(prm.Container, prm.Creator)
			realHeaderObj.SetID(pid)
			realHeaderObj.SetPayloadSize(uint64(len(payload)))
			realHeaderObj.SetAttributes(prm.Multipart.HeaderObject.Attributes()...)
			realHeaderObj.SetCreationEpoch(t.currentEpoch)
			realHeaderObj.SetPayload(payload)

			realHeaderObj.SetPayloadChecksum(checksum.NewSHA256(sha256.Sum256(payload)))

			if firstID := prm.Multipart.HeaderObject.GetFirstID(); !firstID.IsZero() {
				realHeaderObj.SetFirstID(firstID)
			}
			if prevID := prm.Multipart.HeaderObject.GetPreviousID(); !prevID.IsZero() {
				realHeaderObj.SetPreviousID(prevID)
			}

			t.objectsMutex.Lock()
			t.objects[realHeaderObj.Address().EncodeToString()] = realHeaderObj
			t.objectsMutex.Unlock()
		}
	}

	if !prm.Locked.IsZero() {
		obj.AssociateLocked(prm.Locked)
	}

	if prm.Payload != nil {
		all, err := io.ReadAll(prm.Payload)
		if err != nil {
			return oid.ID{}, err
		}
		obj.SetPayload(all)
		obj.SetPayloadSize(uint64(len(all)))
		obj.SetPayloadChecksum(checksum.NewSHA256(sha256.Sum256(all)))
	}

	t.objectsMutex.Lock()
	t.objects[obj.Address().EncodeToString()] = obj
	t.objectsMutex.Unlock()
	return obj.GetID(), nil
}

func (t *TestNeoFS) FinalizeObjectWithPayloadChecksums(_ context.Context, header object.Object, metaChecksum hash.Hash, payloadLength uint64) (*object.Object, error) {
	header.SetCreationEpoch(t.currentEpoch)

	header.SetPayloadChecksum(checksum.NewFromHash(checksum.SHA256, metaChecksum))

	header.SetPayloadSize(payloadLength)
	if err := header.SetIDWithSignature(t.signer); err != nil {
		return nil, fmt.Errorf("setIDWithSignature: %w", err)
	}
	return &header, nil
}

func (t *TestNeoFS) DeleteObject(ctx context.Context, prm PrmObjectDelete) error {
	addr := oid.NewAddress(prm.Container, prm.Object)

	t.objectsMutex.Lock()
	defer t.objectsMutex.Unlock()
	if obj, ok := t.objects[addr.EncodeToString()]; ok {
		owner := getOwner(ctx)
		if obj.Owner() != owner {
			return ErrAccessDenied
		}

		delete(t.objects, addr.EncodeToString())
	}

	return nil
}

func (t *TestNeoFS) MaxObjectSize() int64 {
	if t.maxObjectSize > 0 {
		return t.maxObjectSize
	}

	// 64 MB
	return 67108864
}

func (t *TestNeoFS) AllObjects(cnrID cid.ID) []oid.ID {
	t.objectsMutex.RLock()
	defer t.objectsMutex.RUnlock()
	result := make([]oid.ID, 0, len(t.objects))

	for _, val := range t.objects {
		if cnrID == val.GetContainerID() {
			result = append(result, val.GetID())
		}
	}

	return result
}

func (t *TestNeoFS) SetContainerEACL(_ context.Context, table eacl.Table, _ *session.Token, cnrRevision uint64) error {
	cnrID := table.GetCID()
	if cnrID.IsZero() {
		return errors.New("invalid cid")
	}

	if cnrRevision == 0 {
		return errors.New("container revision must be positive")
	}

	cnr, ok := t.containers[cnrID.EncodeToString()]
	if !ok {
		return errors.New("not found")
	}

	if cnrRevision != cnr.Revision() {
		return apistatus.ErrContainerRevisionMismatch
	}

	t.eaclTables[cnrID.EncodeToString()] = &table

	t.setContainerRevision(cnr, cnr.Revision()+1)

	return nil
}

func (t *TestNeoFS) ContainerEACL(_ context.Context, cnrID cid.ID) (*eacl.Table, error) {
	table, ok := t.eaclTables[cnrID.EncodeToString()]
	if !ok {
		return nil, errors.New("not found")
	}

	return table, nil
}

func getOwner(ctx context.Context) user.ID {
	if bd, ok := ctx.Value(api.BoxData).(*accessbox.Box); ok && bd != nil && bd.Gate != nil && bd.Gate.SessionTokenV2 != nil {
		return bd.Gate.SessionTokenV2.OriginalIssuer()
	}

	return user.ID{}
}

// SearchObjectsV2 implements neofs.NeoFS interface method.
func (t *TestNeoFS) SearchObjectsV2(_ context.Context, cid cid.ID, filters object.SearchFilters, attributes []string, _ client.SearchObjectsOptions) ([]client.SearchResultItem, error) {
	if t.searchRevisionMismatch > 0 {
		t.searchRevisionMismatch--
		return nil, apistatus.ErrContainerRevisionMismatch
	}

	var (
		searchedItems []searchedItem
		ignoreFilters = len(filters) == 0
	)

	t.objectsMutex.RLock()
	for _, obj := range t.objects {
		if obj.GetContainerID() != cid {
			continue
		}

		if ignoreFilters || checkFilters(obj, filters) {
			searchedItems = append(searchedItems, fillResultObject(obj, attributes))
		}
	}
	t.objectsMutex.RUnlock()

	var result = make([]client.SearchResultItem, 0, len(searchedItems))
	for _, item := range searchedItems {
		result = append(result, item.SearchResultItem)
	}

	return result, nil
}

// SearchObjectsV2WithCursor implements neofs.NeoFS interface method.
func (t *TestNeoFS) SearchObjectsV2WithCursor(_ context.Context, cid cid.ID, filters object.SearchFilters, attributes []string, cursor string, p client.SearchObjectsOptions) ([]client.SearchResultItem, string, error) {
	if t.searchRevisionMismatch > 0 {
		t.searchRevisionMismatch--
		return nil, "", apistatus.ErrContainerRevisionMismatch
	}

	var (
		searchedItems []searchedItem
		nextCursor    string
		ignoreFilters = len(filters) == 0
		limit         = int(p.Count())
		actualCursor  string
		err           error
	)

	if limit <= 0 {
		limit = 1000
	}

	if cursor != "" {
		actualCursor, err = extractFilePath(cursor)
		if err != nil {
			return nil, "", err
		}
	}

	t.objectsMutex.RLock()
	objects := slices.Collect(maps.Values(t.objects))
	t.objectsMutex.RUnlock()
	slices.SortFunc(objects, func(a, b *object.Object) int {
		var (
			aPath string
			bPath string
		)

		for _, attr := range a.Attributes() {
			if attr.Key() == object.AttributeFilePath {
				aPath = attr.Value()
				break
			}
		}
		for _, attr := range b.Attributes() {
			if attr.Key() == object.AttributeFilePath {
				bPath = attr.Value()
				break
			}
		}

		return cmp.Compare(aPath, bPath)
	})

	for _, obj := range objects {
		if obj.GetContainerID() != cid {
			continue
		}

		if ignoreFilters || checkFilters(obj, filters) {
			if actualCursor != "" {
				var objFilePath string

				for _, attr := range obj.Attributes() {
					if attr.Key() == object.AttributeFilePath {
						objFilePath = attr.Value()
						break
					}
				}

				if objFilePath <= actualCursor {
					continue
				}
			}

			searchedItems = append(searchedItems, fillResultObject(obj, attributes))
		}
	}

	if limit < len(searchedItems) {
		searchedItems = searchedItems[:limit]
		lastElement := searchedItems[len(searchedItems)-1]

		nextCursor = generateContinuationToken(lastElement.FilePath)
	}

	var result = make([]client.SearchResultItem, 0, len(searchedItems))
	for _, item := range searchedItems {
		result = append(result, item.SearchResultItem)
	}

	return result, nextCursor, nil
}

func (t *TestNeoFS) SetContainerAttribute(_ context.Context, id cid.ID, key, value string, _ *session.Token, cnrRevision uint64) error {
	if cnrRevision == 0 {
		return errors.New("container revision must be positive")
	}

	cnr, ok := t.containers[id.EncodeToString()]
	if !ok {
		return fmt.Errorf("container not found %s", id.EncodeToString())
	}

	if cnrRevision != cnr.Revision() {
		return apistatus.ErrContainerRevisionMismatch
	}

	cnr.SetAttribute(key, value)
	t.setContainerRevision(cnr, cnr.Revision()+1)

	return nil
}

func (t *TestNeoFS) RemoveContainerAttribute(_ context.Context, id cid.ID, key string, _ *session.Token, cnrRevision uint64) error {
	if cnrRevision == 0 {
		return errors.New("container revision must be positive")
	}

	cnr, ok := t.containers[id.EncodeToString()]
	if !ok {
		return fmt.Errorf("container not found %s", id.EncodeToString())
	}

	if cnrRevision != cnr.Revision() {
		return apistatus.ErrContainerRevisionMismatch
	}

	// The SDK container keeps attributes in a private slice with no removal
	// API, so rebuild the container without the dropped attribute.
	var rebuilt container.Container
	rebuilt.Init()
	rebuilt.SetOwner(cnr.Owner())
	rebuilt.SetPlacementPolicy(cnr.PlacementPolicy())
	rebuilt.SetBasicACL(cnr.BasicACL())
	for k, v := range cnr.Attributes() {
		if k != key {
			rebuilt.SetAttribute(k, v)
		}
	}

	// The rebuilt container starts at revision zero, carry the counter over.
	t.setContainerRevision(&rebuilt, cnr.Revision()+1)

	t.containers[id.EncodeToString()] = &rebuilt
	return nil
}

func fillResultObject(obj *object.Object, attributes []string) searchedItem {
	var (
		result searchedItem
	)
	resultItem := client.SearchResultItem{
		ID: obj.GetID(),
	}

	var attrMap = make(map[string]string, len(obj.Attributes()))
	for _, attr := range obj.Attributes() {
		attrMap[attr.Key()] = attr.Value()

		if attr.Key() == object.AttributeFilePath {
			result.FilePath = attr.Value()
		}
	}

	resultItem.Attributes = make([]string, len(attributes))
	for i, attrName := range attributes {
		if v, ok := attrMap[attrName]; ok {
			resultItem.Attributes[i] = v
		}

		switch attrName {
		case object.FilterCreationEpoch:
			resultItem.Attributes[i] = strconv.FormatUint(obj.CreationEpoch(), 10)
		case object.FilterPayloadSize:
			resultItem.Attributes[i] = strconv.FormatUint(obj.PayloadSize(), 10)
		case object.FilterPayloadChecksum:
			cs, _ := obj.PayloadChecksum()
			resultItem.Attributes[i] = hex.EncodeToString(cs.Value())
		}
	}

	result.SearchResultItem = resultItem

	return result
}

func checkFilters(obj *object.Object, filters object.SearchFilters) bool {
	var isOk = true

	attrs := make(map[string]string, len(obj.Attributes()))
	for _, attr := range obj.Attributes() {
		attrs[attr.Key()] = attr.Value()
	}

	for _, f := range filters {
		val, present := attrs[f.Header()]

		switch f.Operation() {
		case object.MatchStringEqual:
			switch f.Header() {
			case "$Object:objectType":
				isOk = isOk && obj.Type().String() == f.Value()
			case "$Object:split.parent":
				isOk = isOk && obj.GetParentID().String() == f.Value()
			default:
				isOk = isOk && val == f.Value()
			}
		case object.MatchStringNotEqual:
			isOk = isOk && val != f.Value()
		case object.MatchCommonPrefix:
			isOk = isOk && strings.HasPrefix(val, f.Value())
		case object.MatchNotPresent:
			isOk = isOk && !present
		default:
			isOk = false
		}
	}

	return isOk
}
