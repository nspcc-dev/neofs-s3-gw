package layer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/nspcc-dev/neofs-s3-gw/api"
	"github.com/nspcc-dev/neofs-s3-gw/api/data"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3headers"
	"github.com/nspcc-dev/neofs-sdk-go/client"
	apistatus "github.com/nspcc-dev/neofs-sdk-go/client/status"
	cid "github.com/nspcc-dev/neofs-sdk-go/container/id"
	"github.com/nspcc-dev/neofs-sdk-go/object"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	oidtest "github.com/nspcc-dev/neofs-sdk-go/object/id/test"
	"github.com/stretchr/testify/require"
)

type orderedSearchNeoFS struct {
	*TestNeoFS
	items []client.SearchResultItem
}

func (n *orderedSearchNeoFS) SearchObjectsV2(context.Context, cid.ID, object.SearchFilters, []string, client.SearchObjectsOptions) ([]client.SearchResultItem, error) {
	return n.items, nil
}

func TestComprehensiveSearchAllVersionsSkipsTags(t *testing.T) {
	var (
		objectID   = oidtest.ID()
		oldTagID   = oidtest.ID()
		newTagID   = oidtest.ID()
		attributes = []string{
			object.AttributeFilePath,
			object.AttributeTimestamp,
			s3headers.AttributeVersioningState,
			s3headers.AttributeDeleteMarker,
			s3headers.MetaType,
			object.AttributeAssociatedObject,
			s3headers.AttributeLockMeta,
		}
	)

	item := func(itemID oid.ID, timestamp, metaType string) client.SearchResultItem {
		attrs := make([]string, len(attributes))
		attrs[0] = "obj1"
		attrs[1] = timestamp
		attrs[4] = metaType
		if metaType == s3headers.TypeTags {
			attrs[5] = objectID.EncodeToString()
		}
		return client.SearchResultItem{ID: itemID, Attributes: attrs}
	}

	// The newer tag object is returned before the older one. The older one must
	// not be treated as another version of the object.
	neoFS := &orderedSearchNeoFS{
		TestNeoFS: &TestNeoFS{},
		items: []client.SearchResultItem{
			item(objectID, "100", ""),
			item(newTagID, "201", s3headers.TypeTags),
			item(oldTagID, "200", s3headers.TypeTags),
		},
	}

	l := &layer{neoFS: neoFS}
	results, tagsObjectID, _, err := l.comprehensiveSearchAllVersionsInNeoFS(context.Background(), &data.BucketInfo{}, "obj1")
	require.NoError(t, err)
	require.Equal(t, newTagID, tagsObjectID)
	require.Len(t, results, 1)
	require.Equal(t, objectID, results[0].ID)
	require.Equal(t, "obj1", results[0].FilePath)
}

func TestExtractFilePath(t *testing.T) {
	for _, filePath := range []string{"asdf", "_obj1_", "boo/bar", ""} {
		t.Run(filePath, func(t *testing.T) {
			res, err := extractFilePath(generateContinuationToken(filePath))
			require.NoError(t, err)
			require.Equal(t, filePath, res)

			res, err = extractFilePath(generateAdjustedContinuationToken(filePath, oidtest.ID()))
			require.NoError(t, err)
			require.Equal(t, filePath, res)
		})
	}

	_, err := extractFilePath("")
	require.Error(t, err)
}

// trailerReader returns payload and sets its checksum trailer at the end, the
// way the aws-chunked reader does after verification.
type trailerReader struct {
	io.Reader
	trailer http.Header
	value   string
	err     error
}

func (r *trailerReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if errors.Is(err, io.EOF) {
		if r.err != nil {
			return n, r.err
		}
		r.trailer.Set(api.AmzChecksumCRC32, r.value)
	}
	return n, err
}

func TestPutObjectWithTrailer(t *testing.T) {
	put := func(tc *testContext, payload []byte, readErr error) (*data.ExtendedObjectInfo, error) {
		trailer := http.Header{api.AmzChecksumCRC32: nil}
		return tc.layer.PutObject(tc.ctx, &PutObjectParams{
			BktInfo: tc.bktInfo,
			Object:  tc.obj,
			Size:    int64(len(payload)),
			Reader:  &trailerReader{Reader: bytes.NewReader(payload), trailer: trailer, value: "checksum", err: readErr},
			Header:  make(map[string]string),
			Trailer: trailer,
		})
	}

	for _, tt := range []struct {
		name          string
		size          int
		maxObjectSize int64
		objects       int
	}{
		{name: "single object", size: 1000, objects: 1},
		{name: "empty", size: 0, objects: 1},
		// Children, the last element, the link object and the parent the mock
		// assembles from the link.
		{name: "split", size: 1000, maxObjectSize: 64, objects: 16 + 3},
		{name: "split, multiple of chunk", size: 1024, maxObjectSize: 64, objects: 16 + 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tc := prepareContext(t)
			if tt.maxObjectSize > 0 {
				tc.testNeoFS.SetMaxObjectSize(tt.maxObjectSize)
			}

			payload := bytes.Repeat([]byte("0123456789"), tt.size/10+1)[:tt.size]
			sha := sha256.Sum256(payload)
			before := len(tc.testNeoFS.Objects())

			info, err := put(tc, payload, nil)
			require.NoError(t, err)
			require.Equal(t, hex.EncodeToString(sha[:]), info.ObjectInfo.HashSum)
			require.Equal(t, tt.objects, len(tc.testNeoFS.Objects())-before)

			objInfo, content := tc.getObject(tc.obj, "", false)
			require.Equal(t, string(payload), string(content))
			require.Equal(t, "checksum", objInfo.Headers[api.AmzChecksumCRC32])
			require.EqualValues(t, tt.size, objInfo.Size)
		})
	}

	t.Run("stale bucket", func(t *testing.T) {
		for _, maxObjectSize := range []int64{0, 64} {
			tc := prepareContext(t)
			if maxObjectSize > 0 {
				tc.testNeoFS.SetMaxObjectSize(maxObjectSize)
			}

			cnr := tc.testNeoFS.containers[tc.bktInfo.CID.EncodeToString()]
			tc.testNeoFS.setContainerRevision(cnr, cnr.Revision()+1)

			_, err := put(tc, bytes.Repeat([]byte{1}, 1000), nil)
			require.ErrorIs(t, err, apistatus.ErrContainerRevisionMismatch)
			tc.getObject(tc.obj, "", true)
		}
	})

	t.Run("read error", func(t *testing.T) {
		for _, maxObjectSize := range []int64{0, 64} {
			tc := prepareContext(t)
			if maxObjectSize > 0 {
				tc.testNeoFS.SetMaxObjectSize(maxObjectSize)
			}

			readErr := errors.New("bad checksum")
			_, err := put(tc, bytes.Repeat([]byte{1}, 1000), readErr)
			require.ErrorIs(t, err, readErr)
			tc.getObject(tc.obj, "", true)
		}
	})
}
