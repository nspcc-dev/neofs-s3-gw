package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nspcc-dev/neofs-s3-gw/api"
	v4 "github.com/nspcc-dev/neofs-s3-gw/api/auth/signer/v4"
	"github.com/nspcc-dev/neofs-s3-gw/api/data"
	"github.com/nspcc-dev/neofs-s3-gw/api/layer"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3errors"
	apistatus "github.com/nspcc-dev/neofs-sdk-go/client/status"
	"github.com/stretchr/testify/require"
)

func TestCheckBucketName(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  bool
	}{
		{name: "bucket"},
		{name: "2bucket"},
		{name: "buc.ket"},
		{name: "buc-ket"},
		{name: "abc"},
		{name: "63aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{name: "buc.-ket", err: true},
		{name: "bucket.", err: true},
		{name: ".bucket", err: true},
		{name: "bucket.", err: true},
		{name: "bucket-", err: true},
		{name: "-bucket", err: true},
		{name: "Bucket", err: true},
		{name: "buc.-ket", err: true},
		{name: "buc-.ket", err: true},
		{name: "Bucket", err: true},
		{name: "buc!ket", err: true},
		{name: "buc_ket", err: true},
		{name: "xn--bucket", err: true},
		{name: "bucket-s3alias", err: true},
		{name: "192.168.0.1", err: true},
		{name: "as", err: true},
		{name: "64aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", err: true},
	} {
		err := checkBucketName(tc.name)
		if tc.err {
			require.Error(t, err, "bucket name: %s", tc.name)
		} else {
			require.NoError(t, err, "bucket name: %s", tc.name)
		}
	}
}

func TestCustomJSONMarshal(t *testing.T) {
	data := []byte(`
{ "expiration": "2015-12-30T12:00:00.000Z",
  "conditions": [
	["content-length-range", 1048576, 10485760],
    {"bucket": "bucketName"},
    ["StArTs-WiTh", "$KeY", "user/user1/"]
  ]
}`)

	parsedTime, err := time.Parse(time.RFC3339, "2015-12-30T12:00:00.000Z")
	require.NoError(t, err)

	expectedPolicy := &postPolicy{
		Expiration: parsedTime,
		Conditions: []*policyCondition{
			{
				Matching: "content-length-range",
				Key:      "1048576",
				Value:    "10485760",
			},
			{
				Matching: "eq",
				Key:      "bucket",
				Value:    "bucketName",
			},
			{
				Matching: "starts-with",
				Key:      "key",
				Value:    "user/user1/",
			},
		},
	}

	policy := &postPolicy{}
	err = json.Unmarshal(data, policy)
	require.NoError(t, err)

	require.Equal(t, expectedPolicy, policy)
}

func TestCheckContentLength(t *testing.T) {
	policy := &postPolicy{
		Conditions: []*policyCondition{{
			Matching: "content-length-range",
			Key:      "0",
			Value:    "1024",
		}},
	}

	for _, tc := range []struct {
		size int64
		ok   bool
	}{
		{size: 0, ok: true},
		{size: 3, ok: true},
		{size: 1024, ok: true},
		{size: 1025, ok: false},
		{size: 20, ok: true},
	} {
		require.Equal(t, tc.ok, policy.CheckContentLength(tc.size), "size: %d", tc.size)
	}
}

func TestCreateBucketWithNamespace(t *testing.T) {
	type (
		data struct {
			name       string
			namespace  string
			bktName    string
			wantDomain string
		}
	)

	for _, tc := range []data{
		{
			name:       "without namespace",
			bktName:    "bucket-no-ns",
			wantDomain: "bucket-no-ns",
		},
		{
			name:       "with namespace",
			namespace:  "customns",
			bktName:    "bucket-with-ns",
			wantDomain: "bucket-with-ns.customns",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hc := prepareHandlerContext(t)

			box := newTestAccessBox(t, nil)
			box.Namespace = tc.namespace

			w, r := prepareTestRequest(hc, tc.bktName, "", nil)
			r = r.WithContext(context.WithValue(r.Context(), api.BoxData, box))
			hc.Handler().CreateBucketHandler(w, r)
			assertStatus(t, w, http.StatusOK)

			cnrID, err := hc.MockedPool().ContainerID(tc.bktName, tc.namespace)
			require.NoError(t, err)

			cnr, err := hc.MockedPool().Container(hc.Context(), cnrID)
			require.NoError(t, err)
			require.Equal(t, tc.bktName, cnr.Name())

			domain := cnr.ReadDomain()
			require.Equal(t, tc.wantDomain, domain.Name())
		})
	}
}

func TestEmptyPostPolicy(t *testing.T) {
	r := &http.Request{
		MultipartForm: &multipart.Form{
			Value: map[string][]string{
				"key": {"some-key"},
			},
		},
	}
	reqInfo := &api.ReqInfo{}
	metadata := make(map[string]string)

	_, err := checkPostPolicy(r, reqInfo, metadata)
	require.NoError(t, err)
}

func TestPostPolicyNoForm(t *testing.T) {
	_, err := checkPostPolicy(&http.Request{}, &api.ReqInfo{}, make(map[string]string))
	require.ErrorIs(t, err, s3errors.GetAPIError(s3errors.ErrMalformedPOSTRequest))
}

func TestPostPolicyNoKey(t *testing.T) {
	r := &http.Request{
		MultipartForm: &multipart.Form{
			Value: map[string][]string{
				"acl": {"private"},
			},
		},
	}

	_, err := checkPostPolicy(r, &api.ReqInfo{}, make(map[string]string))
	require.ErrorIs(t, err, s3errors.GetAPIError(s3errors.ErrInvalidArgument))
}

func TestPostPolicyConditionsMatched(t *testing.T) {
	expiration := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	policy := base64.StdEncoding.EncodeToString([]byte(`{"expiration": "` + expiration + `", "conditions": [
		{"bucket": "bucket"},
		["starts-with", "$key", "foo"],
		{"key": "foo.txt"},
		["content-length-range", 0, 1024],
		["starts-with", "$x-amz-meta-foo", "bar"]
	]}`))

	for name, tc := range map[string]struct {
		form map[string][]string
		ok   bool
	}{
		"all conditions matched": {
			form: map[string][]string{"key": {"foo.txt"}, "x-amz-meta-foo": {"barbar"}},
			ok:   true,
		},
		"field required by policy is missing": {
			form: map[string][]string{"key": {"foo.txt"}},
		},
		"second condition on the same field fails": {
			form: map[string][]string{"key": {"foo.bin"}, "x-amz-meta-foo": {"barbar"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			tc.form["policy"] = []string{policy}
			r := &http.Request{MultipartForm: &multipart.Form{Value: tc.form}}

			_, err := checkPostPolicy(r, &api.ReqInfo{BucketName: "bucket"}, make(map[string]string))
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, s3errors.GetAPIError(s3errors.ErrPostPolicyConditionInvalidFormat))
			}
		})
	}
}

func TestExpiredPostPolicy(t *testing.T) {
	policy := `{"expiration": "2015-12-30T12:00:00.000Z", "conditions": []}`
	r := &http.Request{
		MultipartForm: &multipart.Form{
			Value: map[string][]string{
				"key":    {"foo.txt"},
				"policy": {base64.StdEncoding.EncodeToString([]byte(policy))},
			},
		},
	}

	_, err := checkPostPolicy(r, &api.ReqInfo{}, make(map[string]string))
	require.ErrorIs(t, err, s3errors.GetAPIError(s3errors.ErrAccessDenied))
}

func TestMalformedPostPolicy(t *testing.T) {
	expiration := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	for name, policy := range map[string]string{
		"invalid json":               `{`,
		"invalid date format":        `{"expiration": "2015-12-30 12:00:00", "conditions": []}`,
		"missing expiration":         `{"conditions": []}`,
		"uppercase expiration":       `{"EXPIRATION": "` + expiration + `", "conditions": []}`,
		"missing conditions":         `{"expiration": "` + expiration + `"}`,
		"uppercase conditions":       `{"expiration": "` + expiration + `", "CONDITIONS": []}`,
		"empty condition":            `{"expiration": "` + expiration + `", "conditions": [{}]}`,
		"short content-length-range": `{"expiration": "` + expiration + `", "conditions": [["content-length-range", 0]]}`,
	} {
		t.Run(name, func(t *testing.T) {
			r := &http.Request{
				MultipartForm: &multipart.Form{
					Value: map[string][]string{
						"policy": {base64.StdEncoding.EncodeToString([]byte(policy))},
					},
				},
			}

			_, err := checkPostPolicy(r, &api.ReqInfo{}, make(map[string]string))
			require.ErrorIs(t, err, s3errors.GetAPIError(s3errors.ErrInvalidPolicyDocument))
		})
	}
}

// putBucketSettingsBehindCache changes bucket settings the way another gateway
// would: the container revision grows while the locally cached bucket info,
// settings included, stays as it was.
func putBucketSettingsBehindCache(t *testing.T, hc *handlerContext, bktInfo *data.BucketInfo, settings *data.BucketSettings) {
	payload, err := json.Marshal(settings)
	require.NoError(t, err)

	cnr, err := hc.MockedPool().Container(hc.Context(), bktInfo.CID)
	require.NoError(t, err)

	require.NoError(t, hc.MockedPool().SetContainerAttribute(hc.Context(), bktInfo.CID, "S3_SETTINGS", string(payload), nil, cnr.Revision()))
}

func TestPutObjectRetriesOnContainerRevisionMismatch(t *testing.T) {
	hc := prepareHandlerContext(t)

	bktName, objName := "bucket-revision-retry", "object"
	bktInfo := createTestBucket(hc, bktName)

	putBucketSettingsBehindCache(t, hc, bktInfo, &data.BucketSettings{Versioning: data.VersioningEnabled})

	hc.MockedPool().SetSearchRevisionMismatch(1)

	const content = "content"

	w, r := prepareTestPayloadRequest(hc, bktName, objName, bytes.NewReader([]byte(content)))
	hc.Handler().PutObjectHandler(w, r)
	assertStatus(t, w, http.StatusOK)

	// The retry re-read the container, so the object went the versioned way.
	require.NotEmpty(t, w.Header().Get(api.AmzVersionID))

	refreshed, err := hc.Layer().GetBucketInfo(hc.Context(), bktName)
	require.NoError(t, err)
	require.True(t, refreshed.Settings.VersioningEnabled())
	require.Equal(t, refreshed.Revision, bktInfo.Revision+1)

	// The retry replayed the payload from the start. Anything reading the body
	// before the mismatch is reported would store a truncated object here.
	w, r = prepareTestRequest(hc, bktName, objName, nil)
	hc.Handler().GetObjectHandler(w, r)
	assertStatus(t, w, http.StatusOK)

	stored := w.Result().Body
	defer stored.Close()

	body, err := io.ReadAll(stored)
	require.NoError(t, err)
	require.Equal(t, content, string(body))
}

func TestPutObjectNoRetryOnWriteTimeRevisionMismatch(t *testing.T) {
	hc := prepareHandlerContext(t)

	bktName, objName := "bucket-revision-no-retry", "object"
	bktInfo := createTestBucket(hc, bktName)

	putBucketSettingsBehindCache(t, hc, bktInfo, &data.BucketSettings{Versioning: data.VersioningEnabled})

	// Nothing rejects the request until the payload has been streamed, so the layer
	// does not report it as repeatable and the client is told to retry itself.
	w, r := prepareTestPayloadRequest(hc, bktName, objName, bytes.NewReader([]byte("content")))
	hc.Handler().PutObjectHandler(w, r)
	assertS3Error(t, w, s3errors.GetAPIError(s3errors.ErrOperationAborted))
}

func TestPutObjectRetriesOnce(t *testing.T) {
	hc := prepareHandlerContext(t)

	bktName, objName := "bucket-revision-retry-once", "object"
	createTestBucket(hc, bktName)

	hc.MockedPool().SetSearchRevisionMismatch(putObjectExtraAttempts + 1)

	w, r := prepareTestPayloadRequest(hc, bktName, objName, bytes.NewReader([]byte("content")))
	hc.Handler().PutObjectHandler(w, r)
	assertS3Error(t, w, s3errors.GetAPIError(s3errors.ErrOperationAborted))
}

func TestPostObjectRetriesOnContainerRevisionMismatch(t *testing.T) {
	hc := prepareHandlerContext(t)

	bktName, objName := "bucket-revision-retry-post", "object"
	bktInfo := createTestBucket(hc, bktName)

	putBucketSettingsBehindCache(t, hc, bktInfo, &data.BucketSettings{Versioning: data.VersioningEnabled})
	hc.MockedPool().SetSearchRevisionMismatch(1)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, defaultURL, nil)
	r.MultipartForm = &multipart.Form{Value: map[string][]string{
		"key":  {objName},
		"file": {"content"},
	}}
	reqInfo := api.NewReqInfo(w, r, api.ObjectRequest{Bucket: bktName, Object: objName})
	r = r.WithContext(api.SetReqInfo(hc.Context(), reqInfo))

	hc.Handler().PostObject(w, r)
	assertStatus(t, w, http.StatusNoContent)

	require.NotEmpty(t, w.Header().Get(api.AmzVersionID))
}

func TestPostObjectSuccessActionRedirect(t *testing.T) {
	hc := prepareHandlerContext(t)

	bktName, objName := "bucket-post-redirect", "dir/object"
	bktInfo := createTestBucket(hc, bktName)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, defaultURL, nil)
	r.MultipartForm = &multipart.Form{Value: map[string][]string{
		"key":                     {objName},
		"file":                    {"content"},
		"success_action_redirect": {"http://example.com/done?a=b"},
	}}
	reqInfo := api.NewReqInfo(w, r, api.ObjectRequest{Bucket: bktName, Object: objName})
	r = r.WithContext(api.SetReqInfo(hc.Context(), reqInfo))

	hc.Handler().PostObject(w, r)
	assertStatus(t, w, http.StatusSeeOther)

	objInfo, err := hc.Layer().GetObjectInfo(hc.Context(), &layer.HeadObjectParams{BktInfo: bktInfo, Object: objName})
	require.NoError(t, err)
	require.Equal(t, "http://example.com/done?a=b&bucket="+bktName+"&etag=%22"+objInfo.HashSum+"%22&key=dir%2Fobject",
		w.Header().Get("Location"))
}

func TestTransformToS3ErrorRevisionMismatch(t *testing.T) {
	err := transformToS3Error(fmt.Errorf("put object: %w", apistatus.ErrContainerRevisionMismatch))

	s3err, ok := errors.AsType[s3errors.Error](err)
	require.True(t, ok)
	require.Equal(t, s3errors.ErrOperationAborted, s3err.ErrCode)
}

func TestPutObjectPreconditions(t *testing.T) {
	hc := prepareHandlerContext(t)

	bktName, objName, missingName := "bucket-put-preconditions", "object", "missing"
	createTestBucket(hc, bktName)

	putObject := func(name string, headers map[string]string) *httptest.ResponseRecorder {
		w, r := prepareTestPayloadRequest(hc, bktName, name, bytes.NewReader([]byte("content")))
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		hc.Handler().PutObjectHandler(w, r)
		return w
	}

	w := putObject(objName, nil)
	assertStatus(t, w, http.StatusOK)
	etag := w.Header().Get(api.ETag)

	for _, tc := range []struct {
		name    string
		objName string
		headers map[string]string
		err     s3errors.ErrorCode
	}{
		{name: "if-match etag", objName: objName, headers: map[string]string{api.IfMatch: etag}},
		{name: "if-match quoted etag", objName: objName, headers: map[string]string{api.IfMatch: `"` + etag + `"`}},
		{name: "if-match any", objName: objName, headers: map[string]string{api.IfMatch: "*"}},
		{name: "if-match other etag", objName: objName, headers: map[string]string{api.IfMatch: `"ABCORZ"`}, err: s3errors.ErrPreconditionFailed},
		{name: "if-match any missing", objName: missingName, headers: map[string]string{api.IfMatch: "*"}, err: s3errors.ErrPreconditionFailed},
		{name: "if-match etag missing", objName: missingName, headers: map[string]string{api.IfMatch: etag}, err: s3errors.ErrNoSuchKey},
		{name: "if-match etag list", objName: objName, headers: map[string]string{api.IfMatch: `"ABCORZ", "` + etag + `"`}},
		{name: "if-match other etag list", objName: objName, headers: map[string]string{api.IfMatch: `"ABCORZ", "XYZ"`}, err: s3errors.ErrPreconditionFailed},
		{name: "if-match weak etag", objName: objName, headers: map[string]string{api.IfMatch: `W/"` + etag + `"`}, err: s3errors.ErrPreconditionFailed},
		{name: "if-none-match other etag", objName: objName, headers: map[string]string{api.IfNoneMatch: "ABCORZ"}},
		{name: "if-none-match other etag list", objName: objName, headers: map[string]string{api.IfNoneMatch: `"ABCORZ", "XYZ"`}},
		{name: "if-none-match etag", objName: objName, headers: map[string]string{api.IfNoneMatch: etag}, err: s3errors.ErrPreconditionFailed},
		{name: "if-none-match quoted etag", objName: objName, headers: map[string]string{api.IfNoneMatch: `"` + etag + `"`}, err: s3errors.ErrPreconditionFailed},
		{name: "if-none-match etag list", objName: objName, headers: map[string]string{api.IfNoneMatch: `"ABCORZ", "` + etag + `"`}, err: s3errors.ErrPreconditionFailed},
		{name: "if-none-match weak etag", objName: objName, headers: map[string]string{api.IfNoneMatch: `W/"` + etag + `"`}, err: s3errors.ErrPreconditionFailed},
		{name: "if-none-match any", objName: objName, headers: map[string]string{api.IfNoneMatch: "*"}, err: s3errors.ErrPreconditionFailed},
		{name: "if-none-match any missing", objName: missingName, headers: map[string]string{api.IfNoneMatch: "*"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := putObject(tc.objName, tc.headers)
			if tc.err != 0 {
				assertS3Error(t, w, s3errors.GetAPIError(tc.err))
				return
			}
			assertStatus(t, w, http.StatusOK)

			if tc.objName == missingName {
				w, r := prepareTestRequest(hc, bktName, missingName, nil)
				hc.Handler().DeleteObjectHandler(w, r)
				assertStatus(t, w, http.StatusNoContent)
			}
		})
	}
}

func TestPutObjectStandardHeadersRoundTrip(t *testing.T) {
	hc := prepareHandlerContext(t)
	bktName, objName := "bucket-std-headers", "obj"
	createTestBucket(hc, bktName)

	want := map[string]string{
		api.ContentType:        "application/x-custom",
		api.CacheControl:       "max-age=3600",
		api.ContentDisposition: `attachment; filename="h.bin"`,
		api.ContentEncoding:    "gzip",
		api.ContentLanguage:    "en-US",
		api.Expires:            "Tue, 01 Jan 2030 00:00:00 GMT",
	}
	w, r := prepareTestPayloadRequest(hc, bktName, objName, bytes.NewReader([]byte("content")))
	for name, value := range want {
		r.Header.Set(name, value)
	}
	hc.Handler().PutObjectHandler(w, r)
	assertStatus(t, w, http.StatusOK)

	w, r = prepareTestRequest(hc, bktName, objName, nil)
	hc.Handler().HeadObjectHandler(w, r)
	assertStatus(t, w, http.StatusOK)
	for name, value := range want {
		require.Equal(t, value, w.Header().Get(name), name)
		require.Empty(t, w.Header().Get(api.MetadataPrefix+name), "%s must not be mirrored as user metadata", name)
	}
}

func TestPutObjectChecksumRoundTrip(t *testing.T) {
	const content = "content"

	var (
		sha  = sha256.Sum256([]byte(content))
		sums = map[string]string{
			api.AmzChecksumCRC32:  base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE([]byte(content)))),
			api.AmzChecksumSHA256: base64.StdEncoding.EncodeToString(sha[:]),
		}
		allHeaders = append(slices.Clone(api.ChecksumObjectHeaders), api.AmzChecksumType)
	)

	put := func(t *testing.T, hc *handlerContext, bktName, objName string, header map[string]string, encrypted bool) http.Header {
		w, r := prepareTestPayloadRequest(hc, bktName, objName, strings.NewReader(content))
		setHeaders(r, header)
		if encrypted {
			setEncryptHeaders(r)
		}
		hc.Handler().PutObjectHandler(w, r)
		assertStatus(t, w, http.StatusOK)
		return w.Header()
	}

	read := func(t *testing.T, hc *handlerContext, bktName, objName string, header map[string]string, encrypted bool) []http.Header {
		var res []http.Header
		for _, handle := range []func(http.ResponseWriter, *http.Request){hc.Handler().HeadObjectHandler, hc.Handler().GetObjectHandler} {
			w, r := prepareTestRequest(hc, bktName, objName, nil)
			setHeaders(r, header)
			if encrypted {
				setEncryptHeaders(r)
			}
			handle(w, r)
			require.Less(t, w.Code, http.StatusMultipleChoices)
			res = append(res, w.Header())
		}
		return res
	}

	requireNoChecksums := func(t *testing.T, h http.Header) {
		for _, name := range allHeaders {
			require.Empty(t, h.Get(name), name)
		}
	}

	t.Run("with checksums", func(t *testing.T) {
		hc := prepareHandlerContext(t)
		bktName, objName := "bucket-checksum", "obj"
		createTestBucket(hc, bktName)

		h := put(t, hc, bktName, objName, sums, false)
		for name, value := range sums {
			require.Equal(t, value, h.Get(name), name)
		}
		require.Equal(t, "FULL_OBJECT", h.Get(api.AmzChecksumType))
		require.Empty(t, h.Get(api.AmzChecksumCRC32C))

		for _, h = range read(t, hc, bktName, objName, map[string]string{api.AmzChecksumMode: "ENABLED"}, false) {
			for name, value := range sums {
				require.Equal(t, value, h.Get(name), name)
				require.Empty(t, h.Get(api.MetadataPrefix+name), "%s must not be mirrored as user metadata", name)
			}
			require.Equal(t, "FULL_OBJECT", h.Get(api.AmzChecksumType))
			require.Empty(t, h.Get(api.AmzChecksumCRC32C))
		}

		for _, h = range read(t, hc, bktName, objName, nil, false) {
			requireNoChecksums(t, h)
		}

		for _, h = range read(t, hc, bktName, objName, map[string]string{api.AmzChecksumMode: "ENABLED", "Range": "bytes=0-2"}, false) {
			requireNoChecksums(t, h)
		}
	})

	t.Run("without checksums", func(t *testing.T) {
		hc := prepareHandlerContext(t)
		bktName, objName := "bucket-no-checksum", "obj"
		createTestBucket(hc, bktName)

		requireNoChecksums(t, put(t, hc, bktName, objName, nil, false))
		for _, h := range read(t, hc, bktName, objName, map[string]string{api.AmzChecksumMode: "ENABLED"}, false) {
			requireNoChecksums(t, h)
		}
	})

	t.Run("SSE-C", func(t *testing.T) {
		hc := prepareHandlerContext(t)
		bktName, objName := "bucket-checksum-ssec", "obj"
		createTestBucket(hc, bktName)

		requireNoChecksums(t, put(t, hc, bktName, objName, sums, true))
		for _, h := range read(t, hc, bktName, objName, map[string]string{api.AmzChecksumMode: "ENABLED"}, true) {
			requireNoChecksums(t, h)
		}
	})
}

// failAtEOF returns err instead of io.EOF, as body checks do.
type failAtEOF struct {
	io.Reader
	err error
}

func (f failAtEOF) Read(p []byte) (int, error) {
	n, err := f.Reader.Read(p)
	if errors.Is(err, io.EOF) {
		err = f.err
	}
	return n, err
}

// bodyCheckFailures are the errors of body checks and the S3 errors they give.
var bodyCheckFailures = []struct {
	name     string
	err      error
	expected s3errors.Error
}{
	{name: "digest", err: s3errors.GetAPIError(s3errors.ErrBadDigest), expected: s3errors.GetAPIError(s3errors.ErrBadDigest)},
	{name: "chunk signature", err: v4.ErrInvalidChunkSignature, expected: s3errors.GetAPIError(s3errors.ErrSignatureDoesNotMatch)},
	{name: "truncated", err: api.ErrBodyLengthMismatch, expected: s3errors.GetAPIError(s3errors.ErrIncompleteBody)},
	// countBody turns it into ErrBodyLengthMismatch.
	{name: "unexpected EOF", err: io.ErrUnexpectedEOF, expected: s3errors.GetAPIError(s3errors.ErrInternalError)},
}

func TestPutObjectBodyCheck(t *testing.T) {
	const content = "content"

	for _, tc := range bodyCheckFailures {
		t.Run(tc.name, func(t *testing.T) {
			hc := prepareHandlerContext(t)

			bktName, objName := "bucket-body-check", "object"
			bktInfo := createTestBucket(hc, bktName)

			w, r := prepareTestPayloadRequest(hc, bktName, objName, failAtEOF{strings.NewReader(content), tc.err})
			r.ContentLength = int64(len(content))
			hc.Handler().PutObjectHandler(w, r)
			assertS3Error(t, w, tc.expected)

			_, err := hc.Layer().GetObjectInfo(hc.Context(), &layer.HeadObjectParams{BktInfo: bktInfo, Object: objName})
			require.Error(t, err)
		})
	}
}
