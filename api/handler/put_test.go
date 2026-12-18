package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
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

func TestPostObjectChecksum(t *testing.T) {
	const content = "content"

	var (
		crc32Field     = strings.ToLower(api.AmzChecksumCRC32)
		sha256Field    = strings.ToLower(api.AmzChecksumSHA256)
		algorithmField = strings.ToLower(api.AmzChecksumAlgorithm)
		crc32Value     = checksumOf(api.AmzChecksumCRC32, []byte(content))
		sha256Value    = checksumOf(api.AmzChecksumSHA256, []byte(content))
		allHeaders     = append(slices.Clone(api.ChecksumObjectHeaders), api.AmzChecksumType)
	)

	hc := prepareHandlerContext(t)
	bktName := "bucket-post-checksum"
	bktInfo := createTestBucket(hc, bktName)

	post := func(objName string, form map[string][]string, encrypted bool) *httptest.ResponseRecorder {
		form["key"] = []string{objName}
		form["file"] = []string{content}
		if encrypted {
			form[strings.ToLower(api.AmzServerSideEncryptionCustomerAlgorithm)] = []string{layer.AESEncryptionAlgorithm}
			form[strings.ToLower(api.AmzServerSideEncryptionCustomerKey)] = []string{aes256Key}
			form[strings.ToLower(api.AmzServerSideEncryptionCustomerKeyMD5)] = []string{aes256KeyMD5}
		}

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, defaultURL, nil)
		if encrypted {
			r.TLS = &tls.ConnectionState{}
		}
		r.MultipartForm = &multipart.Form{Value: form}
		reqInfo := api.NewReqInfo(w, r, api.ObjectRequest{Bucket: bktName, Object: objName})

		hc.Handler().PostObject(w, r.WithContext(api.SetReqInfo(hc.Context(), reqInfo)))
		return w
	}

	read := func(t *testing.T, objName string, encrypted bool) []http.Header {
		var res []http.Header
		for _, handle := range []func(http.ResponseWriter, *http.Request){hc.Handler().HeadObjectHandler, hc.Handler().GetObjectHandler} {
			w, r := prepareTestRequest(hc, bktName, objName, nil)
			r.Header.Set(api.AmzChecksumMode, "ENABLED")
			if encrypted {
				setEncryptHeaders(r)
			}
			handle(w, r)
			assertStatus(t, w, http.StatusOK)
			res = append(res, w.Header())
		}
		return res
	}

	requireNotStored := func(t *testing.T, objName string) {
		_, err := hc.Layer().GetObjectInfo(hc.Context(), &layer.HeadObjectParams{BktInfo: bktInfo, Object: objName})
		require.ErrorIs(t, err, s3errors.GetAPIError(s3errors.ErrNoSuchKey))
	}

	t.Run("stored and returned", func(t *testing.T) {
		w := post("valid", map[string][]string{
			algorithmField: {"CRC32"},
			crc32Field:     {crc32Value},
			sha256Field:    {sha256Value},
		}, false)
		assertStatus(t, w, http.StatusNoContent)

		for _, h := range append(read(t, "valid", false), w.Header()) {
			require.Equal(t, crc32Value, h.Get(api.AmzChecksumCRC32))
			require.Equal(t, sha256Value, h.Get(api.AmzChecksumSHA256))
			require.Equal(t, "FULL_OBJECT", h.Get(api.AmzChecksumType))
			require.Empty(t, h.Get(api.AmzChecksumCRC32C))
			require.Empty(t, h.Get(api.MetadataPrefix+api.AmzChecksumCRC32))
		}

		require.Equal(t, &Checksum{
			ChecksumCRC32:  crc32Value,
			ChecksumSHA256: sha256Value,
			ChecksumType:   "FULL_OBJECT",
		}, getObjectAttributes(hc, bktName, "valid", checksum).Checksum)
	})

	t.Run("mismatch", func(t *testing.T) {
		w := post("mismatch", map[string][]string{
			crc32Field: {checksumOf(api.AmzChecksumCRC32, []byte("other"))},
		}, false)
		assertS3Error(t, w, s3errors.GetAPIError(s3errors.ErrBadDigest))
		requireNotStored(t, "mismatch")
	})

	for _, tc := range []struct {
		name string
		form map[string][]string
	}{
		{name: "algorithm without checksum", form: map[string][]string{algorithmField: {"SHA256"}}},
		{name: "algorithm of another checksum", form: map[string][]string{algorithmField: {"SHA256"}, crc32Field: {crc32Value}}},
		{name: "unknown algorithm", form: map[string][]string{algorithmField: {"MD5"}}},
		{name: "malformed checksum", form: map[string][]string{crc32Field: {sha256Value}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objName := strings.ReplaceAll(tc.name, " ", "-")
			assertS3Error(t, post(objName, tc.form, false), s3errors.GetAPIError(s3errors.ErrInvalidRequest))
			requireNotStored(t, objName)
		})
	}

	t.Run("SSE-C", func(t *testing.T) {
		w := post("ssec", map[string][]string{crc32Field: {crc32Value}}, true)
		assertStatus(t, w, http.StatusNoContent)

		for _, h := range append(read(t, "ssec", true), w.Header()) {
			for _, name := range allHeaders {
				require.Empty(t, h.Get(name), name)
			}
		}
	})

	t.Run("SSE-C mismatch", func(t *testing.T) {
		w := post("ssec-mismatch", map[string][]string{
			crc32Field: {checksumOf(api.AmzChecksumCRC32, []byte("other"))},
		}, true)
		assertS3Error(t, w, s3errors.GetAPIError(s3errors.ErrBadDigest))
		requireNotStored(t, "ssec-mismatch")
	})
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

// checksumOf returns the base64 x-amz-checksum-* value of payload.
func checksumOf(name string, payload []byte) string {
	h := v4.NewChecksumHash(name)
	h.Write(payload)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// unsignedTrailerBody returns payload in the STREAMING-UNSIGNED-PAYLOAD-TRAILER
// encoding, ending with the trailer line.
func unsignedTrailerBody(t *testing.T, payload []byte, trailer string) io.ReadCloser {
	var buf bytes.Buffer
	for chunk := range slices.Chunk(payload, 64) {
		_, _ = fmt.Fprintf(&buf, "%x\r\n%s\r\n", len(chunk), chunk)
	}
	_, _ = fmt.Fprintf(&buf, "0\r\n%s\r\n\r\n", trailer)

	name, _, _ := strings.Cut(trailer, ":")
	body, err := v4.NewChunkedReaderWithTrail(io.NopCloser(&buf), name)
	require.NoError(t, err)
	return body
}

// signedTrailerBody returns the STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER
// example of https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-streaming-trailers.html,
// its payload and checksum.
func signedTrailerBody(t *testing.T) (io.ReadCloser, []byte, string) {
	const (
		seed      = "106e2a8a18243abcf37539882f36619c00e2dfc72633413f02d3b74544bfeb8e"
		chunkOne  = "10000;chunk-signature=b474d8862b1487a5145d686f57f013e54db672cee1c953b3010fb58501ef5aa2\r\n"
		chunkTwo  = "400;chunk-signature=1c1344b170168f8e65b41376b44b20fe354e373826ccbbe2c1d40a8cae51e5c7\r\n"
		chunkLast = "0;chunk-signature=2ca2aba2005185cf7159c6277faf83795951dd77a3a99e6e65d5c9f85863f992\r\n"
		checksum  = "sOO8/Q=="
		trailer   = "x-amz-checksum-crc32c:" + checksum + "\r\nx-amz-trailer-signature:d81f82fc3505edab99d459891051a732e8730629a2e4a59689829ca17fe2e435\r\n\r\n"
	)

	payload := bytes.Repeat([]byte{'a'}, 65536+1024)

	var buf bytes.Buffer
	buf.WriteString(chunkOne)
	buf.Write(payload[:65536])
	buf.WriteString("\r\n" + chunkTwo)
	buf.Write(payload[65536:])
	buf.WriteString("\r\n" + chunkLast + trailer)

	seedSignature, err := hex.DecodeString(seed)
	require.NoError(t, err)

	creds := aws.Credentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	signer := v4.NewChunkSigner("us-east-1", "s3", seedSignature, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC), creds)

	body, err := v4.NewChunkedReaderWithSignedTrail(io.NopCloser(&buf), signer, "x-amz-checksum-crc32c")
	require.NoError(t, err)
	return body, payload, checksum
}

func TestPutObjectTrailerChecksum(t *testing.T) {
	put := func(t *testing.T, hc *handlerContext, bktName, objName string, body io.ReadCloser, size int, trailer string, encrypted bool) *httptest.ResponseRecorder {
		w, r := prepareTestPayloadRequest(hc, bktName, objName, nil)
		r.Body = body
		r.Header.Set("X-Amz-Trailer", trailer)
		r.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(size))
		if encrypted {
			setEncryptHeaders(r)
		}
		hc.Handler().PutObjectHandler(w, r)
		return w
	}

	// read returns HeadObject and GetObject responses with x-amz-checksum-mode: ENABLED.
	read := func(t *testing.T, hc *handlerContext, bktName, objName string, payload []byte, encrypted bool) []http.Header {
		var res []http.Header
		for i, handle := range []func(http.ResponseWriter, *http.Request){hc.Handler().HeadObjectHandler, hc.Handler().GetObjectHandler} {
			w, r := prepareTestRequest(hc, bktName, objName, nil)
			r.Header.Set(api.AmzChecksumMode, "ENABLED")
			if encrypted {
				setEncryptHeaders(r)
			}
			handle(w, r)
			assertStatus(t, w, http.StatusOK)
			if i == 1 {
				require.Equal(t, string(payload), w.Body.String())
			}
			res = append(res, w.Header())
		}
		return res
	}

	requireChecksum := func(t *testing.T, h http.Header, name, value string) {
		require.Equal(t, value, h.Get(name), name)
		require.Equal(t, "FULL_OBJECT", h.Get(api.AmzChecksumType))
		for _, other := range api.ChecksumObjectHeaders {
			if other != name {
				require.Empty(t, h.Get(other), other)
			}
		}
	}

	t.Run("unsigned", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			size          int
			maxObjectSize int64
		}{
			{name: "single object", size: 1000},
			{name: "empty", size: 0},
			{name: "split", size: 1000, maxObjectSize: 64},
			{name: "split, multiple of chunk", size: 1024, maxObjectSize: 64},
		} {
			t.Run(tc.name, func(t *testing.T) {
				hc := prepareHandlerContext(t)
				if tc.maxObjectSize > 0 {
					hc.tp.SetMaxObjectSize(tc.maxObjectSize)
				}
				bktName, objName := "bucket-trailer", "obj"
				createTestBucket(hc, bktName)

				var (
					payload = bytes.Repeat([]byte("0123456789"), tc.size/10+1)[:tc.size]
					value   = checksumOf(api.AmzChecksumCRC64NVME, payload)
					sha     = sha256.Sum256(payload)
					before  = len(hc.tp.Objects())
				)

				w := put(t, hc, bktName, objName, unsignedTrailerBody(t, payload, "x-amz-checksum-crc64nvme:"+value), tc.size, "x-amz-checksum-crc64nvme", false)
				assertStatus(t, w, http.StatusOK)
				requireChecksum(t, w.Header(), api.AmzChecksumCRC64NVME, value)
				require.Equal(t, hex.EncodeToString(sha[:]), strings.Trim(w.Header().Get(api.ETag), `"`))

				stored := len(hc.tp.Objects()) - before
				if tc.maxObjectSize > 0 {
					require.Greater(t, stored, 1, "payload over the object size must be split")
				} else {
					require.Equal(t, 1, stored)
				}

				for _, h := range read(t, hc, bktName, objName, payload, false) {
					requireChecksum(t, h, api.AmzChecksumCRC64NVME, value)
					require.Equal(t, hex.EncodeToString(sha[:]), strings.Trim(h.Get(api.ETag), `"`))
				}
			})
		}
	})

	t.Run("signed", func(t *testing.T) {
		hc := prepareHandlerContext(t)
		bktName, objName := "bucket-signed-trailer", "obj"
		createTestBucket(hc, bktName)

		body, payload, value := signedTrailerBody(t)
		w := put(t, hc, bktName, objName, body, len(payload), "x-amz-checksum-crc32c", false)
		assertStatus(t, w, http.StatusOK)
		requireChecksum(t, w.Header(), api.AmzChecksumCRC32C, value)

		for _, h := range read(t, hc, bktName, objName, payload, false) {
			requireChecksum(t, h, api.AmzChecksumCRC32C, value)
		}
	})

	t.Run("checksum mismatch", func(t *testing.T) {
		hc := prepareHandlerContext(t)
		bktName, objName := "bucket-trailer-mismatch", "obj"
		createTestBucket(hc, bktName)

		payload := []byte("content")
		w := put(t, hc, bktName, objName, unsignedTrailerBody(t, payload, "x-amz-checksum-crc32:"+checksumOf(api.AmzChecksumCRC32, []byte("other"))), len(payload), "x-amz-checksum-crc32", false)
		require.GreaterOrEqual(t, w.Code, http.StatusBadRequest)

		w, r := prepareTestRequest(hc, bktName, objName, nil)
		hc.Handler().HeadObjectHandler(w, r)
		assertStatus(t, w, http.StatusNotFound)
	})

	t.Run("SSE-C", func(t *testing.T) {
		hc := prepareHandlerContext(t)
		bktName, objName := "bucket-trailer-ssec", "obj"
		createTestBucket(hc, bktName)

		payload := []byte("content")
		w := put(t, hc, bktName, objName, unsignedTrailerBody(t, payload, "x-amz-checksum-crc32:"+checksumOf(api.AmzChecksumCRC32, payload)), len(payload), "x-amz-checksum-crc32", true)
		assertStatus(t, w, http.StatusOK)

		for _, h := range append(read(t, hc, bktName, objName, payload, true), w.Header()) {
			for _, name := range append(slices.Clone(api.ChecksumObjectHeaders), api.AmzChecksumType) {
				require.Empty(t, h.Get(name), name)
			}
		}
	})
}

func TestUploadPartChecksum(t *testing.T) {
	hc := prepareHandlerContext(t)
	bktName, objName := "bucket-part-checksum", "obj"
	createTestBucket(hc, bktName)

	payload := []byte("part content")

	upload := func(t *testing.T, num int, body io.ReadCloser, header map[string]string, encrypted bool) http.Header {
		uploadID := createMultipartUploadBase(hc, bktName, objName, encrypted, nil).UploadID

		query := make(url.Values)
		query.Set(uploadIDQuery, uploadID)
		query.Set(partNumberQuery, strconv.Itoa(num))

		w, r := prepareTestRequestWithQuery(hc, bktName, objName, query, payload)
		if body != nil {
			r.Body = body
		}
		setHeaders(r, header)
		if encrypted {
			setEncryptHeaders(r)
		}
		hc.Handler().UploadPartHandler(w, r)
		assertStatus(t, w, http.StatusOK)
		return w.Header()
	}

	t.Run("header", func(t *testing.T) {
		value := checksumOf(api.AmzChecksumSHA1, payload)
		h := upload(t, 1, nil, map[string]string{api.AmzChecksumSHA1: value}, false)
		require.Equal(t, value, h.Get(api.AmzChecksumSHA1))
	})

	t.Run("unsigned trailer", func(t *testing.T) {
		value := checksumOf(api.AmzChecksumCRC32, payload)
		body := unsignedTrailerBody(t, payload, "x-amz-checksum-crc32:"+value)
		h := upload(t, 2, body, map[string]string{"X-Amz-Trailer": "x-amz-checksum-crc32", "X-Amz-Decoded-Content-Length": strconv.Itoa(len(payload))}, false)
		require.Equal(t, value, h.Get(api.AmzChecksumCRC32))
	})

	t.Run("signed trailer", func(t *testing.T) {
		body, signedPayload, value := signedTrailerBody(t)
		h := upload(t, 1, body, map[string]string{"X-Amz-Trailer": "x-amz-checksum-crc32c", "X-Amz-Decoded-Content-Length": strconv.Itoa(len(signedPayload))}, false)
		require.Equal(t, value, h.Get(api.AmzChecksumCRC32C))
	})

	t.Run("SSE-C", func(t *testing.T) {
		h := upload(t, 1, nil, map[string]string{api.AmzChecksumSHA1: checksumOf(api.AmzChecksumSHA1, payload)}, true)
		require.Empty(t, h.Get(api.AmzChecksumSHA1))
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
