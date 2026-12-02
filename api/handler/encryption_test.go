package handler

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nspcc-dev/neofs-s3-gw/api"
	"github.com/nspcc-dev/neofs-s3-gw/api/layer"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3errors"
	"github.com/stretchr/testify/require"
)

const (
	aes256Key       = "MTIzNDU2Nzg5MHF3ZXJ0eXVpb3Bhc2RmZ2hqa2x6eGM="
	aes256KeyMD5    = "NtkH/y2maPit+yUkhq4Q7A=="
	partNumberQuery = "partNumber"
	uploadIDQuery   = "uploadId"
)

func TestSimpleGetEncrypted(t *testing.T) {
	tc := prepareHandlerContext(t)

	bktName, objName := "bucket-for-sse-c", "object-to-encrypt"
	bktInfo := createTestBucket(tc, bktName)

	content := "content"
	putEncryptedObject(t, tc, bktName, objName, content)

	objInfo, err := tc.Layer().GetObjectInfo(tc.Context(), &layer.HeadObjectParams{BktInfo: bktInfo, Object: objName})
	require.NoError(t, err)
	obj, err := tc.MockedPool().ReadObject(tc.Context(), layer.PrmObjectRead{Container: bktInfo.CID, Object: objInfo.ID})
	require.NoError(t, err)
	encryptedContent, err := io.ReadAll(obj.Payload)
	require.NoError(t, err)
	require.NotEqual(t, content, string(encryptedContent))

	response, _ := getEncryptedObject(t, tc, bktName, objName)
	require.Equal(t, content, string(response))
}

func TestGetEncryptedRange(t *testing.T) {
	tc := prepareHandlerContext(t)

	bktName, objName := "bucket-for-sse-c", "object-to-encrypt"
	createTestBucket(tc, bktName)

	var sb strings.Builder
	for i := range 1<<16 + 11 {
		switch i {
		case 0:
			sb.Write([]byte("b"))
		case 1<<16 - 2:
			sb.Write([]byte("c"))
		case 1<<16 - 1:
			sb.Write([]byte("d"))
		case 1 << 16:
			sb.Write([]byte("e"))
		case 1<<16 + 1:
			sb.Write([]byte("f"))
		case 1<<16 + 10:
			sb.Write([]byte("g"))
		default:
			sb.Write([]byte("a"))
		}
	}

	content := sb.String()
	putEncryptedObject(t, tc, bktName, objName, content)

	full := getEncryptedObjectRange(t, tc, bktName, objName, 0, sb.Len()-1)
	require.Equalf(t, content, string(full), "expected len: %d, actual len: %d", len(content), len(full))

	beginning := getEncryptedObjectRange(t, tc, bktName, objName, 0, 3)
	require.Equal(t, content[:4], string(beginning))

	middle := getEncryptedObjectRange(t, tc, bktName, objName, 1<<16-3, 1<<16+2)
	require.Equal(t, "acdefa", string(middle))

	end := getEncryptedObjectRange(t, tc, bktName, objName, 1<<16+2, len(content)-1)
	require.Equal(t, "aaaaaaaag", string(end))
}

func TestS3EncryptionSSECMultipartUpload(t *testing.T) {
	tc := prepareHandlerContext(t)
	bktName, objName := "bucket-for-sse-c-multipart-s3-tests", "multipart_enc"
	createTestBucket(tc, bktName)

	objLen := 30 * 1024 * 1024
	partSize := objLen / 6
	headerMetaKey := api.MetadataPrefix + "foo"
	headers := map[string]string{
		headerMetaKey:   "bar",
		api.ContentType: "text/plain",
	}

	data := multipartUploadEncrypted(tc, bktName, objName, headers, objLen, partSize)
	require.Equal(t, objLen, len(data))

	resData, resHeader := getEncryptedObject(t, tc, bktName, objName)
	equalDataSlices(t, data, resData)
	require.Equal(t, headers[api.ContentType], resHeader.Get(api.ContentType))
	require.Equal(t, headers[headerMetaKey], resHeader[headerMetaKey][0])
	require.Equal(t, strconv.Itoa(objLen), resHeader.Get(api.ContentLength))

	checkContentUsingRangeEnc(t, tc, bktName, objName, data, 1000000)
	checkContentUsingRangeEnc(t, tc, bktName, objName, data, 10000000)
}

func equalDataSlices(t *testing.T, expected, actual []byte) {
	require.Equal(t, len(expected), len(actual), "sizes don't match")

	if bytes.Equal(expected, actual) {
		return
	}

	for i := range expected {
		if expected[i] != actual[i] {
			require.Equalf(t, expected[i], actual[i], "differ start with '%d' position, length: %d", i, len(expected))
		}
	}
}

func checkContentUsingRangeEnc(t *testing.T, tc *handlerContext, bktName, objName string, data []byte, step int) {
	var off, toRead, end int

	for off < len(data) {
		toRead = min(len(data)-off, step)
		end = off + toRead - 1

		rangeData := getEncryptedObjectRange(t, tc, bktName, objName, off, end)
		equalDataSlices(t, data[off:end+1], rangeData)

		off += step
	}
}

func multipartUploadEncrypted(hc *handlerContext, bktName, objName string, headers map[string]string, objLen, partsSize int) (objData []byte) {
	multipartInfo := createMultipartUploadEncrypted(hc, bktName, objName, headers)

	var sum, currentPart int
	var etags []string
	adjustedSize := partsSize

	for sum < objLen {
		currentPart++

		sum += partsSize
		if sum > objLen {
			adjustedSize = objLen - sum
		}

		etag, data := uploadPartEncrypted(hc, bktName, objName, multipartInfo.UploadID, currentPart, adjustedSize)
		etags = append(etags, etag)
		objData = append(objData, data...)
	}

	completeMultipartUpload(hc, bktName, objName, multipartInfo.UploadID, etags)
	return
}

func createMultipartUploadEncrypted(hc *handlerContext, bktName, objName string, headers map[string]string) *InitiateMultipartUploadResponse {
	return createMultipartUploadBase(hc, bktName, objName, true, headers)
}

func createMultipartUpload(hc *handlerContext, bktName, objName string, headers map[string]string) *InitiateMultipartUploadResponse {
	return createMultipartUploadBase(hc, bktName, objName, false, headers)
}

func createMultipartUploadBase(hc *handlerContext, bktName, objName string, encrypted bool, headers map[string]string) *InitiateMultipartUploadResponse {
	w, r := prepareTestRequest(hc, bktName, objName, nil)
	if encrypted {
		setEncryptHeaders(r)
	}
	setHeaders(r, headers)
	hc.Handler().CreateMultipartUploadHandler(w, r)
	multipartInitInfo := &InitiateMultipartUploadResponse{}
	readResponse(hc.t, w, http.StatusOK, multipartInitInfo)

	return multipartInitInfo
}

func completeMultipartUpload(hc *handlerContext, bktName, objName, uploadID string, partsETags []string) {
	query := make(url.Values)
	query.Set(uploadIDQuery, uploadID)
	complete := &CompleteMultipartUpload{
		Parts: []*layer.CompletedPart{},
	}
	for i, tag := range partsETags {
		complete.Parts = append(complete.Parts, &layer.CompletedPart{
			ETag:       tag,
			PartNumber: i + 1,
		})
	}

	w, r := prepareTestFullRequest(hc, bktName, objName, query, complete)
	hc.Handler().CompleteMultipartUploadHandler(w, r)
	assertStatus(hc.t, w, http.StatusOK)
}

func uploadPartEncrypted(hc *handlerContext, bktName, objName, uploadID string, num, size int) (string, []byte) {
	return uploadPartBase(hc, bktName, objName, true, uploadID, num, size)
}

func uploadPart(hc *handlerContext, bktName, objName, uploadID string, num, size int) (string, []byte) {
	return uploadPartBase(hc, bktName, objName, false, uploadID, num, size)
}

func uploadPartBase(hc *handlerContext, bktName, objName string, encrypted bool, uploadID string, num, size int) (string, []byte) {
	partBody := make([]byte, size)
	_, _ = rand.Read(partBody)

	query := make(url.Values)
	query.Set(uploadIDQuery, uploadID)
	query.Set(partNumberQuery, strconv.Itoa(num))

	w, r := prepareTestRequestWithQuery(hc, bktName, objName, query, partBody)
	if encrypted {
		setEncryptHeaders(r)
	}
	hc.Handler().UploadPartHandler(w, r)
	assertStatus(hc.t, w, http.StatusOK)

	return w.Header().Get(api.ETag), partBody
}

func TestMultipartEncrypted(t *testing.T) {
	partSize := 5*1048576 + 1<<16 - 5 // 5MB (min part size) + 64kb (cipher block size) - 5 (to check corner range)

	hc := prepareHandlerContext(t)

	bktName, objName := "bucket-for-sse-c-multipart", "object-to-encrypt-multipart"
	createTestBucket(hc, bktName)

	multipartInitInfo := createMultipartUploadEncrypted(hc, bktName, objName, map[string]string{})
	part1ETag, part1 := uploadPartEncrypted(hc, bktName, objName, multipartInitInfo.UploadID, 1, partSize)
	part2ETag, part2 := uploadPartEncrypted(hc, bktName, objName, multipartInitInfo.UploadID, 2, 5)
	completeMultipartUpload(hc, bktName, objName, multipartInitInfo.UploadID, []string{part1ETag, part2ETag})

	res, _ := getEncryptedObject(t, hc, bktName, objName)
	require.Equal(t, len(part1)+len(part2), len(res))
	require.Equal(t, slices.Concat(part1, part2), res)

	part2Range := getEncryptedObjectRange(t, hc, bktName, objName, len(part1), len(part1)+len(part2)-1)
	require.Equal(t, part2[0:], part2Range)
}

func putEncryptedObject(t *testing.T, tc *handlerContext, bktName, objName, content string) {
	body := bytes.NewReader([]byte(content))
	w, r := prepareTestPayloadRequest(tc, bktName, objName, body)
	setEncryptHeaders(r)
	tc.Handler().PutObjectHandler(w, r)
	assertStatus(t, w, http.StatusOK)
}

func getEncryptedObject(t *testing.T, tc *handlerContext, bktName, objName string) ([]byte, http.Header) {
	w, r := prepareTestRequest(tc, bktName, objName, nil)
	setEncryptHeaders(r)
	tc.Handler().GetObjectHandler(w, r)
	assertStatus(t, w, http.StatusOK)
	body := w.Result().Body
	content, err := io.ReadAll(body)
	body.Close()
	require.NoError(t, err)
	return content, w.Header()
}

func getEncryptedObjectRange(t *testing.T, tc *handlerContext, bktName, objName string, start, end int) []byte {
	w, r := prepareTestRequest(tc, bktName, objName, nil)
	setEncryptHeaders(r)
	r.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	tc.Handler().GetObjectHandler(w, r)
	assertStatus(t, w, http.StatusPartialContent)
	body := w.Result().Body
	content, err := io.ReadAll(body)
	body.Close()
	require.NoError(t, err)
	return content
}

func setEncryptHeaders(r *http.Request) {
	r.TLS = &tls.ConnectionState{}
	r.Header.Set(api.AmzServerSideEncryptionCustomerAlgorithm, layer.AESEncryptionAlgorithm)
	r.Header.Set(api.AmzServerSideEncryptionCustomerKey, aes256Key)
	r.Header.Set(api.AmzServerSideEncryptionCustomerKeyMD5, aes256KeyMD5)
}

func setHeaders(r *http.Request, header map[string]string) {
	for key, val := range header {
		r.Header.Set(key, val)
	}
}

func TestUnsupportedSSE(t *testing.T) {
	hc := prepareHandlerContext(t)

	bktName, objName := "bucket-unsupported-sse", "object"
	bktInfo := createTestBucket(hc, bktName)
	putObjectContent(hc, bktName, "source", "content")
	upload := createMultipartUpload(hc, bktName, "multipart", nil)

	partQuery := make(url.Values)
	partQuery.Set(uploadIDQuery, upload.UploadID)
	partQuery.Set(partNumberQuery, "1")

	postRequest := func(form map[string][]string) (*httptest.ResponseRecorder, *http.Request) {
		form["key"] = []string{objName}
		form["file"] = []string{"content"}

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, defaultURL, nil)
		r.MultipartForm = &multipart.Form{Value: form}
		reqInfo := api.NewReqInfo(w, r, api.ObjectRequest{Bucket: bktName, Object: objName})

		return w, r.WithContext(api.SetReqInfo(hc.Context(), reqInfo))
	}

	unsupported := s3errors.GetAPIError(s3errors.ErrUnsupportedEncryption)
	assertNotStored := func(t *testing.T) {
		_, err := hc.Layer().GetObjectInfo(hc.Context(), &layer.HeadObjectParams{BktInfo: bktInfo, Object: objName})
		require.ErrorIs(t, err, s3errors.GetAPIError(s3errors.ErrNoSuchKey))
	}

	for _, tc := range []struct {
		name    string
		headers http.Header
	}{
		{name: "sse-s3", headers: http.Header{api.AmzServerSideEncryption: {"AES256"}}},
		{name: "sse-kms", headers: http.Header{
			api.AmzServerSideEncryption:            {"aws:kms"},
			api.AmzServerSideEncryptionAwsKmsKeyID: {"alias/key"},
		}},
		{name: "kms key only", headers: http.Header{api.AmzServerSideEncryptionAwsKmsKeyID: {"alias/key"}}},
		{name: "context only", headers: http.Header{api.AmzServerSideEncryptionContext: {"e30="}}},
		{name: "bucket key only", headers: http.Header{api.AmzServerSideEncryptionBucketKeyEnabled: {"true"}}},
		{name: "empty first value", headers: http.Header{api.AmzServerSideEncryption: {"", "AES256"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("put", func(t *testing.T) {
				w, r := prepareTestPayloadRequest(hc, bktName, objName, bytes.NewReader([]byte("content")))
				maps.Copy(r.Header, tc.headers)
				hc.Handler().PutObjectHandler(w, r)
				assertS3Error(t, w, unsupported)
				assertNotStored(t)
			})

			t.Run("copy", func(t *testing.T) {
				w, r := prepareTestRequest(hc, bktName, objName, nil)
				r.Header.Set(api.AmzCopySource, bktName+"/source")
				maps.Copy(r.Header, tc.headers)
				hc.Handler().CopyObjectHandler(w, r)
				assertS3Error(t, w, unsupported)
				assertNotStored(t)
			})

			t.Run("create multipart upload", func(t *testing.T) {
				w, r := prepareTestRequest(hc, bktName, objName, nil)
				maps.Copy(r.Header, tc.headers)
				hc.Handler().CreateMultipartUploadHandler(w, r)
				assertS3Error(t, w, unsupported)

				uploads, err := hc.Layer().ListMultipartUploads(hc.Context(), &layer.ListMultipartUploadsParams{
					Bkt:        bktInfo,
					MaxUploads: 10,
					Prefix:     objName,
				})
				require.NoError(t, err)
				require.Empty(t, uploads.Uploads)
			})

			t.Run("upload part", func(t *testing.T) {
				w, r := prepareTestRequestWithQuery(hc, bktName, "multipart", partQuery, []byte("content"))
				maps.Copy(r.Header, tc.headers)
				hc.Handler().UploadPartHandler(w, r)
				assertS3Error(t, w, unsupported)
			})

			t.Run("upload part copy", func(t *testing.T) {
				w, r := prepareTestRequestWithQuery(hc, bktName, "multipart", partQuery, nil)
				r.Header.Set(api.AmzCopySource, bktName+"/source")
				maps.Copy(r.Header, tc.headers)
				hc.Handler().UploadPartCopy(w, r)
				assertS3Error(t, w, unsupported)
			})

			t.Run("post form", func(t *testing.T) {
				form := make(map[string][]string)
				for key, values := range tc.headers {
					form[strings.ToLower(key)] = values
				}

				w, r := postRequest(form)
				hc.Handler().PostObject(w, r)
				assertS3Error(t, w, unsupported)
				assertNotStored(t)
			})

			t.Run("post headers", func(t *testing.T) {
				w, r := postRequest(make(map[string][]string))
				maps.Copy(r.Header, tc.headers)
				hc.Handler().PostObject(w, r)
				assertS3Error(t, w, unsupported)
				assertNotStored(t)
			})
		})
	}

	t.Run("bucket key disabled", func(t *testing.T) {
		w, r := prepareTestPayloadRequest(hc, bktName, objName, bytes.NewReader([]byte("content")))
		r.Header.Set(api.AmzServerSideEncryptionBucketKeyEnabled, "false")
		hc.Handler().PutObjectHandler(w, r)
		assertStatus(t, w, http.StatusOK)
	})
}

func TestPostObjectSSEC(t *testing.T) {
	hc := prepareHandlerContext(t)

	bktName := "bucket-post-sse-c"
	bktInfo := createTestBucket(hc, bktName)

	var (
		algorithm = strings.ToLower(api.AmzServerSideEncryptionCustomerAlgorithm)
		key       = strings.ToLower(api.AmzServerSideEncryptionCustomerKey)
		keyMD5    = strings.ToLower(api.AmzServerSideEncryptionCustomerKeyMD5)
	)

	ssecForm := func() map[string][]string {
		return map[string][]string{
			algorithm: {layer.AESEncryptionAlgorithm},
			key:       {aes256Key},
			keyMD5:    {aes256KeyMD5},
		}
	}

	postRequest := func(objName string, form map[string][]string) (*httptest.ResponseRecorder, *http.Request) {
		form["key"] = []string{objName}
		form["file"] = []string{"content"}

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, defaultURL, nil)
		r.TLS = &tls.ConnectionState{}
		r.MultipartForm = &multipart.Form{Value: form}
		reqInfo := api.NewReqInfo(w, r, api.ObjectRequest{Bucket: bktName, Object: objName})

		return w, r.WithContext(api.SetReqInfo(hc.Context(), reqInfo))
	}

	withPolicy := func(form map[string][]string, conditions ...string) map[string][]string {
		policy := `{"expiration": "` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) +
			`", "conditions": [{"bucket": "` + bktName + `"}, ["starts-with", "$key", ""]` +
			strings.Join(append([]string{""}, conditions...), ", ") + `]}`
		form["policy"] = []string{base64.StdEncoding.EncodeToString([]byte(policy))}
		return form
	}

	assertEncrypted := func(t *testing.T, w *httptest.ResponseRecorder, objName string) {
		assertStatus(t, w, http.StatusNoContent)
		require.Equal(t, layer.AESEncryptionAlgorithm, w.Header().Get(api.AmzServerSideEncryptionCustomerAlgorithm))
		require.Equal(t, aes256KeyMD5, w.Header().Get(api.AmzServerSideEncryptionCustomerKeyMD5))

		objInfo, err := hc.Layer().GetObjectInfo(hc.Context(), &layer.HeadObjectParams{BktInfo: bktInfo, Object: objName})
		require.NoError(t, err)
		obj, err := hc.MockedPool().ReadObject(hc.Context(), layer.PrmObjectRead{Container: bktInfo.CID, Object: objInfo.ID})
		require.NoError(t, err)
		stored, err := io.ReadAll(obj.Payload)
		require.NoError(t, err)
		require.NotEqual(t, "content", string(stored))

		content, _ := getEncryptedObject(t, hc, bktName, objName)
		require.Equal(t, "content", string(content))

		w, r := prepareTestRequest(hc, bktName, objName, nil)
		hc.Handler().GetObjectHandler(w, r)
		assertS3Error(t, w, s3errors.GetAPIError(s3errors.ErrBadRequest))
	}

	assertRejected := func(t *testing.T, w *httptest.ResponseRecorder, objName string, expected s3errors.Error) {
		assertS3Error(t, w, expected)

		_, err := hc.Layer().GetObjectInfo(hc.Context(), &layer.HeadObjectParams{BktInfo: bktInfo, Object: objName})
		require.ErrorIs(t, err, s3errors.GetAPIError(s3errors.ErrNoSuchKey))
	}

	t.Run("form", func(t *testing.T) {
		w, r := postRequest("form", ssecForm())
		hc.Handler().PostObject(w, r)
		assertEncrypted(t, w, "form")
	})

	t.Run("policy with sse-c conditions", func(t *testing.T) {
		form := withPolicy(ssecForm(),
			`{"`+algorithm+`": "AES256"}`,
			`{"`+key+`": "`+aes256Key+`"}`,
			`{"`+keyMD5+`": "`+aes256KeyMD5+`"}`)

		w, r := postRequest("policy", form)
		hc.Handler().PostObject(w, r)
		assertEncrypted(t, w, "policy")
	})

	t.Run("policy without sse-c conditions", func(t *testing.T) {
		w, r := postRequest("no-policy-conditions", withPolicy(ssecForm()))
		hc.Handler().PostObject(w, r)
		assertRejected(t, w, "no-policy-conditions", s3errors.GetAPIError(s3errors.ErrPostPolicyConditionInvalidFormat))
	})

	t.Run("headers", func(t *testing.T) {
		for _, name := range []string{
			api.AmzServerSideEncryptionCustomerAlgorithm,
			api.AmzServerSideEncryptionCustomerKey,
			api.AmzServerSideEncryptionCustomerKeyMD5,
		} {
			t.Run(name, func(t *testing.T) {
				w, r := postRequest("headers", withPolicy(make(map[string][]string)))
				setEncryptHeaders(r)
				for _, other := range []string{algorithm, key, keyMD5} {
					if !strings.EqualFold(other, name) {
						r.Header.Del(other)
					}
				}
				hc.Handler().PostObject(w, r)
				assertRejected(t, w, "headers", s3errors.GetAPIError(s3errors.ErrInvalidArgument))
			})
		}
	})

	t.Run("partial parameters", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			omit     string
			expected s3errors.ErrorCode
		}{
			{name: "no algorithm", omit: algorithm, expected: s3errors.ErrInvalidEncryptionAlgorithm},
			{name: "no key", omit: key, expected: s3errors.ErrInvalidSSECustomerKey},
			{name: "no key md5", omit: keyMD5, expected: s3errors.ErrSSECustomerKeyMD5Mismatch},
		} {
			t.Run(tc.name, func(t *testing.T) {
				form := ssecForm()
				delete(form, tc.omit)

				w, r := postRequest("partial", form)
				hc.Handler().PostObject(w, r)
				assertRejected(t, w, "partial", s3errors.GetAPIError(tc.expected))
			})
		}

		t.Run("algorithm only", func(t *testing.T) {
			w, r := postRequest("partial", map[string][]string{algorithm: {layer.AESEncryptionAlgorithm}})
			hc.Handler().PostObject(w, r)
			assertRejected(t, w, "partial", s3errors.GetAPIError(s3errors.ErrInvalidSSECustomerKey))
		})
	})

	t.Run("key md5 mismatch", func(t *testing.T) {
		form := ssecForm()
		form[keyMD5] = []string{"AAAAAAAAAAAAAAAAAAAAAA=="}

		w, r := postRequest("mismatch", form)
		hc.Handler().PostObject(w, r)
		assertRejected(t, w, "mismatch", s3errors.GetAPIError(s3errors.ErrSSECustomerKeyMD5Mismatch))
	})
}
