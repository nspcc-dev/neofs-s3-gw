package handler

import (
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/nspcc-dev/neofs-s3-gw/api"
	"github.com/stretchr/testify/require"
)

func TestGetObjectPartsAttributes(t *testing.T) {
	hc := prepareHandlerContext(t)

	bktName := "bucket-get-attributes"
	objName, objMultipartName := "object", "object-multipart"
	partSize := 8

	createTestBucket(hc, bktName)

	putObject(t, hc, bktName, objName)
	result := getObjectAttributes(hc, bktName, objName, objectParts)
	require.Nil(t, result.ObjectParts)

	multipartUpload := createMultipartUpload(hc, bktName, objMultipartName, map[string]string{})
	etag, _ := uploadPart(hc, bktName, objMultipartName, multipartUpload.UploadID, 1, partSize)
	completeMultipartUpload(hc, bktName, objMultipartName, multipartUpload.UploadID, []string{etag})

	result = getObjectAttributes(hc, bktName, objMultipartName, objectParts)
	require.NotNil(t, result.ObjectParts)
	require.Len(t, result.ObjectParts.Parts, 1)
	require.Equal(t, etag, result.ObjectParts.Parts[0].ChecksumSHA256)
	require.Equal(t, partSize, result.ObjectParts.Parts[0].Size)
	require.Equal(t, 1, result.ObjectParts.PartsCount)
}

func getObjectAttributes(hc *handlerContext, bktName, objName string, attrs ...string) *GetObjectAttributesResponse {
	w, r := prepareTestRequest(hc, bktName, objName, nil)
	r.Header.Set(api.AmzObjectAttributes, strings.Join(attrs, ","))
	hc.Handler().GetObjectAttributesHandler(w, r)
	result := &GetObjectAttributesResponse{}
	parseTestResponse(hc.t, w, result)

	return result
}

func TestGetObjectAttributesChecksum(t *testing.T) {
	hc := prepareHandlerContext(t)
	bktName := "bucket-attributes-checksum"
	createTestBucket(hc, bktName)

	payload := []byte("content")

	t.Run("header", func(t *testing.T) {
		var (
			crc32Value  = checksumOf(api.AmzChecksumCRC32, payload)
			sha256Value = checksumOf(api.AmzChecksumSHA256, payload)
		)

		w, r := prepareTestPayloadRequest(hc, bktName, "header", bytes.NewReader(payload))
		r.Header.Set(api.AmzChecksumCRC32, crc32Value)
		r.Header.Set(api.AmzChecksumSHA256, sha256Value)
		hc.Handler().PutObjectHandler(w, r)
		assertStatus(t, w, http.StatusOK)

		result := getObjectAttributes(hc, bktName, "header", checksum)
		require.Equal(t, &Checksum{
			ChecksumCRC32:  crc32Value,
			ChecksumSHA256: sha256Value,
			ChecksumType:   "FULL_OBJECT",
		}, result.Checksum)
	})

	t.Run("trailer", func(t *testing.T) {
		value := checksumOf(api.AmzChecksumCRC64NVME, payload)

		w, r := prepareTestPayloadRequest(hc, bktName, "trailer", nil)
		r.Body = unsignedTrailerBody(t, payload, "x-amz-checksum-crc64nvme:"+value)
		r.Header.Set("X-Amz-Trailer", "x-amz-checksum-crc64nvme")
		r.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(len(payload)))
		hc.Handler().PutObjectHandler(w, r)
		assertStatus(t, w, http.StatusOK)

		result := getObjectAttributes(hc, bktName, "trailer", checksum)
		require.Equal(t, &Checksum{ChecksumCRC64NVME: value, ChecksumType: "FULL_OBJECT"}, result.Checksum)
	})

	t.Run("without checksum", func(t *testing.T) {
		putObject(t, hc, bktName, "plain")

		result := getObjectAttributes(hc, bktName, "plain", checksum, eTag)
		require.Equal(t, &Checksum{ChecksumSHA256: result.ETag}, result.Checksum)
	})
}
