package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/nspcc-dev/neofs-s3-gw/api"
	"github.com/nspcc-dev/neofs-s3-gw/api/data"
	"github.com/nspcc-dev/neofs-s3-gw/api/layer"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3errors"
	"github.com/nspcc-dev/neofs-sdk-go/object"
	"go.uber.org/zap"
)

type (
	GetObjectAttributesResponse struct {
		ETag         string       `xml:"ETag,omitempty"`
		Checksum     *Checksum    `xml:"Checksum,omitempty"`
		ObjectSize   int64        `xml:"ObjectSize,omitempty"`
		StorageClass string       `xml:"StorageClass,omitempty"`
		ObjectParts  *ObjectParts `xml:"ObjectParts,omitempty"`
	}

	Checksum struct {
		ChecksumCRC32     string `xml:"ChecksumCRC32,omitempty"`
		ChecksumCRC32C    string `xml:"ChecksumCRC32C,omitempty"`
		ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME,omitempty"`
		ChecksumSHA1      string `xml:"ChecksumSHA1,omitempty"`
		ChecksumSHA256    string `xml:"ChecksumSHA256,omitempty"`
		ChecksumType      string `xml:"ChecksumType,omitempty"`
	}

	ObjectParts struct {
		IsTruncated          bool   `xml:"IsTruncated,omitempty"`
		MaxParts             int    `xml:"MaxParts,omitempty"`
		NextPartNumberMarker int    `xml:"NextPartNumberMarker,omitempty"`
		PartNumberMarker     int    `xml:"PartNumberMarker,omitempty"`
		Parts                []Part `xml:"Part,omitempty"`
		PartsCount           int    `xml:"PartsCount,omitempty"`
	}

	Part struct {
		ChecksumSHA256 string `xml:"ChecksumSHA256,omitempty"`
		PartNumber     int    `xml:"PartNumber,omitempty"`
		Size           int    `xml:"Size,omitempty"`
	}

	GetObjectAttributesArgs struct {
		MaxParts             int
		PartNumberMarker     int
		Attributes           []string
		VersionID            string
		Conditional          *conditionalArgs
		MultipartPartsGetter func(context.Context) ([]object.MeasuredObject, string, error)
	}

	partChecksumSearcher func(ctx context.Context, bktInfo *data.BucketInfo, uploadID string) ([]layer.PartSearchResult, error)
)

const (
	eTag         = "ETag"
	checksum     = "Checksum"
	objectParts  = "ObjectParts"
	storageClass = "StorageClass"
	objectSize   = "ObjectSize"
)

var validAttributes = map[string]struct{}{
	eTag:         {},
	checksum:     {},
	objectParts:  {},
	storageClass: {},
	objectSize:   {},
}

func (h *handler) GetObjectAttributesHandler(w http.ResponseWriter, r *http.Request) {
	reqInfo := api.GetReqInfo(r.Context())

	params, err := parseGetObjectAttributeArgs(r)
	if err != nil {
		h.logAndSendError(w, "invalid request", reqInfo, err)
		return
	}

	bktInfo, err := h.getBucketAndCheckOwner(r, reqInfo.BucketName)
	if err != nil {
		h.logAndSendError(w, "could not get bucket info", reqInfo, err)
		return
	}

	p := &layer.HeadObjectParams{
		BktInfo:   bktInfo,
		Object:    reqInfo.ObjectName,
		VersionID: params.VersionID,
	}

	extendedInfo, err := h.obj.GetExtendedObjectInfo(r.Context(), p)
	if err != nil {
		h.logAndSendError(w, "could not fetch object info", reqInfo, err)
		return
	}
	info := extendedInfo.ObjectInfo

	encryptionParams, err := formEncryptionParams(r)
	if err != nil {
		h.logAndSendError(w, "invalid sse headers", reqInfo, err)
		return
	}

	if err = encryptionParams.MatchObjectEncryption(layer.FormEncryptionInfoFromMeta(info.EncryptionMeta)); err != nil {
		h.logAndSendError(w, "encryption doesn't match object", reqInfo, s3errors.GetAPIError(s3errors.ErrBadRequest), zap.Error(err))
		return
	}

	if err = checkPreconditions(info, params.Conditional); err != nil {
		h.logAndSendError(w, "precondition failed", reqInfo, err)
		return
	}

	params.MultipartPartsGetter = func(ctx context.Context) ([]object.MeasuredObject, string, error) {
		return h.obj.GetMultipartParts(ctx, bktInfo, info.ID)
	}

	response, err := encodeToObjectAttributesResponse(r.Context(), info, params, bktInfo, h.obj.SearchParts)
	if err != nil {
		h.logAndSendError(w, "couldn't encode object info to response", reqInfo, err)
		return
	}

	writeAttributesHeaders(w.Header(), extendedInfo, bktInfo.Settings.Unversioned())
	if err = api.EncodeToResponse(w, response); err != nil {
		h.logAndSendError(w, "something went wrong", reqInfo, err)
	}
}

func writeAttributesHeaders(h http.Header, info *data.ExtendedObjectInfo, isBucketUnversioned bool) {
	h.Set(api.LastModified, info.ObjectInfo.Created.UTC().Format(http.TimeFormat))
	if !isBucketUnversioned {
		h.Set(api.AmzVersionID, info.Version())
	}

	if info.NodeVersion.IsDeleteMarker {
		h.Set(api.AmzDeleteMarker, strconv.FormatBool(true))
	}

	// x-amz-request-charged
}

func parseGetObjectAttributeArgs(r *http.Request) (*GetObjectAttributesArgs, error) {
	res := &GetObjectAttributesArgs{
		VersionID: r.URL.Query().Get(api.QueryVersionID),
	}

	attributesVal := r.Header.Get(api.AmzObjectAttributes)
	if attributesVal == "" {
		return nil, s3errors.GetAPIError(s3errors.ErrInvalidAttributeName)
	}

	attributes := strings.SplitSeq(attributesVal, ",")
	for a := range attributes {
		if _, ok := validAttributes[a]; !ok {
			return nil, s3errors.GetAPIError(s3errors.ErrInvalidAttributeName)
		}
		res.Attributes = append(res.Attributes, a)
	}

	var err error
	maxPartsVal := r.Header.Get(api.AmzMaxParts)
	if maxPartsVal == "" {
		res.MaxParts = layer.MaxSizePartsList
	} else if res.MaxParts, err = strconv.Atoi(maxPartsVal); err != nil || res.MaxParts < 0 {
		return nil, s3errors.GetAPIError(s3errors.ErrInvalidMaxKeys)
	}

	markerVal := r.Header.Get(api.AmzPartNumberMarker)
	if markerVal != "" {
		if res.PartNumberMarker, err = strconv.Atoi(markerVal); err != nil || res.PartNumberMarker < 0 {
			return nil, s3errors.GetAPIError(s3errors.ErrInvalidPartNumberMarker)
		}
	}

	res.Conditional, err = parseConditionalHeaders(r.Header)
	return res, err
}

func encodeToObjectAttributesResponse(ctx context.Context, info *data.ObjectInfo, p *GetObjectAttributesArgs, bktInfo *data.BucketInfo, partChecksumSearcher partChecksumSearcher) (*GetObjectAttributesResponse, error) {
	resp := &GetObjectAttributesResponse{}

	for _, attr := range p.Attributes {
		switch attr {
		case eTag:
			resp.ETag = info.HashSum
		case storageClass:
			resp.StorageClass = "STANDARD"
		case objectSize:
			resp.ObjectSize = info.Size
		case checksum:
			resp.Checksum = objectChecksum(info)
		case objectParts:
			if p.MultipartPartsGetter == nil {
				resp.ObjectParts = nil
				continue
			}

			measuredObjects, uploadID, err := p.MultipartPartsGetter(ctx)
			if err != nil {
				if errors.Is(err, layer.ErrLinkingObjectNotFound) {
					resp.ObjectParts = nil
					continue
				}

				return nil, errors.New("get multipart parts")
			}

			parts, err := formUploadAttributes(ctx, bktInfo, measuredObjects, p.MaxParts, p.PartNumberMarker, partChecksumSearcher, uploadID)
			if err != nil {
				return nil, fmt.Errorf("form upload attributes: %w", err)
			}
			if parts != nil {
				resp.ObjectParts = parts
			}
		}
	}

	return resp, nil
}

func formUploadAttributes(ctx context.Context, bktInfo *data.BucketInfo, partInfos []object.MeasuredObject, maxParts, marker int, partChecksumSearcher partChecksumSearcher, uploadID string) (*ObjectParts, error) {
	searchResults, err := partChecksumSearcher(ctx, bktInfo, uploadID)
	if err != nil {
		return nil, err
	}

	var mp = make(map[int64]layer.PartSearchResult, len(searchResults))
	for _, part := range searchResults {
		mp[part.PartNumber] = part
	}

	parts := make([]Part, len(partInfos))
	for i, p := range partInfos {
		partWithHash, ok := mp[int64(i+1)]
		if !ok {
			return nil, s3errors.GetAPIError(s3errors.ErrInvalidPartNumber)
		}
		parts[i] = Part{
			PartNumber:     i + 1,
			Size:           int(p.ObjectSize()),
			ChecksumSHA256: partWithHash.Checksum,
		}
	}

	res := &ObjectParts{
		PartsCount: len(parts),
	}

	if marker != 0 {
		res.PartNumberMarker = marker
		var found bool
		for i, n := range parts {
			if n.PartNumber == marker {
				parts = parts[i:]
				found = true
				break
			}
		}
		if !found {
			return nil, s3errors.GetAPIError(s3errors.ErrInvalidPartNumberMarker)
		}
	}

	res.MaxParts = maxParts
	if len(parts) > maxParts {
		res.IsTruncated = true
		res.NextPartNumberMarker = parts[maxParts].PartNumber
		parts = parts[:maxParts]
	}

	res.Parts = parts

	return res, nil
}

// objectChecksum returns the checksums stored with an object, see
// writeChecksumHeaders. Objects without them get the ETag as SHA256.
func objectChecksum(info *data.ObjectInfo) *Checksum {
	res := &Checksum{
		ChecksumCRC32:     info.Headers[api.AmzChecksumCRC32],
		ChecksumCRC32C:    info.Headers[api.AmzChecksumCRC32C],
		ChecksumCRC64NVME: info.Headers[api.AmzChecksumCRC64NVME],
		ChecksumSHA1:      info.Headers[api.AmzChecksumSHA1],
		ChecksumSHA256:    info.Headers[api.AmzChecksumSHA256],
	}

	if *res == (Checksum{}) {
		return &Checksum{ChecksumSHA256: info.HashSum}
	}

	res.ChecksumType = "FULL_OBJECT"

	return res
}
