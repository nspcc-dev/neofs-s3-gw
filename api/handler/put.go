package handler

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nspcc-dev/neo-go/pkg/util"
	"github.com/nspcc-dev/neofs-s3-gw/api"
	"github.com/nspcc-dev/neofs-s3-gw/api/auth"
	"github.com/nspcc-dev/neofs-s3-gw/api/data"
	"github.com/nspcc-dev/neofs-s3-gw/api/layer"
	"github.com/nspcc-dev/neofs-s3-gw/api/layer/encryption"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3errors"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	"github.com/nspcc-dev/neofs-s3-gw/internal/models"
	apistatus "github.com/nspcc-dev/neofs-sdk-go/client/status"
	"go.uber.org/zap"
)

type (
	postPolicy struct {
		Expiration time.Time          `json:"expiration"`
		Conditions []*policyCondition `json:"conditions"`
		empty      bool
	}
)

var (
	unsupportedSSEHeaders = []string{
		api.AmzServerSideEncryption,
		api.AmzServerSideEncryptionAwsKmsKeyID,
		api.AmzServerSideEncryptionContext,
		api.AmzServerSideEncryptionBucketKeyEnabled,
	}

	ssecHeaders = []string{
		api.AmzServerSideEncryptionCustomerAlgorithm,
		api.AmzServerSideEncryptionCustomerKey,
		api.AmzServerSideEncryptionCustomerKeyMD5,
	}
)

func (p *postPolicy) CheckContentLength(size int64) bool {
	if p.empty {
		return true
	}
	for _, condition := range p.Conditions {
		if condition.Matching == "content-length-range" {
			minV, err := strconv.ParseInt(condition.Key, 10, 64)
			if err != nil {
				return false
			}
			maxV, err := strconv.ParseInt(condition.Value, 10, 64)
			if err != nil {
				return false
			}
			return minV <= size && size <= maxV
		}
	}
	return true
}

func (p *policyCondition) match(value string) bool {
	switch p.Matching {
	case "eq":
		p.Matched = p.Value == value
	case "starts-with":
		if p.Key == api.ContentType {
			p.Matched = true
			for contentType := range strings.SplitSeq(value, ",") {
				if !strings.HasPrefix(contentType, p.Value) {
					p.Matched = false
				}
			}
		} else {
			p.Matched = strings.HasPrefix(value, p.Value)
		}
	}
	return p.Matched
}

func (p *postPolicy) CheckField(key string, value string) error {
	if p.empty {
		return nil
	}
	var found bool
	for _, cond := range p.Conditions {
		if cond.Matching == "content-length-range" || cond.Key != key {
			continue
		}
		found = true
		if !cond.match(value) {
			return s3errors.GetAPIError(s3errors.ErrPostPolicyConditionInvalidFormat)
		}
	}
	if !found {
		return s3errors.GetAPIError(s3errors.ErrPostPolicyConditionInvalidFormat)
	}

	return nil
}

func (p *postPolicy) AllConditionMatched() bool {
	for _, condition := range p.Conditions {
		if condition.Matching != "content-length-range" && !condition.Matched {
			return false
		}
	}
	return true
}

type policyCondition struct {
	Matching string
	Key      string
	Value    string
	Matched  bool
}

var errInvalidCondition = fmt.Errorf("invalid condition")

func (p *policyCondition) UnmarshalJSON(data []byte) error {
	var (
		ok bool
		v  any
	)

	if err := json.Unmarshal(data, &v); err != nil {
		return fmt.Errorf("unmarshal policy condition: %w", err)
	}

	switch v := v.(type) {
	case []any:
		if len(v) != 3 {
			return errInvalidCondition
		}
		if p.Matching, ok = v[0].(string); !ok {
			return errInvalidCondition
		}
		p.Matching = strings.ToLower(p.Matching)

		if p.Matching == "content-length-range" {
			minV, ok := v[1].(float64)
			maxV, ok2 := v[2].(float64)
			if !ok || !ok2 {
				return errInvalidCondition
			}
			p.Key = strconv.FormatFloat(minV, 'f', 0, 32)
			p.Value = strconv.FormatFloat(maxV, 'f', 0, 32)
		} else {
			key, ok2 := v[1].(string)
			p.Value, ok = v[2].(string)
			if !ok || !ok2 {
				return errInvalidCondition
			}
			p.Key = strings.ToLower(strings.TrimPrefix(key, "$"))
		}

	case map[string]any:
		if len(v) != 1 {
			return errInvalidCondition
		}
		p.Matching = "eq"
		for key, val := range v {
			p.Key = strings.ToLower(key)
			if p.Value, ok = val.(string); !ok {
				return errInvalidCondition
			}
		}
	default:
		return fmt.Errorf("unknown condition type")
	}

	return nil
}

// keywords of predefined basic ACL values.
const (
	basicACLPrivate                 = "private"
	basicACLReadOnly                = "public-read"
	basicACLPublic                  = "public-read-write"
	cannedACLAuthRead               = "authenticated-read"
	cannedACLBucketOwnerFullControl = "bucket-owner-full-control"

	amzBucketOwnerField        = "BucketOwnerField"
	amzBucketOwnerEnforced     = "BucketOwnerEnforced"
	amzBucketOwnerPreferred    = "BucketOwnerPreferred"
	amzBucketOwnerObjectWriter = "ObjectWriter"

	putObjectExtraAttempts = 1
)

type createBucketParams struct {
	XMLName            xml.Name `xml:"CreateBucketConfiguration" json:"-"`
	LocationConstraint string
}

func (h *handler) retryPutOnStaleBucketInfo(attempt int, err error, reqInfo *api.ReqInfo) bool {
	if attempt >= putObjectExtraAttempts || !errors.Is(err, layer.ErrStaleBucketInfo) {
		return false
	}

	h.log.Debug("container changed during object put, retrying with refreshed bucket info",
		zap.String("request_id", reqInfo.RequestID),
		zap.String("bucket", reqInfo.BucketName),
		zap.String("object", reqInfo.ObjectName))

	return true
}

func (h *handler) PutObjectHandler(w http.ResponseWriter, r *http.Request) {
	var (
		err     error
		reqInfo = api.GetReqInfo(r.Context())
	)

	tagSet, err := parseTaggingHeader(r.Header)
	if err != nil {
		h.logAndSendError(w, "could not parse tagging header", reqInfo, err)
		return
	}

	var (
		bktInfo         *data.BucketInfo
		extendedObjInfo *data.ExtendedObjectInfo

		hasACLHeaders = containsACLHeaders(r)
	)

	for attempt := range putObjectExtraAttempts + 1 {
		var retry bool

		bktInfo, extendedObjInfo, retry = h.putObjectAttempt(w, r, attempt, tagSet, hasACLHeaders)
		if !retry {
			break
		}
	}

	if bktInfo == nil || extendedObjInfo == nil {
		// The last attempt has answered the client already.
		return
	}

	objInfo := extendedObjInfo.ObjectInfo

	s := &SendNotificationParams{
		Event:            EventObjectCreatedPut,
		NotificationInfo: data.NotificationInfoFromObject(objInfo),
		BktInfo:          bktInfo,
		ReqInfo:          reqInfo,
	}
	if err = h.sendNotifications(r.Context(), s); err != nil {
		h.log.Error("couldn't send notification: %w", zap.Error(err))
	}

	if bktInfo.Settings.VersioningEnabled() {
		w.Header().Set(api.AmzVersionID, objInfo.VersionID())
	}

	writeChecksumHeaders(w.Header(), objInfo.Headers)
	w.Header().Set(api.ETag, objInfo.HashSum)
	api.WriteSuccessResponseHeadersOnly(w)
}

func (h *handler) putObjectAttempt(w http.ResponseWriter, r *http.Request, attempt int, tagSet map[string]string,
	hasACLHeaders bool) (*data.BucketInfo, *data.ExtendedObjectInfo, bool) {
	reqInfo := api.GetReqInfo(r.Context())

	bktInfo, err := h.getBucketAndCheckOwner(r, reqInfo.BucketName)
	if err != nil {
		h.logAndSendError(w, "could not get bucket objInfo", reqInfo, err)
		return nil, nil, false
	}

	if hasACLHeaders {
		if bktInfo.Settings.BucketOwner == data.BucketOwnerEnforced {
			if !isValidOwnerEnforced(r) {
				h.logAndSendError(w, "access control list not supported", reqInfo, s3errors.GetAPIError(s3errors.ErrAccessControlListNotSupported))
				return nil, nil, false
			}
			r.Header.Set(api.AmzACL, "")
		}
	}

	if bktInfo.Settings.BucketOwner == data.BucketOwnerPreferredAndRestricted {
		if !isValidOwnerPreferred(r) {
			h.logAndSendError(w, "header x-amz-acl:bucket-owner-full-control must be set", reqInfo, s3errors.GetAPIError(s3errors.ErrAccessDenied))
			return nil, nil, false
		}
		r.Header.Set(api.AmzACL, "")
	}

	if err = h.checkPutPreconditions(r.Context(), bktInfo, reqInfo.ObjectName, r.Header); err != nil {
		h.logAndSendError(w, "precondition failed", reqInfo, err)
		return nil, nil, false
	}

	metadata := parseMetadata(r)
	if contentType := r.Header.Get(api.ContentType); len(contentType) > 0 {
		metadata[api.ContentType] = contentType
	}
	copyStandardHeaders(metadata, r.Header)

	if err = checkUnsupportedSSEHeaders(r.Header); err != nil {
		h.logAndSendError(w, "unsupported sse headers", reqInfo, err)
		return nil, nil, false
	}

	encryptionParams, err := formEncryptionParams(r)
	if err != nil {
		h.logAndSendError(w, "invalid sse headers", reqInfo, err)
		return nil, nil, false
	}

	// Attributes are not encrypted, a checksum would reveal the content.
	var trailer http.Header
	if !encryptionParams.Enabled() {
		copyChecksumHeaders(metadata, r.Header)
		trailer = api.BodyTrailer(r.Body)
	}

	cl, err := contentLengthFromRequest(r)
	if err != nil {
		h.logAndSendError(w, "content length parse failed", reqInfo, err)
		return nil, nil, false
	}

	api.ExpectBodyLength(r, cl)

	params := &layer.PutObjectParams{
		BktInfo:    bktInfo,
		Object:     reqInfo.ObjectName,
		Reader:     r.Body,
		Size:       cl,
		Header:     metadata,
		Encryption: encryptionParams,
		Tags:       tagSet,
		Trailer:    trailer,
	}

	params.Lock, err = formObjectLock(r.Context(), bktInfo, bktInfo.Settings.LockConfiguration, r.Header)
	if err != nil {
		h.logAndSendError(w, "could not form object lock", reqInfo, err)
		return nil, nil, false
	}

	extendedObjInfo, err := h.obj.PutObject(r.Context(), params)
	if err == nil {
		if encryptionParams.Enabled() {
			addSSECHeaders(w.Header(), r.Header)
		}

		return bktInfo, extendedObjInfo, false
	}

	if h.retryPutOnStaleBucketInfo(attempt, err, reqInfo) {
		return nil, nil, true
	}

	if errors.Is(err, apistatus.ErrObjectAccessDenied) {
		h.logAndSendError(w, "could not upload object", reqInfo, s3errors.GetAPIError(s3errors.ErrAccessDenied), zap.Error(err))
		return nil, nil, false
	}

	if s3err, ok := errors.AsType[s3errors.Error](err); ok {
		h.logAndSendError(w, "could not upload object", reqInfo, s3err, zap.Error(err))
		return nil, nil, false
	}

	_, err2 := io.Copy(io.Discard, r.Body)
	err3 := r.Body.Close()

	h.logAndSendError(w, "could not upload object", reqInfo, err, zap.Errors("body close errors", []error{err2, err3}))
	return nil, nil, false
}

// checkPutPreconditions checks If-Match and If-None-Match headers against the current version of the object.
func (h *handler) checkPutPreconditions(ctx context.Context, bktInfo *data.BucketInfo, objName string, headers http.Header) error {
	var (
		ifMatch     = strings.Trim(headers.Get(api.IfMatch), `"`)
		ifNoneMatch = strings.Trim(headers.Get(api.IfNoneMatch), `"`)
	)

	if len(ifMatch) == 0 && len(ifNoneMatch) == 0 {
		return nil
	}

	var params = layer.HeadObjectParams{
		BktInfo:                   bktInfo,
		Object:                    objName,
		IsBucketVersioningEnabled: bktInfo.Settings.VersioningEnabled(),
	}

	extendedObjInfo, err := h.obj.GetExtendedObjectInfo(ctx, &params)

	if err != nil {
		if !s3errors.IsS3Error(err, s3errors.ErrNoSuchKey) {
			return err
		}

		switch ifMatch {
		case "":
			return nil
		case "*":
			return s3errors.GetAPIError(s3errors.ErrPreconditionFailed)
		default:
			return err
		}
	}

	var hashSum = extendedObjInfo.ObjectInfo.HashSum

	if len(ifMatch) > 0 && !etagListMatches(ifMatch, hashSum, true) {
		return s3errors.GetAPIError(s3errors.ErrPreconditionFailed)
	}

	if len(ifNoneMatch) > 0 && etagListMatches(ifNoneMatch, hashSum, false) {
		return s3errors.GetAPIError(s3errors.ErrPreconditionFailed)
	}

	return nil
}

// etagListMatches returns true if etag matches any entity tag from the comma-separated
// If-Match/If-None-Match header value. Weak tags are skipped if strong
// comparison is requested. Unquoted tags are accepted too.
func etagListMatches(header, etag string, strong bool) bool {
	for tag := range strings.SplitSeq(header, ",") {
		tag = strings.TrimSpace(tag)
		if tag == "*" {
			return true
		}

		if after, ok := strings.CutPrefix(tag, "W/"); ok {
			if strong {
				continue
			}

			tag = after
		}

		if strings.Trim(tag, `"`) == etag {
			return true
		}
	}

	return false
}

// requestsUnsupportedSSE tells whether any of the values of the named SSE
// header asks for SSE-S3 or SSE-KMS encryption.
func requestsUnsupportedSSE(name string, values []string) bool {
	var fn = func(value string) bool {
		if name == api.AmzServerSideEncryptionBucketKeyEnabled && strings.EqualFold(value, "false") {
			return false
		}

		return value != ""
	}

	return slices.ContainsFunc(values, fn)
}

func checkUnsupportedSSEHeaders(header http.Header) error {
	for _, name := range unsupportedSSEHeaders {
		if requestsUnsupportedSSE(name, header.Values(name)) {
			return fmt.Errorf("%s: %w", name, s3errors.GetAPIError(s3errors.ErrUnsupportedEncryption))
		}
	}

	return nil
}

// checkUnsupportedPostSSE returns an error if the form fields or the headers
// of the POST request ask for SSE-S3 or SSE-KMS encryption, or the headers ask
// for SSE-C. PostObject takes SSE-C from the form fields only, since they are
// checked against the POST policy and the headers are not.
func checkUnsupportedPostSSE(r *http.Request) error {
	for _, name := range unsupportedSSEHeaders {
		if requestsUnsupportedSSE(name, r.MultipartForm.Value[strings.ToLower(name)]) ||
			requestsUnsupportedSSE(name, r.Header.Values(name)) {
			return fmt.Errorf("%s: %w", name, s3errors.GetAPIError(s3errors.ErrUnsupportedEncryption))
		}
	}

	for _, name := range ssecHeaders {
		if requestsUnsupportedSSE(name, r.Header.Values(name)) {
			return fmt.Errorf("%s header, SSE-C is accepted as form fields only: %w", name, s3errors.GetAPIError(s3errors.ErrInvalidArgument))
		}
	}

	return nil
}

func formEncryptionParams(r *http.Request) (encryption.Params, error) {
	return newEncryptionParams(r.TLS != nil,
		r.Header.Get(api.AmzServerSideEncryptionCustomerAlgorithm),
		r.Header.Get(api.AmzServerSideEncryptionCustomerKey),
		r.Header.Get(api.AmzServerSideEncryptionCustomerKeyMD5))
}

func newEncryptionParams(isTLS bool, sseCustomerAlgorithm, sseCustomerKey, sseCustomerKeyMD5 string) (enc encryption.Params, err error) {
	if len(sseCustomerAlgorithm) == 0 && len(sseCustomerKey) == 0 && len(sseCustomerKeyMD5) == 0 {
		return
	}

	if !isTLS {
		return enc, errors.New("encryption available only when TLS is enabled")
	}

	if sseCustomerAlgorithm != layer.AESEncryptionAlgorithm {
		return enc, s3errors.GetAPIError(s3errors.ErrInvalidEncryptionAlgorithm)
	}

	key, err := base64.StdEncoding.DecodeString(sseCustomerKey)
	if err != nil {
		return enc, s3errors.GetAPIError(s3errors.ErrInvalidSSECustomerKey)
	}

	if len(key) != layer.AESKeySize {
		return enc, s3errors.GetAPIError(s3errors.ErrInvalidSSECustomerKey)
	}

	keyMD5, err := base64.StdEncoding.DecodeString(sseCustomerKeyMD5)
	if err != nil {
		return enc, s3errors.GetAPIError(s3errors.ErrSSECustomerKeyMD5Mismatch)
	}

	md5Sum := md5.Sum(key)
	if !bytes.Equal(md5Sum[:], keyMD5) {
		return enc, s3errors.GetAPIError(s3errors.ErrSSECustomerKeyMD5Mismatch)
	}

	params, err := encryption.NewParams(key)
	if err == nil {
		enc = *params
	}

	return enc, err
}

func (h *handler) PostObject(w http.ResponseWriter, r *http.Request) {
	var (
		tagSet   map[string]string
		reqInfo  = api.GetReqInfo(r.Context())
		metadata = make(map[string]string)
	)

	policy, err := checkPostPolicy(r, reqInfo, metadata)
	if err != nil {
		h.logAndSendError(w, "failed check policy", reqInfo, err)
		return
	}

	if err = checkUnsupportedPostSSE(r); err != nil {
		h.logAndSendError(w, "unsupported sse parameters", reqInfo, err)
		return
	}

	encryptionParams, err := newEncryptionParams(r.TLS != nil,
		auth.MultipartFormValue(r, strings.ToLower(api.AmzServerSideEncryptionCustomerAlgorithm)),
		auth.MultipartFormValue(r, strings.ToLower(api.AmzServerSideEncryptionCustomerKey)),
		auth.MultipartFormValue(r, strings.ToLower(api.AmzServerSideEncryptionCustomerKeyMD5)))
	if err != nil {
		h.logAndSendError(w, "invalid sse parameters", reqInfo, err)
		return
	}

	checksums, err := postChecksums(r)
	if err != nil {
		h.logAndSendError(w, "invalid checksum", reqInfo, err)
		return
	}

	// Attributes are not encrypted, a checksum would reveal the content.
	if !encryptionParams.Enabled() {
		maps.Copy(metadata, checksums)
	}

	if tagging := auth.MultipartFormValue(r, "tagging"); tagging != "" {
		buffer := bytes.NewBufferString(tagging)
		tagSet, err = readTagSet(buffer)
		if err != nil {
			h.logAndSendError(w, "could not read tag set", reqInfo, err)
			return
		}
	}

	var contentReader io.Reader
	var size int64
	if content, ok := r.MultipartForm.Value["file"]; ok {
		contentReader = bytes.NewBufferString(content[0])
		size = int64(len(content[0]))
	} else {
		file, head, err := r.FormFile("file")
		if err != nil {
			h.logAndSendError(w, "could get uploading file", reqInfo, err)
			return
		}
		contentReader = file
		size = head.Size
	}
	if !policy.CheckContentLength(size) {
		h.logAndSendError(w, "invalid content-length", reqInfo, s3errors.GetAPIError(s3errors.ErrInvalidArgument))
		return
	}

	if contentReader, err = api.VerifyChecksums(contentReader, checksums); err != nil {
		h.logAndSendError(w, "invalid checksum", reqInfo, err)
		return
	}

	var (
		bktInfo         *data.BucketInfo
		extendedObjInfo *data.ExtendedObjectInfo

		hasACLHeaders = containsACLHeaders(r)
		params        = &layer.PutObjectParams{
			Object:     reqInfo.ObjectName,
			Reader:     contentReader,
			Size:       size,
			Header:     metadata,
			Encryption: encryptionParams,
			Tags:       tagSet,
		}
	)

	for attempt := range putObjectExtraAttempts + 1 {
		var retry bool

		bktInfo, extendedObjInfo, retry = h.postObjectAttempt(w, r, attempt, params, hasACLHeaders)
		if !retry {
			break
		}
	}

	if bktInfo == nil || extendedObjInfo == nil {
		// The last attempt has answered the client already.
		return
	}

	objInfo := extendedObjInfo.ObjectInfo

	s := &SendNotificationParams{
		Event:            EventObjectCreatedPost,
		NotificationInfo: data.NotificationInfoFromObject(objInfo),
		BktInfo:          bktInfo,
		ReqInfo:          reqInfo,
	}
	if err = h.sendNotifications(r.Context(), s); err != nil {
		h.log.Error("couldn't send notification: %w", zap.Error(err))
	}

	if bktInfo.Settings.VersioningEnabled() {
		w.Header().Set(api.AmzVersionID, objInfo.VersionID())
	}

	if encryptionParams.Enabled() {
		keyMD5 := md5.Sum(encryptionParams.Key())
		w.Header().Set(api.AmzServerSideEncryptionCustomerAlgorithm, layer.AESEncryptionAlgorithm)
		w.Header().Set(api.AmzServerSideEncryptionCustomerKeyMD5, base64.StdEncoding.EncodeToString(keyMD5[:]))
	}

	writeChecksumHeaders(w.Header(), objInfo.Headers)

	if redirectURL := auth.MultipartFormValue(r, "success_action_redirect"); redirectURL != "" {
		if u, err := url.Parse(redirectURL); err == nil {
			query := u.Query()
			query.Set("bucket", objInfo.Bucket)
			query.Set("key", objInfo.Name)
			query.Set("etag", `"`+objInfo.HashSum+`"`)
			u.RawQuery = query.Encode()
			http.Redirect(w, r, u.String(), http.StatusSeeOther)
			return
		}
	}
	status := http.StatusNoContent
	if statusStr := auth.MultipartFormValue(r, "success_action_status"); statusStr != "" {
		switch statusStr {
		case "200":
			status = http.StatusOK
		case "201":
			status = http.StatusCreated
			resp := &PostResponse{
				Bucket: objInfo.Bucket,
				Key:    objInfo.Name,
				ETag:   objInfo.HashSum,
			}
			w.WriteHeader(status)
			if _, err = w.Write(api.EncodeResponse(resp)); err != nil {
				h.logAndSendError(w, "something went wrong", reqInfo, err)
			}
			return
		}
	}

	w.Header().Set(api.ETag, objInfo.HashSum)
	w.WriteHeader(status)
}

func (h *handler) postObjectAttempt(w http.ResponseWriter, r *http.Request, attempt int, params *layer.PutObjectParams,
	hasACLHeaders bool) (*data.BucketInfo, *data.ExtendedObjectInfo, bool) {
	reqInfo := api.GetReqInfo(r.Context())

	bktInfo, err := h.obj.GetBucketInfo(r.Context(), reqInfo.BucketName)
	if err != nil {
		h.logAndSendError(w, "could not get bucket info", reqInfo, err)
		return nil, nil, false
	}

	if hasACLHeaders {
		if bktInfo.Settings.BucketOwner == data.BucketOwnerEnforced {
			if !isValidOwnerEnforced(r) {
				h.logAndSendError(w, "access control list not supported", reqInfo, s3errors.GetAPIError(s3errors.ErrAccessControlListNotSupported))
				return nil, nil, false
			}
			r.Header.Set(api.AmzACL, "")
		}
	}

	if bktInfo.Settings.BucketOwner == data.BucketOwnerPreferredAndRestricted {
		if !isValidOwnerPreferred(r) {
			h.logAndSendError(w, "header x-amz-acl:bucket-owner-full-control must be set", reqInfo, s3errors.GetAPIError(s3errors.ErrAccessDenied))
			return nil, nil, false
		}
		r.Header.Set(api.AmzACL, "")
	}

	// PutObject needs the bucket this attempt resolved and writes into the header map,
	// so it is given a copy of the parameters.
	attemptParams := *params
	attemptParams.BktInfo = bktInfo
	attemptParams.Header = maps.Clone(params.Header)

	extendedObjInfo, err := h.obj.PutObject(r.Context(), &attemptParams)
	if err == nil {
		return bktInfo, extendedObjInfo, false
	}

	if h.retryPutOnStaleBucketInfo(attempt, err, reqInfo) {
		return nil, nil, true
	}

	h.logAndSendError(w, "could not upload object", reqInfo, err)
	return nil, nil, false
}

func checkPostPolicy(r *http.Request, reqInfo *api.ReqInfo, metadata map[string]string) (*postPolicy, error) {
	if r.MultipartForm == nil {
		return nil, s3errors.GetAPIError(s3errors.ErrMalformedPOSTRequest)
	}

	policy := &postPolicy{empty: true}
	if policyStr := auth.MultipartFormValue(r, "policy"); policyStr != "" {
		policyData, err := base64.StdEncoding.DecodeString(policyStr)
		if err != nil {
			return nil, fmt.Errorf("could not decode policy: %w", err)
		}
		// Policy keys are case-sensitive, json.Unmarshal into a struct is not.
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(policyData, &fields); err != nil {
			return nil, fmt.Errorf("could not unmarshal policy: %w: %w", err, s3errors.GetAPIError(s3errors.ErrInvalidPolicyDocument))
		}
		expiration, ok := fields["expiration"]
		if !ok {
			return nil, fmt.Errorf("policy has no expiration: %w", s3errors.GetAPIError(s3errors.ErrInvalidPolicyDocument))
		}
		conditions, ok := fields["conditions"]
		if !ok {
			return nil, fmt.Errorf("policy has no conditions: %w", s3errors.GetAPIError(s3errors.ErrInvalidPolicyDocument))
		}
		if err = json.Unmarshal(expiration, &policy.Expiration); err != nil {
			return nil, fmt.Errorf("could not unmarshal policy expiration: %w: %w", err, s3errors.GetAPIError(s3errors.ErrInvalidPolicyDocument))
		}
		if err = json.Unmarshal(conditions, &policy.Conditions); err != nil {
			return nil, fmt.Errorf("could not unmarshal policy conditions: %w: %w", err, s3errors.GetAPIError(s3errors.ErrInvalidPolicyDocument))
		}
		if policy.Expiration.Before(time.Now()) {
			return nil, fmt.Errorf("policy is expired: %w", s3errors.GetAPIError(s3errors.ErrAccessDenied))
		}
		policy.empty = false
	}

	for key, v := range r.MultipartForm.Value {
		value := v[0]
		if key == "file" || key == "policy" || key == "x-amz-signature" || strings.HasPrefix(key, "x-ignore-") {
			continue
		}
		if key == "key" {
			if files := r.MultipartForm.File["file"]; len(files) > 0 {
				value = strings.ReplaceAll(value, "${filename}", files[0].Filename)
			}
		}
		if err := policy.CheckField(key, value); err != nil {
			return nil, fmt.Errorf("'%s' form field doesn't match the policy: %w", key, err)
		}

		prefix := strings.ToLower(api.MetadataPrefix)
		if after, ok := strings.CutPrefix(key, prefix); ok {
			metadata[after] = value
		}

		if key == "content-type" {
			metadata[api.ContentType] = value
		}

		if key == "key" {
			reqInfo.ObjectName = value
		}
	}

	if reqInfo.ObjectName == "" {
		return nil, fmt.Errorf("form has no key field: %w", s3errors.GetAPIError(s3errors.ErrInvalidArgument))
	}

	for _, cond := range policy.Conditions {
		if cond.Key == "bucket" {
			if !cond.match(reqInfo.BucketName) {
				return nil, s3errors.GetAPIError(s3errors.ErrPostPolicyConditionInvalidFormat)
			}
		}
	}

	if !policy.empty && !policy.AllConditionMatched() {
		return nil, fmt.Errorf("form has no field required by the policy: %w", s3errors.GetAPIError(s3errors.ErrPostPolicyConditionInvalidFormat))
	}

	return policy, nil
}

func containsACLHeaders(r *http.Request) bool {
	return r.Header.Get(api.AmzACL) != "" || r.Header.Get(api.AmzGrantRead) != "" ||
		r.Header.Get(api.AmzGrantFullControl) != "" || r.Header.Get(api.AmzGrantWrite) != ""
}

func parseTaggingHeader(header http.Header) (map[string]string, error) {
	var tagSet map[string]string
	if tagging := header.Get(api.AmzTagging); len(tagging) > 0 {
		queries, err := url.ParseQuery(tagging)
		if err != nil {
			return nil, s3errors.GetAPIError(s3errors.ErrInvalidArgument)
		}
		if len(queries) > maxTags {
			return nil, s3errors.GetAPIError(s3errors.ErrInvalidTagsSizeExceed)
		}
		tagSet = make(map[string]string, len(queries))
		for k, v := range queries {
			tag := Tag{Key: k, Value: v[0]}
			if err = checkTag(tag); err != nil {
				return nil, err
			}
			tagSet[tag.Key] = tag.Value
		}
	}
	return tagSet, nil
}

func parseMetadata(r *http.Request) map[string]string {
	res := make(map[string]string)
	for k, v := range r.Header {
		if after, ok := strings.CutPrefix(k, api.MetadataPrefix); ok {
			key := strings.ToLower(after)
			res[key] = v[0]
		}
	}
	return res
}

func (h *handler) CreateBucketHandler(w http.ResponseWriter, r *http.Request) {
	reqInfo := api.GetReqInfo(r.Context())
	p := &layer.CreateBucketParams{
		Name: reqInfo.BucketName,
	}

	if err := checkBucketName(reqInfo.BucketName); err != nil {
		h.logAndSendError(w, "invalid bucket name", reqInfo, err)
		return
	}

	iss, err := h.authTokenIssuer(r.Context())
	if err != nil {
		h.logAndSendError(w, "couldn't get token issuer", reqInfo, err)
		return
	}

	bktACL, err := parseACLHeaders(r.Header, iss)
	if err != nil {
		h.logAndSendError(w, "could not parse bucket acl", reqInfo, err)
		return
	}

	p.EACL, err = bucketACLToTable(bktACL)
	if err != nil {
		h.logAndSendError(w, "could translate bucket acl to eacl", reqInfo, err)
		return
	}

	createParams, err := parseLocationConstraint(r)
	if err != nil {
		h.logAndSendError(w, "could not parse body", reqInfo, err)
		return
	}

	var policies []*accessbox.ContainerPolicy
	var userAddr util.Uint160
	boxData, err := layer.GetBoxData(r.Context())
	if err == nil {
		policies = boxData.Policies
		p.SessionTokenV2 = boxData.Gate.SessionTokenV2

		if boxData.Gate.SessionTokenV2 != nil {
			userAddr = boxData.Gate.SessionTokenV2.OriginalIssuer().ScriptHash()
		}
	}

	if p.SessionTokenV2 == nil {
		h.logAndSendError(w, "couldn't find session token", reqInfo, s3errors.GetAPIError(s3errors.ErrAccessDenied))
		return
	}

	if err = h.setPolicy(p, userAddr, createParams.LocationConstraint, policies); err != nil {
		if errors.Is(err, models.ErrNotFound) {
			h.logAndSendError(w, "bucket policy not found", reqInfo, s3errors.GetAPIError(s3errors.ErrNoSuchBucketPolicy))
			return
		}

		h.logAndSendError(w, "setPolicy failed", reqInfo, err)
		return
	}

	p.ObjectLockEnabled = isLockEnabled(r.Header)

	bktInfo, err := h.obj.CreateBucket(r.Context(), p)
	if err != nil {
		h.logAndSendError(w, "could not create bucket", reqInfo, err)
		return
	}

	h.log.Info("bucket is created",
		zap.String("reqId", reqInfo.RequestID),
		zap.String("bucket", reqInfo.BucketName),
		zap.Stringer("container_id", bktInfo.CID),
		zap.Stringer("owner", bktInfo.Owner),
	)

	if p.ObjectLockEnabled {
		sp := &layer.PutSettingsParams{
			BktInfo:  bktInfo,
			Settings: &data.BucketSettings{Versioning: data.VersioningEnabled},
		}
		if err = h.obj.PutBucketSettings(r.Context(), sp); err != nil {
			h.logAndSendError(w, "couldn't enable bucket versioning", reqInfo, err,
				zap.String("container_id", bktInfo.CID.EncodeToString()))
			return
		}
	}

	api.WriteSuccessResponseHeadersOnly(w)
}

func (h handler) getDefaultPolicy() layer.PlacementPolicy {
	def := layer.PlacementPolicy{
		Version:     layer.PlacementPolicyV1,
		Placement:   h.cfg.Policy.Default(),
		Consistency: h.cfg.ContainerMetadataPolicy,
	}

	if h.cfg.PlacementPolicyProvider != nil {
		policy, err := h.cfg.PlacementPolicyProvider.GetDefaultPolicy()
		if err != nil {
			if errors.Is(err, models.ErrNotFound) {
				return def
			}

			h.log.Error("get default policy from provider", zap.Error(err))
			return def
		}

		return policy
	}

	return def
}

func (h handler) setPolicy(prm *layer.CreateBucketParams, userAddr util.Uint160, locationConstraint string, userPolicies []*accessbox.ContainerPolicy) error {
	prm.Policy = h.getDefaultPolicy()

	if locationConstraint == "" {
		return nil
	}

	if policy, ok := h.cfg.Policy.Get(locationConstraint); ok {
		prm.Policy = layer.PlacementPolicy{
			Version:     layer.PlacementPolicyV1,
			Placement:   policy,
			Consistency: h.cfg.ContainerMetadataPolicy,
		}
		prm.LocationConstraint = locationConstraint
		return nil
	}

	for _, placementPolicy := range userPolicies {
		if placementPolicy.LocationConstraint == locationConstraint {
			prm.Policy = layer.PlacementPolicy{
				Version:     layer.PlacementPolicyV1,
				Placement:   placementPolicy.Policy,
				Consistency: h.cfg.ContainerMetadataPolicy,
			}
			prm.LocationConstraint = locationConstraint
			return nil
		}
	}

	policy, err := h.cfg.PlacementPolicyProvider.GetPlacementPolicy(userAddr, locationConstraint)
	if err != nil {
		return fmt.Errorf("couldn't get policy from provider: %w", err)
	}

	prm.Policy = policy
	prm.LocationConstraint = locationConstraint

	return nil
}

func isLockEnabled(header http.Header) bool {
	lockEnabledStr := header.Get(api.AmzBucketObjectLockEnabled)
	lockEnabled, _ := strconv.ParseBool(lockEnabledStr)
	return lockEnabled
}

func checkBucketName(bucketName string) error {
	if len(bucketName) < 3 || len(bucketName) > 63 {
		return s3errors.GetAPIError(s3errors.ErrInvalidBucketName)
	}

	if strings.HasPrefix(bucketName, "xn--") || strings.HasSuffix(bucketName, "-s3alias") {
		return s3errors.GetAPIError(s3errors.ErrInvalidBucketName)
	}
	if net.ParseIP(bucketName) != nil {
		return s3errors.GetAPIError(s3errors.ErrInvalidBucketName)
	}

	labels := strings.SplitSeq(bucketName, ".")
	for label := range labels {
		if len(label) == 0 {
			return s3errors.GetAPIError(s3errors.ErrInvalidBucketName)
		}
		for i, r := range label {
			if !isAlphaNum(r) && r != '-' {
				return s3errors.GetAPIError(s3errors.ErrInvalidBucketName)
			}
			if (i == 0 || i == len(label)-1) && r == '-' {
				return s3errors.GetAPIError(s3errors.ErrInvalidBucketName)
			}
		}
	}

	return nil
}

func isAlphaNum(char int32) bool {
	return 'a' <= char && char <= 'z' || '0' <= char && char <= '9'
}

func parseLocationConstraint(r *http.Request) (*createBucketParams, error) {
	if r.ContentLength == 0 {
		return new(createBucketParams), nil
	}

	params := new(createBucketParams)
	if err := xml.NewDecoder(r.Body).Decode(params); err != nil {
		return nil, s3errors.GetAPIError(s3errors.ErrMalformedXML)
	}
	return params, nil
}

// copyStandardHeaders stores the standard HTTP object headers of the request
// (Cache-Control, Content-Disposition, Content-Encoding, Content-Language, Expires)
// in the object's metadata.
func copyStandardHeaders(metadata map[string]string, header http.Header) {
	for _, name := range api.StandardObjectHeaders {
		if value := header.Get(name); len(value) > 0 {
			metadata[name] = value
		}
	}
}

// copyChecksumHeaders stores the x-amz-checksum-* headers of the request in
// the object's metadata. The body has been checked against them, a mismatch
// fails the upload.
func copyChecksumHeaders(metadata map[string]string, header http.Header) {
	for _, name := range api.ChecksumObjectHeaders {
		if value := header.Get(name); len(value) > 0 {
			metadata[name] = value
		}
	}
}

// postChecksums returns the x-amz-checksum-* form fields of PostObject by
// header name. x-amz-checksum-algorithm needs the field of its algorithm.
func postChecksums(r *http.Request) (map[string]string, error) {
	checksums := make(map[string]string)

	for _, name := range api.ChecksumObjectHeaders {
		if value := auth.MultipartFormValue(r, strings.ToLower(name)); value != "" {
			checksums[name] = value
		}
	}

	if algorithm := auth.MultipartFormValue(r, strings.ToLower(api.AmzChecksumAlgorithm)); algorithm != "" {
		name := http.CanonicalHeaderKey("x-amz-checksum-" + algorithm)
		if !slices.Contains(api.ChecksumObjectHeaders, name) {
			return nil, fmt.Errorf("unsupported checksum algorithm %q: %w", algorithm, s3errors.GetAPIError(s3errors.ErrInvalidRequest))
		}
		if _, ok := checksums[name]; !ok {
			return nil, fmt.Errorf("checksum algorithm %s without %s: %w", algorithm, strings.ToLower(name),
				s3errors.GetAPIError(s3errors.ErrInvalidRequest))
		}
	}

	return checksums, nil
}

// writeChecksumHeaders returns the checksums stored with an object. They are
// always computed over the whole object.
func writeChecksumHeaders(h http.Header, headers map[string]string) {
	var found bool

	for _, name := range api.ChecksumObjectHeaders {
		if value := headers[name]; value != "" {
			h.Set(name, value)
			found = true
		}
	}

	if found {
		h.Set(api.AmzChecksumType, "FULL_OBJECT")
	}
}
