package auth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime/multipart"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	v4 "github.com/nspcc-dev/neofs-s3-gw/api/auth/signer/v4"
	"github.com/nspcc-dev/neofs-s3-gw/api/cache"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3errors"
	"github.com/nspcc-dev/neofs-s3-gw/creds/accessbox"
	"github.com/nspcc-dev/neofs-s3-gw/creds/tokens"
	"github.com/nspcc-dev/neofs-s3-gw/internal/limits"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
)

// postPolicyCredentialRegexp -- is regexp for credentials when uploading file using POST with policy.
var postPolicyCredentialRegexp = regexp.MustCompile(`(?P<access_key_id>[^/]+)/(?P<date>[^/]+)/(?P<region>[^/]*)/(?P<service>[^/]+)/aws4_request`)

type (
	// Center is a user authentication interface.
	Center interface {
		Authenticate(request *http.Request) (*Box, error)
	}

	// Box contains access box and additional info.
	Box struct {
		AccessBox  *accessbox.Box
		ClientTime time.Time
	}

	center struct {
		postReg                    *RegexpSubmatcher
		cli                        tokens.Credentials
		allowedAccessKeyIDPrefixes []string // limits legacy CID0OID IDs; contract IDs are always allowed
		namespace                  string
	}

	prs int

	authHeader struct {
		AccessKeyID  string
		Service      string
		Region       string
		SignatureV4  string
		SignedFields []string
		Date         string
		IsPresigned  bool
		Expiration   time.Duration
		PayloadHash  string
		accessBoxID  accessbox.AccessKeyID
	}

	// payloadHashReader fails the last read if the body does not match the
	// payload hash.
	payloadHashReader struct {
		io.ReadCloser
		hash     hash.Hash
		expected []byte
	}
)

const (
	maxFormSizeMemory = 50 * 1048576 // 50 MB

	AmzAlgorithm                  = "X-Amz-Algorithm"
	AmzCredential                 = "X-Amz-Credential"
	AmzSignature                  = "X-Amz-Signature"
	AmzSignedHeaders              = "X-Amz-SignedHeaders"
	AmzExpires                    = "X-Amz-Expires"
	AmzDate                       = "X-Amz-Date"
	AmzContentSha256              = "X-Amz-Content-Sha256"
	AuthorizationHdr              = "Authorization"
	AmzTrailer                    = "x-amz-trailer"
	ContentTypeHdr                = "Content-Type"
	ContentEncodingChunked        = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	UnsignedPayloadMultipleChunks = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
	// ContentEncodingChunkedTrailer is signed chunks followed by a signed checksum trailer.
	ContentEncodingChunkedTrailer = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"

	timeFormatISO8601 = "20060102T150405Z"

	// emptyStringSHA256 is a SHA256 of an empty string.
	emptyStringSHA256 = `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
	UnsignedPayload   = "UNSIGNED-PAYLOAD"

	signingAlgorithm   = "AWS4-HMAC-SHA256"
	credentialParam    = "Credential"
	signedHeadersParam = "SignedHeaders"
	signatureParam     = "Signature"
)

// ErrNoAuthorizationHeader is returned for unauthenticated requests.
var ErrNoAuthorizationHeader = errors.New("no authorization header")

func (p prs) Read(_ []byte) (n int, err error) {
	panic("implement me")
}

func (p prs) Seek(_ int64, _ int) (int64, error) {
	panic("implement me")
}

var _ io.ReadSeeker = prs(0)

// New creates an instance of AuthCenter.
func New(neoFS tokens.NeoFS, key *keys.PrivateKey, prefixes []string, namespace string, config *cache.Config, resolver session.NNSResolver, contract tokens.AccessBoxContractReader) Center {
	return &center{
		cli:                        tokens.New(neoFS, key, config, resolver, contract),
		postReg:                    NewRegexpMatcher(postPolicyCredentialRegexp),
		allowedAccessKeyIDPrefixes: prefixes,
		namespace:                  namespace,
	}
}

func (c *center) checkNamespace(boxNamespace string) error {
	if c.namespace != "" && c.namespace != boxNamespace {
		return s3errors.GetAPIError(s3errors.ErrAccessDenied)
	}

	return nil
}

func (c *center) parseAuthHeader(header, amzContentSha256Header string) (*authHeader, error) {
	scheme, params := splitCredentials(header)
	if !strings.EqualFold(scheme, signingAlgorithm) {
		return nil, s3errors.GetAPIError(s3errors.ErrCredMalformed)
	}

	var credential, signedHeaders, signature string
	for {
		name, value, err := params.next()
		if err != nil {
			return nil, s3errors.GetAPIError(s3errors.ErrCredMalformed)
		}
		if name == "" {
			break
		}

		var dst *string
		switch {
		case strings.EqualFold(name, credentialParam):
			dst = &credential
		case strings.EqualFold(name, signedHeadersParam):
			dst = &signedHeaders
		case strings.EqualFold(name, signatureParam):
			dst = &signature
		default:
			continue
		}
		if *dst != "" || value == "" {
			return nil, s3errors.GetAPIError(s3errors.ErrCredMalformed)
		}
		*dst = value
	}

	// <access_key_id>/<date>/<region>/<service>/aws4_request; region may be empty.
	accessKeyID, scope, _ := strings.Cut(credential, "/")
	date, scope, _ := strings.Cut(scope, "/")
	region, scope, _ := strings.Cut(scope, "/")
	service, terminator, _ := strings.Cut(scope, "/")
	if accessKeyID == "" || date == "" || service == "" || terminator != "aws4_request" ||
		signedHeaders == "" || signature == "" {
		return nil, s3errors.GetAPIError(s3errors.ErrCredMalformed)
	}

	accessBoxID, err := accessbox.ParseAccessKeyID(accessKeyID)
	if err != nil {
		return nil, s3errors.GetAPIError(s3errors.ErrInvalidAccessKeyID)
	}

	return &authHeader{
		AccessKeyID:  accessKeyID,
		Service:      service,
		Region:       region,
		SignatureV4:  signature,
		SignedFields: strings.Split(signedHeaders, ";"),
		Date:         date,
		PayloadHash:  amzContentSha256Header,
		accessBoxID:  accessBoxID,
	}, nil
}

func (c *center) Authenticate(r *http.Request) (*Box, error) {
	var (
		err                  error
		authHdr              *authHeader
		signatureDateTimeStr string
		needClientTime       bool
	)

	queryValues := r.URL.Query()
	if queryValues.Get(AmzAlgorithm) == "AWS4-HMAC-SHA256" {
		for _, param := range []string{AmzCredential, AmzSignature, AmzSignedHeaders, AmzDate, AmzExpires} {
			if !queryValues.Has(param) {
				return nil, s3errors.GetAPIError(s3errors.ErrInvalidQueryParams)
			}
		}

		creds := strings.Split(queryValues.Get(AmzCredential), "/")
		if len(creds) != 5 || creds[4] != "aws4_request" {
			return nil, s3errors.GetAPIError(s3errors.ErrCredMalformed)
		}
		authHdr = &authHeader{
			AccessKeyID:  creds[0],
			Service:      creds[3],
			Region:       creds[2],
			SignatureV4:  queryValues.Get(AmzSignature),
			SignedFields: strings.Split(queryValues.Get(AmzSignedHeaders), ";"),
			Date:         creds[1],
			IsPresigned:  true,
			PayloadHash:  r.Header.Get(AmzContentSha256),
		}

		if authHdr.PayloadHash == "" {
			authHdr.PayloadHash = UnsignedPayload
		}
		expires, err := strconv.ParseInt(queryValues.Get(AmzExpires), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse X-Amz-Expires: %w: %w", err, s3errors.GetAPIError(s3errors.ErrMalformedExpires))
		}

		if expires < 0 {
			return nil, s3errors.GetAPIError(s3errors.ErrNegativeExpires)
		}

		if expires > int64(limits.MaxPreSignedLifetime/time.Second) {
			return nil, s3errors.GetAPIError(s3errors.ErrMaximumExpires)
		}
		authHdr.Expiration = time.Duration(expires) * time.Second

		signatureDateTimeStr = queryValues.Get(AmzDate)
	} else {
		authHeaderField := r.Header[AuthorizationHdr]
		if len(authHeaderField) != 1 {
			if strings.HasPrefix(r.Header.Get(ContentTypeHdr), "multipart/form-data") {
				return c.checkFormData(r)
			}

			if r.Header.Get(AmzContentSha256) == UnsignedPayloadMultipleChunks {
				r.Body, err = v4.NewChunkedReaderWithTrail(r.Body, r.Header.Get(AmzTrailer))
				if err != nil {
					return nil, fmt.Errorf("%w: %w", err, s3errors.GetAPIError(s3errors.ErrUnsupportedTrailer))
				}
			}

			return nil, ErrNoAuthorizationHeader
		}
		authHdr, err = c.parseAuthHeader(authHeaderField[0], r.Header.Get(AmzContentSha256))
		if err != nil {
			return nil, err
		}
		signatureDateTimeStr = r.Header.Get(AmzDate)
		needClientTime = true
	}

	signatureDateTime, err := time.Parse(timeFormatISO8601, signatureDateTimeStr)
	if err != nil {
		// As AWS S3 does: 400 for a presigned URL, 403 for the header.
		code := s3errors.ErrMissingDateHeader
		if authHdr.IsPresigned {
			code = s3errors.ErrMalformedPresignedDate
		}
		return nil, fmt.Errorf("parse X-Amz-Date: %w: %w", err, s3errors.GetAPIError(code))
	}

	if needClientTime {
		if skew := time.Since(signatureDateTime); skew > limits.MaxClockSkew || skew < -limits.MaxClockSkew {
			return nil, s3errors.GetAPIError(s3errors.ErrRequestTimeTooSkewed)
		}
	}

	_, isLegacyAccessBoxID := authHdr.accessBoxID.LegacyAddress()
	if !isLegacyAccessBoxID && !authHdr.accessBoxID.IsContractBased() {
		authHdr.accessBoxID, err = accessbox.ParseAccessKeyID(authHdr.AccessKeyID)
		if err != nil {
			return nil, s3errors.GetAPIError(s3errors.ErrInvalidAccessKeyID)
		}
	}

	if err := c.checkAccessKeyID(authHdr.AccessKeyID, authHdr.accessBoxID); err != nil {
		return nil, err
	}

	box, err := c.getBox(r.Context(), authHdr.accessBoxID)
	if err != nil {
		return nil, err
	}

	if err = c.checkNamespace(box.Namespace); err != nil {
		return nil, err
	}

	clonedRequest := cloneRequest(r, authHdr)
	// AWS S3 rejects unsigned x-amz-* headers. x-amz-content-sha256 is covered
	// as the payload hash.
	for name := range r.Header {
		if _, signed := clonedRequest.Header[name]; signed || strings.EqualFold(name, AmzContentSha256) {
			continue
		}

		if strings.HasPrefix(strings.ToLower(name), "x-amz-") {
			return nil, s3errors.GetAPIError(s3errors.ErrUnsignedHeaders)
		}
	}

	if err = c.checkSign(authHdr, box, clonedRequest, signatureDateTime); err != nil {
		return nil, err
	}

	// Not the header: checkSign sets the empty body hash if it is missing,
	// presigned URLs default to UNSIGNED-PAYLOAD.
	amzContent := authHdr.PayloadHash

	switch amzContent {
	case ContentEncodingChunked, ContentEncodingChunkedTrailer:
		sig, err := hex.DecodeString(authHdr.SignatureV4)
		if err != nil {
			return nil, fmt.Errorf("decode auth header signature: %w", err)
		}

		appCreds := credentials.NewStaticCredentialsProvider(authHdr.AccessKeyID, box.Gate.AccessKey, "")
		value, err := appCreds.Retrieve(r.Context())
		if err != nil {
			return nil, fmt.Errorf("retrieve aws credentials: %w", err)
		}

		chunkSigner := v4.NewChunkSigner(authHdr.Region, authHdr.Service, sig, signatureDateTime, value)
		if amzContent == ContentEncodingChunkedTrailer {
			r.Body, err = v4.NewChunkedReaderWithSignedTrail(r.Body, chunkSigner, clonedRequest.Header.Get(AmzTrailer))
			if err != nil {
				return nil, fmt.Errorf("%w: %w", err, s3errors.GetAPIError(s3errors.ErrUnsupportedTrailer))
			}
		} else {
			r.Body = v4.NewChunkedReader(r.Body, chunkSigner)
		}
	case UnsignedPayloadMultipleChunks:
		r.Body, err = v4.NewChunkedReaderWithTrail(r.Body, clonedRequest.Header.Get(AmzTrailer))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", err, s3errors.GetAPIError(s3errors.ErrUnsupportedTrailer))
		}
	case UnsignedPayload:
	default:
		expected, err := hex.DecodeString(amzContent)
		if err != nil || len(expected) != sha256.Size {
			return nil, s3errors.GetAPIError(s3errors.ErrContentSHA256Mismatch)
		}
		r.Body = &payloadHashReader{ReadCloser: r.Body, hash: sha256.New(), expected: expected}
	}

	result := &Box{AccessBox: box}
	if needClientTime {
		result.ClientTime = signatureDateTime
	}

	return result, nil
}

func (c center) checkAccessKeyID(accessKeyID string, id accessbox.AccessKeyID) error {
	if id.IsContractBased() {
		return nil
	}

	if len(c.allowedAccessKeyIDPrefixes) == 0 {
		return nil
	}

	for _, prefix := range c.allowedAccessKeyIDPrefixes {
		if strings.HasPrefix(accessKeyID, prefix) {
			return nil
		}
	}

	return s3errors.GetAPIError(s3errors.ErrAccessDenied)
}

// getBox fetches the access box. Access is denied if the box is invalid or
// contract-backed boxes are unavailable, while other failures are internal
// errors.
func (c *center) getBox(ctx context.Context, id accessbox.AccessKeyID) (*accessbox.Box, error) {
	box, err := c.cli.GetBox(ctx, id)
	if err != nil {
		var code = s3errors.ErrInternalError
		if errors.Is(err, tokens.ErrInvalidAccessBox) || errors.Is(err, tokens.ErrAccessBoxContractUnavailable) {
			code = s3errors.ErrAccessDenied
		}

		return nil, fmt.Errorf("get box: %w: %w", s3errors.GetAPIError(code), err)
	}

	return box, nil
}

func (c *center) checkFormData(r *http.Request) (*Box, error) {
	var err = r.ParseMultipartForm(maxFormSizeMemory)
	if err == nil {
		// Body checks fail at the end, which the parser may not read.
		_, err = io.Copy(io.Discard, r.Body)
	}

	if err != nil {
		if s3Err, ok := errors.AsType[s3errors.Error](err); ok {
			return nil, s3Err
		}
		return nil, s3errors.GetAPIError(s3errors.ErrInvalidArgument)
	}

	if err = prepareForm(r.MultipartForm); err != nil {
		return nil, fmt.Errorf("couldn't parse form: %w", err)
	}

	policy := MultipartFormValue(r, "policy")
	if policy == "" {
		return nil, ErrNoAuthorizationHeader
	}

	if MultipartFormValue(r, "x-amz-signature") == "" {
		return nil, fmt.Errorf("form has no x-amz-signature field: %w", s3errors.GetAPIError(s3errors.ErrInvalidArgument))
	}

	submatches := c.postReg.GetSubmatches(MultipartFormValue(r, strings.ToLower(AmzCredential)))
	if len(submatches) != 4 {
		return nil, s3errors.GetAPIError(s3errors.ErrCredMalformed)
	}

	signatureDateTime, err := time.Parse(timeFormatISO8601, MultipartFormValue(r, "x-amz-date"))
	if err != nil {
		return nil, fmt.Errorf("parse x-amz-date field: %w: %w", err, s3errors.GetAPIError(s3errors.ErrMalformedDate))
	}

	accessKeyID := submatches["access_key_id"]
	id, err := accessbox.ParseAccessKeyID(accessKeyID)
	if err != nil {
		return nil, s3errors.GetAPIError(s3errors.ErrInvalidAccessKeyID)
	}

	if err = c.checkAccessKeyID(accessKeyID, id); err != nil {
		return nil, err
	}

	box, err := c.getBox(r.Context(), id)
	if err != nil {
		return nil, err
	}

	if err = c.checkNamespace(box.Namespace); err != nil {
		return nil, err
	}

	secret := box.Gate.AccessKey
	service, region := submatches["service"], submatches["region"]

	signature := signStr(secret, service, region, signatureDateTime, policy)
	if !hmac.Equal([]byte(signature), []byte(MultipartFormValue(r, "x-amz-signature"))) {
		return nil, s3errors.GetAPIError(s3errors.ErrSignatureDoesNotMatch)
	}

	return &Box{AccessBox: box}, nil
}

func cloneRequest(r *http.Request, authHeader *authHeader) *http.Request {
	otherRequest := r.Clone(r.Context())
	otherRequest.Header = make(http.Header)

	for key, val := range r.Header {
		for _, name := range authHeader.SignedFields {
			if strings.EqualFold(key, name) {
				otherRequest.Header[key] = val
			}
		}
	}

	if authHeader.IsPresigned {
		otherQuery := otherRequest.URL.Query()
		otherQuery.Del(AmzSignature)
		otherRequest.URL.RawQuery = otherQuery.Encode()
	}

	return otherRequest
}

func (c *center) checkSign(authHeader *authHeader, box *accessbox.Box, request *http.Request, signatureDateTime time.Time) error {
	if authHeader.PayloadHash == "" {
		authHeader.PayloadHash = emptyStringSHA256
	}

	// With virtual-hosted-style addressing the bucket is in the host.
	if !slices.ContainsFunc(authHeader.SignedFields, func(name string) bool { return strings.EqualFold(name, "host") }) {
		return s3errors.GetAPIError(s3errors.ErrSignatureDoesNotMatch)
	}

	if authHeader.IsPresigned {
		var now = time.Now()
		if signatureDateTime.Add(authHeader.Expiration).Before(now) {
			return s3errors.GetAPIError(s3errors.ErrExpiredPresignRequest)
		}
		if signatureDateTime.After(now.Add(limits.MaxClockSkew)) {
			return s3errors.GetAPIError(s3errors.ErrRequestNotReadyYet)
		}
	}

	if !hmac.Equal([]byte(authHeader.SignatureV4), []byte(signHeaders(box.Gate.AccessKey, authHeader, request, signatureDateTime))) {
		return s3errors.GetAPIError(s3errors.ErrSignatureDoesNotMatch)
	}

	return nil
}

// signHeaders returns the SigV4 signature of a request, calculated over the
// headers the client has signed. A presigned request must come without
// X-Amz-Signature in its query, see [cloneRequest].
func signHeaders(secret string, authHeader *authHeader, r *http.Request, t time.Time) string {
	type header struct {
		name   string
		values []string
	}

	var headers = make([]header, 0, len(authHeader.SignedFields))

	for _, name := range authHeader.SignedFields {
		name = strings.ToLower(name)

		var values []string
		if name == "host" {
			var host = r.Host
			if host == "" {
				host = r.URL.Host
			}
			values = []string{host}
		} else {
			values = r.Header.Values(name)
		}

		if len(values) > 0 {
			headers = append(headers, header{name: name, values: values})
		}
	}

	slices.SortFunc(headers, func(a, b header) int { return strings.Compare(a.name, b.name) })
	headers = slices.CompactFunc(headers, func(a, b header) bool { return a.name == b.name })

	var query = r.URL.Query()
	for k := range query {
		slices.Sort(query[k])
	}

	var path = r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}

	var canonical strings.Builder
	canonical.WriteString(r.Method + "\n" + path + "\n" + strings.ReplaceAll(query.Encode(), "+", "%20") + "\n")

	for _, h := range headers {
		canonical.WriteString(h.name + ":")
		for i, value := range h.values {
			if i > 0 {
				canonical.WriteByte(',')
			}
			canonical.WriteString(canonicalHeaderValue(value))
		}
		canonical.WriteByte('\n')
	}
	canonical.WriteByte('\n')

	for i, h := range headers {
		if i > 0 {
			canonical.WriteByte(';')
		}
		canonical.WriteString(h.name)
	}
	canonical.WriteString("\n" + authHeader.PayloadHash)

	var (
		sum       = sha256.Sum256([]byte(canonical.String()))
		scope     = t.UTC().Format("20060102") + "/" + authHeader.Region + "/" + authHeader.Service + "/aws4_request"
		strToSign = signingAlgorithm + "\n" + t.UTC().Format(timeFormatISO8601) + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	)

	return signStr(secret, authHeader.Service, authHeader.Region, t, strToSign)
}

// canonicalHeaderValue trims the value and replaces sequential spaces with a
// single one.
func canonicalHeaderValue(value string) string {
	value = strings.TrimSpace(value)
	for strings.Contains(value, "  ") {
		value = strings.ReplaceAll(value, "  ", " ")
	}

	return value
}

func signStr(secret, service, region string, t time.Time, strToSign string) string {
	creds := deriveKey(secret, service, region, t)
	signature := hmacSHA256(creds, []byte(strToSign))
	return hex.EncodeToString(signature)
}

func deriveKey(secret, service, region string, t time.Time) []byte {
	hmacDate := hmacSHA256([]byte("AWS4"+secret), []byte(t.UTC().Format("20060102")))
	hmacRegion := hmacSHA256(hmacDate, []byte(region))
	hmacService := hmacSHA256(hmacRegion, []byte(service))
	return hmacSHA256(hmacService, []byte("aws4_request"))
}

func hmacSHA256(key []byte, data []byte) []byte {
	hash := hmac.New(sha256.New, key)
	hash.Write(data)
	return hash.Sum(nil)
}

// MultipartFormValue gets value by key from multipart form.
func MultipartFormValue(r *http.Request, key string) string {
	if r.MultipartForm == nil {
		return ""
	}
	if vs := r.MultipartForm.Value[key]; len(vs) > 0 {
		return vs[0]
	}

	return ""
}

func prepareForm(form *multipart.Form) error {
	var oldKeysValue []string
	var oldKeysFile []string

	for k, v := range form.Value {
		lowerKey := strings.ToLower(k)
		if lowerKey != k {
			form.Value[lowerKey] = v
			oldKeysValue = append(oldKeysValue, k)
		}
	}
	for _, k := range oldKeysValue {
		delete(form.Value, k)
	}

	for k, v := range form.File {
		lowerKey := strings.ToLower(k)
		if lowerKey != "file" {
			oldKeysFile = append(oldKeysFile, k)
			if len(v) > 0 {
				field, err := v[0].Open()
				if err != nil {
					return fmt.Errorf("file header open: %w", err)
				}

				data, err := io.ReadAll(field)
				if err != nil {
					return fmt.Errorf("read field: %w", err)
				}
				form.Value[lowerKey] = []string{string(data)}
			}
		} else if lowerKey != k {
			form.File[lowerKey] = v
			oldKeysFile = append(oldKeysFile, k)
		}
	}
	for _, k := range oldKeysFile {
		delete(form.File, k)
	}

	return nil
}

func (p *payloadHashReader) Read(b []byte) (int, error) {
	n, err := p.ReadCloser.Read(b)
	p.hash.Write(b[:n])

	if errors.Is(err, io.EOF) && !bytes.Equal(p.hash.Sum(nil), p.expected) {
		return n, s3errors.GetAPIError(s3errors.ErrContentSHA256Mismatch)
	}

	return n, err
}
