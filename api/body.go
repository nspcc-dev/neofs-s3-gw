package api

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"sync/atomic"

	v4 "github.com/nspcc-dev/neofs-s3-gw/api/auth/signer/v4"
	"github.com/nspcc-dev/neofs-s3-gw/api/metrics"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3errors"
	"github.com/nspcc-dev/neofs-s3-gw/internal/limits"
)

type (
	bodyReader struct {
		io.ReadCloser
		countBytes atomic.Uint64
		// expected is the body length to enforce, negative disables the check.
		expected int64
		err      error
	}

	// checksumReader fails the last read if the body does not match a checksum.
	checksumReader struct {
		io.ReadCloser
		checksums []bodyChecksum
	}

	bodyChecksum struct {
		hash     hash.Hash
		expected []byte
	}
)

var (
	// ErrBodyLengthMismatch is returned by request body reads when the body is
	// truncated or does not match the length set with ExpectBodyLength.
	ErrBodyLengthMismatch = errors.New("body length mismatch")

	// bodyChecksums are the headers carrying a checksum of the request body, in
	// the order they are checked.
	bodyChecksums = append([]string{ContentMD5}, ChecksumObjectHeaders...)
)

// countBody wraps request body to account bytes read from it.
func countBody(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		in := &bodyReader{ReadCloser: r.Body, expected: -1}
		r.Body = in

		h.ServeHTTP(w, r)

		metrics.AddInputBytes(in.countBytes.Load())
	})
}

// checkBodyMW verifies the body of requests other than PostObject, see
// checkBody.
func checkBodyMW(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqInfo := GetReqInfo(r.Context())
		if reqInfo.API != "PostObject" {
			if err := checkBody(r, reqInfo); err != nil {
				WriteErrorResponse(w, reqInfo, err)
				return
			}
		}

		h.ServeHTTP(w, r)
	})
}

// checkFormBodyMW verifies the body of PostObject, see checkBody. It goes
// before authentication, which reads forms.
func checkFormBodyMW(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqInfo := GetReqInfo(r.Context())
		if reqInfo.API == "PostObject" {
			if err := checkBody(r, reqInfo); err != nil {
				WriteErrorResponse(w, reqInfo, err)
				return
			}
		}

		h.ServeHTTP(w, r)
	})
}

// checkBody makes r.Body verify itself against Content-MD5 and
// x-amz-checksum-* headers. x-amz-checksum-* of CompleteMultipartUpload
// describe the object.
func checkBody(r *http.Request, reqInfo *ReqInfo) error {
	var checksums []bodyChecksum

	for _, name := range bodyChecksums {
		values := r.Header[name]
		if len(values) == 0 || (name != ContentMD5 && reqInfo.API == "CompleteMultipartUpload") {
			continue
		}

		sum, ok := newBodyChecksum(name, values[0])
		if len(values) > 1 || !ok {
			if name == ContentMD5 {
				return s3errors.GetAPIError(s3errors.ErrInvalidDigest)
			}
			return s3errors.GetAPIError(s3errors.ErrInvalidRequest)
		}

		checksums = append(checksums, sum)
	}

	if len(checksums) > 0 {
		r.Body = &checksumReader{ReadCloser: r.Body, checksums: checksums}
	}

	return nil
}

// VerifyChecksums returns a reader of r that fails the last read with
// ErrBadDigest if the data does not match the base64 checksums, keyed by
// x-amz-checksum-* header name. A malformed checksum is ErrInvalidRequest.
func VerifyChecksums(r io.Reader, checksums map[string]string) (io.Reader, error) {
	var sums []bodyChecksum

	for _, name := range ChecksumObjectHeaders {
		value, ok := checksums[name]
		if !ok {
			continue
		}

		sum, ok := newBodyChecksum(name, value)
		if !ok {
			return nil, fmt.Errorf("invalid %s: %w", name, s3errors.GetAPIError(s3errors.ErrInvalidRequest))
		}
		sums = append(sums, sum)
	}

	if len(sums) == 0 {
		return r, nil
	}
	return &checksumReader{ReadCloser: io.NopCloser(r), checksums: sums}, nil
}

// newBodyChecksum returns the check of a base64 bodyChecksums header value,
// false if the value is malformed.
func newBodyChecksum(name, value string) (bodyChecksum, bool) {
	var (
		sum         = newBodyHash(name)
		digest, err = base64.StdEncoding.DecodeString(value)
	)

	if err != nil || len(digest) != sum.Size() {
		return bodyChecksum{}, false
	}
	return bodyChecksum{hash: sum, expected: digest}, true
}

// newBodyHash returns the hash of a bodyChecksums header.
func newBodyHash(name string) hash.Hash {
	if name == ContentMD5 {
		return md5.New()
	}
	return v4.NewChecksumHash(name)
}

func (c *checksumReader) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)

	for _, sum := range c.checksums {
		sum.hash.Write(p[:n])

		if errors.Is(err, io.EOF) && !bytes.Equal(sum.hash.Sum(nil), sum.expected) {
			return n, s3errors.GetAPIError(s3errors.ErrBadDigest)
		}
	}

	return n, err
}

// BodyTrailer returns the checksum trailer of an aws-chunked body, see
// [v4.NewChunkedReaderWithTrail]. Its value is set once the body is read and
// verified. It returns nil for bodies without a trailer.
func BodyTrailer(body io.Reader) http.Header {
	for {
		switch b := body.(type) {
		case *bodyReader:
			body = b.ReadCloser
		case *checksumReader:
			body = b.ReadCloser
		case interface{ Trailer() http.Header }:
			return b.Trailer()
		default:
			return nil
		}
	}
}

// readWholeBody reads the whole body before h: payload checks fail at the end
// of the body, which XML and JSON decoders may never read. Bodies over
// [limits.MaxDocumentBodySize] are rejected.
func readWholeBody(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(io.LimitReader(r.Body, limits.MaxDocumentBodySize+1))
		if err == nil && len(data) > limits.MaxDocumentBodySize {
			err = s3errors.GetAPIError(s3errors.ErrEntityTooLarge)
		}

		if err != nil {
			WriteErrorResponse(w, GetReqInfo(r.Context()), bodyReadError(err))
			return
		}

		r.Body = io.NopCloser(bytes.NewReader(data))
		h(w, r)
	}
}

// BodyError converts errors specific to request body reads to S3 errors. It
// returns nil for other errors.
func BodyError(err error) error {
	switch {
	case errors.Is(err, v4.ErrInvalidChunkSignature), errors.Is(err, v4.ErrInvalidTrailerSignature):
		return s3errors.GetAPIError(s3errors.ErrSignatureDoesNotMatch)
	case errors.Is(err, ErrBodyLengthMismatch):
		return s3errors.GetAPIError(s3errors.ErrIncompleteBody)
	default:
		return nil
	}
}

// bodyReadError converts errors of reading the whole body to S3 errors.
func bodyReadError(err error) error {
	if bodyErr := BodyError(err); bodyErr != nil {
		return bodyErr
	}

	if errors.As(err, new(s3errors.Error)) {
		return err
	}
	return s3errors.GetAPIError(s3errors.ErrBadRequest)
}

// ExpectBodyLength makes further reads of r.Body fail with
// ErrBodyLengthMismatch once the body turns out to be shorter or longer than
// expected. Negative expected disables the check. It has no effect if r.Body
// was not wrapped by countBody.
func ExpectBodyLength(r *http.Request, expected int64) {
	if rc, ok := r.Body.(*bodyReader); ok {
		rc.expected = expected
	}
}

func (r *bodyReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}

	n, err := r.ReadCloser.Read(p)
	total := int64(r.countBytes.Add(uint64(n)))

	// net/http and aws-chunked decoding report truncated bodies so.
	if errors.Is(err, io.ErrUnexpectedEOF) {
		r.err = ErrBodyLengthMismatch
		return n, r.err
	}

	if r.expected < 0 {
		return n, err
	}

	if total > r.expected {
		n -= int(total - r.expected)
		r.err = ErrBodyLengthMismatch
		return n, r.err
	}

	if errors.Is(err, io.EOF) && total < r.expected {
		r.err = ErrBodyLengthMismatch
		return n, r.err
	}

	return n, err
}
