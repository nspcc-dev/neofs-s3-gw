package api

import (
	"bytes"
	"errors"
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
)

var (
	// ErrBodyLengthMismatch is returned by request body reads when the body is
	// truncated or does not match the length set with ExpectBodyLength.
	ErrBodyLengthMismatch = errors.New("body length mismatch")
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
