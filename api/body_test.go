package api

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nspcc-dev/neofs-s3-gw/api/auth"
	v4 "github.com/nspcc-dev/neofs-s3-gw/api/auth/signer/v4"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3errors"
	"github.com/nspcc-dev/neofs-s3-gw/internal/limits"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestExpectBodyLength(t *testing.T) {
	const content = "content"

	serve := func(f func(r *http.Request)) {
		h := countBody(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { f(r) }))
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/", strings.NewReader(content)))
	}

	readBody := func(expected int64) ([]byte, error) {
		var (
			data []byte
			err  error
		)

		serve(func(r *http.Request) {
			ExpectBodyLength(r, expected)
			data, err = io.ReadAll(r.Body)
		})

		return data, err
	}

	t.Run("exact", func(t *testing.T) {
		data, err := readBody(int64(len(content)))
		require.NoError(t, err)
		require.Equal(t, content, string(data))
	})

	t.Run("unknown", func(t *testing.T) {
		data, err := readBody(-1)
		require.NoError(t, err)
		require.Equal(t, content, string(data))
	})

	t.Run("shortened", func(t *testing.T) {
		data, err := readBody(int64(len(content)) + 1)
		require.ErrorIs(t, err, ErrBodyLengthMismatch)
		require.Equal(t, content, string(data))
	})

	t.Run("extended", func(t *testing.T) {
		data, err := readBody(int64(len(content)) - 1)
		require.ErrorIs(t, err, ErrBodyLengthMismatch)
		require.Equal(t, content[:len(content)-1], string(data))
	})

	t.Run("sticky error", func(t *testing.T) {
		serve(func(r *http.Request) {
			ExpectBodyLength(r, int64(len(content))-1)

			_, err := io.ReadAll(r.Body)
			require.ErrorIs(t, err, ErrBodyLengthMismatch)

			n, err := r.Body.Read(make([]byte, len(content)))
			require.Zero(t, n)
			require.ErrorIs(t, err, ErrBodyLengthMismatch)
		})
	})

	t.Run("truncated", func(t *testing.T) {
		for _, expected := range []int64{-1, int64(len(content))} {
			r := httptest.NewRequest(http.MethodPut, "/", failAtEOF{strings.NewReader(content), io.ErrUnexpectedEOF})
			countBody(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				ExpectBodyLength(r, expected)
				_, err := io.ReadAll(r.Body)
				require.ErrorIs(t, err, ErrBodyLengthMismatch)
			})).ServeHTTP(httptest.NewRecorder(), r)
		}
	})

	t.Run("not wrapped", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(content))
		ExpectBodyLength(r, 1)

		data, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.Equal(t, content, string(data))
	})
}

// failAtEOF fails the last read with err.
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

func TestReadWholeBody(t *testing.T) {
	const content = "<Delete><Object><Key>a</Key></Object></Delete>"

	serve := func(body io.Reader) (*httptest.ResponseRecorder, []byte, bool) {
		var (
			data   []byte
			called bool
			w      = httptest.NewRecorder()
		)

		h := readWholeBody(func(_ http.ResponseWriter, r *http.Request) {
			called = true
			var err error
			data, err = io.ReadAll(r.Body)
			require.NoError(t, err)
		})
		h(w, httptest.NewRequest(http.MethodPost, "/bucket?delete", body))

		return w, data, called
	}

	t.Run("whole body", func(t *testing.T) {
		_, data, called := serve(strings.NewReader(content))
		require.True(t, called)
		require.Equal(t, content, string(data))
	})

	for _, tc := range []struct {
		name, code string
		err        error
		status     int
	}{
		{name: "failure at the end", err: errors.New("payload check failed"), status: http.StatusBadRequest, code: "BadRequest"},
		{name: "chunk signature", err: v4.ErrInvalidChunkSignature, status: http.StatusForbidden, code: "SignatureDoesNotMatch"},
		{name: "trailer signature", err: v4.ErrInvalidTrailerSignature, status: http.StatusForbidden, code: "SignatureDoesNotMatch"},
		{name: "short body", err: ErrBodyLengthMismatch, status: http.StatusBadRequest, code: "IncompleteBody"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, _, called := serve(failAtEOF{strings.NewReader(content), tc.err})
			require.False(t, called)
			require.Equal(t, tc.status, w.Code)
			require.Contains(t, w.Body.String(), tc.code)
		})
	}

	t.Run("s3 failure at the end", func(t *testing.T) {
		var mismatch = s3errors.GetAPIError(s3errors.ErrContentSHA256Mismatch)

		w, _, called := serve(failAtEOF{strings.NewReader(content), mismatch})
		require.False(t, called)
		require.Equal(t, http.StatusBadRequest, w.Code)
		require.Contains(t, w.Body.String(), "XAmzContentSHA256Mismatch")
	})

	t.Run("limit", func(t *testing.T) {
		_, data, called := serve(bytes.NewReader(make([]byte, limits.MaxDocumentBodySize)))
		require.True(t, called)
		require.Len(t, data, limits.MaxDocumentBodySize)

		w, _, called := serve(bytes.NewReader(make([]byte, limits.MaxDocumentBodySize+1)))
		require.False(t, called)
		require.Equal(t, http.StatusBadRequest, w.Code)
		require.Contains(t, w.Body.String(), "EntityTooLarge")
	})
}

// bodyCenter replaces the body the way authentication wraps it.
type bodyCenter struct{}

func (bodyCenter) Authenticate(r *http.Request) (*auth.Box, error) {
	r.Body = io.NopCloser(failAtEOF{r.Body, errors.New("payload check failed")})
	return nil, auth.ErrNoAuthorizationHeader
}

func TestRouterReadsDocumentBodies(t *testing.T) {
	var (
		h      = new(captureHandler)
		router = NewRouter()
	)
	Attach(router, []string{"s3.test"}, NewMaxClientsMiddleware(100, time.Second), h, bodyCenter{}, zap.NewNop())

	for _, tc := range []struct {
		name, method, target string
		called               bool
	}{
		{name: "document", method: http.MethodPost, target: "/bucket?delete"},
		{name: "object upload", method: http.MethodPut, target: "/bucket/object", called: true},
		{name: "part upload", method: http.MethodPut, target: "/bucket/object?partNumber=1&uploadId=id", called: true},
		{name: "list buckets", method: http.MethodGet, target: "/"},
		{name: "unlimited", method: http.MethodGet, target: "/bucket?events", called: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.route = ""
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(tc.method, "http://s3.test"+tc.target, strings.NewReader("body")))

			if tc.called {
				require.Equal(t, http.StatusOK, w.Code)
				require.NotEmpty(t, h.route)
				return
			}
			require.Empty(t, h.route)
			require.Equal(t, http.StatusBadRequest, w.Code)
		})
	}
}
