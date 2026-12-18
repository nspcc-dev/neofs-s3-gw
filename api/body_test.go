package api

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/minio/crc64nvme"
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

// formCenter records whether the body is checked when authentication reads it.
type formCenter struct{ checked *bool }

func (c formCenter) Authenticate(r *http.Request) (*auth.Box, error) {
	_, *c.checked = r.Body.(*checksumReader)
	return nil, auth.ErrNoAuthorizationHeader
}

func TestRouterChecksFormsBeforeAuthentication(t *testing.T) {
	var (
		checked bool
		router  = NewRouter()
	)
	Attach(router, []string{"s3.test"}, NewMaxClientsMiddleware(100, time.Second), new(captureHandler), formCenter{&checked}, zap.NewNop())

	r := httptest.NewRequest(http.MethodPost, "http://s3.test/bucket", strings.NewReader("form"))
	r.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	r.Header.Set(ContentMD5, base64.StdEncoding.EncodeToString(make([]byte, md5.Size)))
	router.ServeHTTP(httptest.NewRecorder(), r)
	require.True(t, checked)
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

func TestCheckBody(t *testing.T) {
	const content = "content"

	var (
		b64     = base64.StdEncoding.EncodeToString
		md5Sum  = md5.Sum([]byte(content))
		badMD5  = md5.Sum([]byte("other content"))
		crc     = crc32.ChecksumIEEE([]byte(content))
		crcSum  = []byte{byte(crc >> 24), byte(crc >> 16), byte(crc >> 8), byte(crc)}
		sha     = sha256.Sum256([]byte(content))
		badSHA  = sha256.Sum256([]byte("other content"))
		crc64   = crc64nvme.New()
		crc64ok []byte
	)
	crc64.Write([]byte(content))
	crc64ok = crc64.Sum(nil)

	// serve wraps the handler as the router does.
	serve := func(api string, headers map[string]string) (int, error) {
		var (
			readErr error
			w       = httptest.NewRecorder()
			r       = httptest.NewRequest(http.MethodPut, "/bucket/object", strings.NewReader(content))
		)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		r = r.WithContext(SetReqInfo(r.Context(), &ReqInfo{API: api}))

		checkBodyMW(countBody(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			ExpectBodyLength(r, int64(len(content)))
			_, readErr = io.ReadAll(r.Body)
		}))).ServeHTTP(w, r)

		return w.Code, readErr
	}

	for _, tc := range []struct {
		name    string
		headers map[string]string
		code    int
		readErr s3errors.ErrorCode
	}{
		{name: "none", code: http.StatusOK},
		{name: "md5", headers: map[string]string{ContentMD5: b64(md5Sum[:])}, code: http.StatusOK},
		{name: "md5 mismatch", headers: map[string]string{ContentMD5: b64(badMD5[:])}, code: http.StatusOK, readErr: s3errors.ErrBadDigest},
		{name: "md5 not base64", headers: map[string]string{ContentMD5: "AWS HAHAHA"}, code: http.StatusBadRequest},
		{name: "md5 empty", headers: map[string]string{ContentMD5: ""}, code: http.StatusBadRequest},
		{name: "md5 short", headers: map[string]string{ContentMD5: b64([]byte("abracadabra"))}, code: http.StatusBadRequest},
		{name: "crc32", headers: map[string]string{"x-amz-checksum-crc32": b64(crcSum)}, code: http.StatusOK},
		{name: "crc32 mismatch", headers: map[string]string{"x-amz-checksum-crc32": b64([]byte{1, 2, 3, 4})}, code: http.StatusOK, readErr: s3errors.ErrBadDigest},
		{name: "crc64nvme", headers: map[string]string{"x-amz-checksum-crc64nvme": b64(crc64ok)}, code: http.StatusOK},
		{name: "sha256", headers: map[string]string{"x-amz-checksum-sha256": b64(sha[:])}, code: http.StatusOK},
		{name: "sha256 mismatch", headers: map[string]string{"x-amz-checksum-sha256": b64(badSHA[:])}, code: http.StatusOK, readErr: s3errors.ErrBadDigest},
		{name: "sha256 invalid", headers: map[string]string{"x-amz-checksum-sha256": b64(md5Sum[:])}, code: http.StatusBadRequest},
		{name: "md5 and crc32, one mismatch", headers: map[string]string{ContentMD5: b64(md5Sum[:]), "x-amz-checksum-crc32": b64([]byte{1, 2, 3, 4})}, code: http.StatusOK, readErr: s3errors.ErrBadDigest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, err := serve("PutObject", tc.headers)
			require.Equal(t, tc.code, code)
			if tc.readErr != 0 {
				require.ErrorIs(t, err, s3errors.GetAPIError(tc.readErr))
				return
			}
			require.NoError(t, err)
		})
	}

	t.Run("header values", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			values []string
			code   int
		}{
			{name: "none", values: []string{}, code: http.StatusOK},
			{name: "repeated", values: []string{b64(md5Sum[:]), b64(md5Sum[:])}, code: http.StatusBadRequest},
		} {
			t.Run(tc.name, func(t *testing.T) {
				w := httptest.NewRecorder()
				r := httptest.NewRequest(http.MethodPut, "/bucket/object", strings.NewReader(content))
				r.Header[ContentMD5] = tc.values
				r = r.WithContext(SetReqInfo(r.Context(), &ReqInfo{API: "PutObject"}))
				checkBodyMW(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(w, r)
				require.Equal(t, tc.code, w.Code)
			})
		}
	})

	t.Run("first invalid header in fixed order", func(t *testing.T) {
		for range 20 {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPut, "/bucket/object", strings.NewReader(content))
			r.Header.Set(ContentMD5, "bad")
			r.Header.Set("x-amz-checksum-crc32", "bad")
			r = r.WithContext(SetReqInfo(r.Context(), &ReqInfo{API: "PutObject"}))
			checkBodyMW(http.NotFoundHandler()).ServeHTTP(w, r)
			require.Contains(t, w.Body.String(), "InvalidDigest")
		}
	})

	t.Run("form", func(t *testing.T) {
		serve := func(mw func(http.Handler) http.Handler, api string, digest []byte) (bool, error) {
			var (
				called  bool
				readErr error
				r       = httptest.NewRequest(http.MethodPost, "/bucket", strings.NewReader(content))
			)
			r.Header.Set(ContentMD5, b64(digest))
			r = r.WithContext(SetReqInfo(r.Context(), &ReqInfo{API: api}))

			mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				called = true
				_, readErr = io.ReadAll(r.Body)
			})).ServeHTTP(httptest.NewRecorder(), r)

			return called, readErr
		}

		called, err := serve(checkFormBodyMW, "PostObject", md5Sum[:])
		require.True(t, called)
		require.NoError(t, err)

		_, err = serve(checkFormBodyMW, "PostObject", badMD5[:])
		require.ErrorIs(t, err, s3errors.GetAPIError(s3errors.ErrBadDigest))

		// Each one leaves the other's requests alone.
		called, err = serve(checkBodyMW, "PostObject", badMD5[:])
		require.True(t, called)
		require.NoError(t, err)

		called, err = serve(checkFormBodyMW, "PutObject", badMD5[:])
		require.True(t, called)
		require.NoError(t, err)
	})

	t.Run("length is still enforced", func(t *testing.T) {
		var readErr error

		r := httptest.NewRequest(http.MethodPut, "/bucket/object", strings.NewReader(content))
		r.Header.Set(ContentMD5, b64(md5Sum[:]))
		checkBodyMW(countBody(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			ExpectBodyLength(r, int64(len(content))+1)
			_, readErr = io.ReadAll(r.Body)
		}))).ServeHTTP(httptest.NewRecorder(), r)
		require.ErrorIs(t, readErr, ErrBodyLengthMismatch)
	})

	t.Run("object checksum of CompleteMultipartUpload", func(t *testing.T) {
		code, err := serve("CompleteMultipartUpload", map[string]string{"x-amz-checksum-sha256": b64(badSHA[:])})
		require.Equal(t, http.StatusOK, code)
		require.NoError(t, err)

		code, err = serve("CompleteMultipartUpload", map[string]string{ContentMD5: b64(badMD5[:])})
		require.Equal(t, http.StatusOK, code)
		require.ErrorIs(t, err, s3errors.GetAPIError(s3errors.ErrBadDigest))
	})
}

func TestBodyTrailer(t *testing.T) {
	const content = "content"

	h := crc32.NewIEEE()
	h.Write([]byte(content))
	sum := base64.StdEncoding.EncodeToString(h.Sum(nil))

	chunked, err := v4.NewChunkedReaderWithTrail(io.NopCloser(strings.NewReader(
		"7\r\n"+content+"\r\n0\r\nx-amz-checksum-crc32:"+sum+"\r\n\r\n")), "x-amz-checksum-crc32")
	require.NoError(t, err)

	md5sum := md5.Sum([]byte(content))
	body := &bodyReader{ReadCloser: &checksumReader{ReadCloser: chunked, checksums: []bodyChecksum{{hash: md5.New(), expected: md5sum[:]}}}, expected: -1}

	trailer := BodyTrailer(body)
	require.Equal(t, http.Header{"X-Amz-Checksum-Crc32": nil}, trailer)

	data, err := io.ReadAll(body)
	require.NoError(t, err)
	require.Equal(t, content, string(data))
	require.Equal(t, sum, trailer.Get("X-Amz-Checksum-Crc32"))

	require.Nil(t, BodyTrailer(io.NopCloser(strings.NewReader(content))))
}
