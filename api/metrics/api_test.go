package metrics

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// readerFromRecorder is a response supporting [io.ReaderFrom].
type readerFromRecorder struct {
	*httptest.ResponseRecorder
	src io.Reader
}

func (x *readerFromRecorder) ReadFrom(r io.Reader) (int64, error) {
	x.src = r
	return io.Copy(x.ResponseRecorder, r)
}

func TestResponseWriters_ReadFrom(t *testing.T) {
	const payload = "Hello, world!"

	t.Run("underlying ReaderFrom", func(t *testing.T) {
		rec := &readerFromRecorder{ResponseRecorder: httptest.NewRecorder()}
		counter := &writeCounter{ResponseWriter: rec}
		w := &responseWrapper{ResponseWriter: counter}
		src := strings.NewReader(payload)

		n, err := w.ReadFrom(src)
		require.NoError(t, err)
		require.EqualValues(t, len(payload), n)
		require.Same(t, src, rec.src)
		require.Equal(t, payload, rec.Body.String())
		require.EqualValues(t, len(payload), counter.countBytes)
	})

	t.Run("no underlying ReaderFrom", func(t *testing.T) {
		rec := httptest.NewRecorder()
		counter := &writeCounter{ResponseWriter: rec}
		w := &responseWrapper{ResponseWriter: counter}

		n, err := w.ReadFrom(strings.NewReader(payload))
		require.NoError(t, err)
		require.EqualValues(t, len(payload), n)
		require.Equal(t, payload, rec.Body.String())
		require.EqualValues(t, len(payload), counter.countBytes)
	})
}
