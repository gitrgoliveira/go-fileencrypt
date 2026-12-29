/*
 * This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
 * If a copy of the MPL was not distributed with this file, You can obtain one at
 * https://mozilla.org/MPL/2.0/.
 */

package core

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestFile_FullDiskIsAnError writes less than one chunk, so that nothing reaches
// the disk before the final flush.
func TestFile_FullDiskIsAnError(t *testing.T) {
	const alwaysFull = "/dev/full" // every write fails with "no space left on device"
	if _, err := os.Stat(alwaysFull); err != nil {
		t.Skip("needs " + alwaysFull)
	}

	key := make([]byte, 32)
	ctx := context.Background()
	source := filepath.Join(t.TempDir(), "data.txt")
	encrypted := source + ".enc"
	if err := os.WriteFile(source, []byte("content"), 0600); err != nil {
		t.Fatal(err)
	}

	enc, err := NewEncryptor(key)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewDecryptor(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := enc.EncryptFile(ctx, source, encrypted); err != nil {
		t.Fatal(err)
	}

	// Both must fail in the final flush, not earlier: the error carries that
	// context and the underlying "no space left on device".
	assertFlushFailed := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, syscall.ENOSPC) || !strings.Contains(err.Error(), "flush buffer") {
			t.Errorf("%s on a full disk = %v, want a flush buffer error wrapping ENOSPC", name, err)
		}
	}
	assertFlushFailed("EncryptFile", enc.EncryptFile(ctx, source, alwaysFull))
	assertFlushFailed("DecryptFile", dec.DecryptFile(ctx, encrypted, alwaysFull))
}

type flushErrWriter struct {
	err error
}

func (w flushErrWriter) Write([]byte) (int, error) {
	return 0, w.err
}

type recordingCloser struct {
	err    error
	closed bool
}

func (c *recordingCloser) Close() error {
	c.closed = true
	return c.err
}

func TestFlushAndClose(t *testing.T) {
	flushErr := errors.New("disk full")
	closeErr := errors.New("close failed")
	tests := []struct {
		name               string
		flushErr, closeErr error
		want               error
		wantText           string
	}{
		{name: "flush ok and close ok"},
		{name: "flush fails and close ok", flushErr: flushErr, want: flushErr, wantText: "flush buffer: disk full"},
		{name: "flush ok and close fails", closeErr: closeErr, want: closeErr, wantText: "close destination file: close failed"},
		{name: "both flush and close fail", flushErr: flushErr, closeErr: closeErr, want: flushErr, wantText: "flush buffer: disk full"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			var dst io.Writer = &buf
			if tt.flushErr != nil {
				dst = flushErrWriter{err: tt.flushErr}
			}
			w := bufio.NewWriter(dst)
			c := &recordingCloser{err: tt.closeErr}
			if _, err := w.WriteString("payload"); err != nil {
				t.Fatalf("WriteString: %v", err)
			}

			err := flushAndClose(w, c)
			if !errors.Is(err, tt.want) {
				t.Errorf("flushAndClose error = %v, want wrapping %v", err, tt.want)
			}
			if err != nil && err.Error() != tt.wantText {
				t.Errorf("flushAndClose error text = %q, want %q", err, tt.wantText)
			}
			if !c.closed {
				t.Error("closer was not closed")
			}
			if tt.flushErr == nil && buf.String() != "payload" {
				t.Errorf("flushed data = %q, want %q", buf.String(), "payload")
			}
		})
	}
}
