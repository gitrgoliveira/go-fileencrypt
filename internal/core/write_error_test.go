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
	t.Run("flush ok and close ok", func(t *testing.T) {
		var buf bytes.Buffer
		w := bufio.NewWriter(&buf)
		c := &recordingCloser{}
		if _, err := w.WriteString("payload"); err != nil {
			t.Fatalf("WriteString: %v", err)
		}

		if err := flushAndClose(w, c); err != nil {
			t.Fatalf("flushAndClose = %v, want nil", err)
		}
		if !c.closed {
			t.Error("closer was not closed")
		}
		if got := buf.String(); got != "payload" {
			t.Errorf("flushed data = %q, want %q", got, "payload")
		}
	})

	t.Run("flush fails and close ok", func(t *testing.T) {
		flushErr := errors.New("disk full")
		w := bufio.NewWriter(flushErrWriter{err: flushErr})
		c := &recordingCloser{}
		if _, err := w.WriteString("payload"); err != nil {
			t.Fatalf("WriteString: %v", err)
		}

		err := flushAndClose(w, c)
		if !errors.Is(err, flushErr) {
			t.Errorf("flushAndClose error = %v, want wrapping %v", err, flushErr)
		}
		if err == nil || !strings.Contains(err.Error(), "flush buffer") {
			t.Errorf("flushAndClose error = %v, want text containing %q", err, "flush buffer")
		}
		if !c.closed {
			t.Error("closer was not closed after flush error")
		}
	})

	t.Run("flush ok and close fails", func(t *testing.T) {
		var buf bytes.Buffer
		w := bufio.NewWriter(&buf)
		closeErr := errors.New("close failed")
		c := &recordingCloser{err: closeErr}
		if _, err := w.WriteString("payload"); err != nil {
			t.Fatalf("WriteString: %v", err)
		}

		err := flushAndClose(w, c)
		if !errors.Is(err, closeErr) {
			t.Errorf("flushAndClose error = %v, want wrapping %v", err, closeErr)
		}
		if err == nil || !strings.Contains(err.Error(), "close destination file") {
			t.Errorf("flushAndClose error = %v, want text containing %q", err, "close destination file")
		}
		if !c.closed {
			t.Error("closer was not closed")
		}
	})

	t.Run("both flush and close fail", func(t *testing.T) {
		flushErr := errors.New("disk full")
		closeErr := errors.New("close failed")
		w := bufio.NewWriter(flushErrWriter{err: flushErr})
		c := &recordingCloser{err: closeErr}
		if _, err := w.WriteString("payload"); err != nil {
			t.Fatalf("WriteString: %v", err)
		}

		err := flushAndClose(w, c)
		if !errors.Is(err, flushErr) {
			t.Errorf("flushAndClose error = %v, want wrapping %v", err, flushErr)
		}
		if err == nil || !strings.Contains(err.Error(), "flush buffer") {
			t.Errorf("flushAndClose error = %v, want text containing %q", err, "flush buffer")
		}
		if err != nil && strings.Contains(err.Error(), "close destination file") {
			t.Errorf("flushAndClose error = %v, must not contain %q", err, "close destination file")
		}
		if !c.closed {
			t.Error("closer was not closed")
		}
	})
}
