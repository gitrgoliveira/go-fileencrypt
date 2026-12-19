/*
 * This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
 * If a copy of the MPL was not distributed with this file, You can obtain one at
 * https://mozilla.org/MPL/2.0/.
 */

package core

import (
	"context"
	"os"
	"path/filepath"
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

	if err := enc.EncryptFile(ctx, source, alwaysFull); err == nil {
		t.Error("EncryptFile reported success on a full disk")
	}
	if err := dec.DecryptFile(ctx, encrypted, alwaysFull); err == nil {
		t.Error("DecryptFile reported success on a full disk")
	}
}
