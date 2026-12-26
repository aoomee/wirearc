package agent

import (
	"errors"
	"os"
	"testing"
)

func TestTunnelRefreshRestoresFilesBeforeRestart(t *testing.T) {
	d := t.TempDir()
	files := []string{d + "/config", d + "/credentials", d + "/new"}
	for _, p := range files[:2] {
		if err := os.WriteFile(p, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, failWrite := range []bool{true, false} {
		attempts := 0
		failed := errors.New("fixture")
		verify := func() {
			for _, p := range files[:2] {
				data, err := os.ReadFile(p)
				if err != nil || string(data) != "original" {
					t.Fatal("lost previous file")
				}
			}
			if _, err := os.Stat(files[2]); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("left new file")
			}
		}
		err := replaceTunnelFiles(files, func() error {
			for _, p := range files {
				if e := os.WriteFile(p, []byte("new"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if failWrite {
				return failed
			}
			return nil
		}, func() error {
			attempts++
			if attempts == 1 {
				return failed
			}
			verify()
			return nil
		})
		if !errors.Is(err, failed) || failWrite && attempts != 0 || !failWrite && attempts != 2 {
			t.Fatalf("failure=%v restarts=%d", err, attempts)
		}
		verify()
	}
}
