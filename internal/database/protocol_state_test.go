package database

import (
	"testing"
	"time"
)

func TestRepairLegacyDisabledProtocol(t *testing.T) {
	db := openIsolatedSQLite(t, t.TempDir()+"/db")
	if err := autoMigrateAll(db); err != nil {
		t.Fatal(err)
	}
	n := NodePool{UUID: "broken", InstallID: "demo", UpdatedAt: time.Now().Truncate(time.Second)}
	if err := db.Create(&n).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE node_pool SET disabled_links = ? WHERE uuid = ?", "ss", n.UUID).Error; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := autoMigrateAll(db); err != nil {
			t.Fatal(err)
		}
		var stored NodePool
		if err := db.First(&stored, "uuid=?", n.UUID).Error; err != nil {
			t.Fatal(err)
		}
		if len(stored.DisabledLinks) != 1 || stored.DisabledLinks[0] != "ss" || !stored.UpdatedAt.Equal(n.UpdatedAt) {
			t.Fatal("legacy disable state not preserved")
		}
	}
}
