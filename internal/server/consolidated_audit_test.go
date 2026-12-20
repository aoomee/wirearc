package server

import (
	"testing"

	"wirearc/internal/database"
)

func TestConsolidatedCustomUpdate(t *testing.T) {
	wgTestDB(t)
	status := panelWrite(t, apiCustomNodesUpdate, `{"id":"already-deleted","link":"ss://fixture","routing_type":1}`)
	var count int64
	if err := database.DB.Model(&database.CustomNode{}).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if status == "success" && count == 0 {
		t.Error("custom node update returns success for an absent row")
	}
}
