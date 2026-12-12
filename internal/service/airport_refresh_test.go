package service

import (
	"fmt"
	"strings"
	"testing"

	"wirearc/internal/database"
)

func TestAirportRefreshRejectsEmptyFilteredResult(t *testing.T) {
	feed := &audit4bcFeed{
		body:     "proxies:\n  - {name: HK, type: ss, server: a.example.org, port: 8388, cipher: aes-128-gcm, password: demo}",
		v2Header: "download=12",
	}
	attach4bcFeed(t, feed)
	db := database.DB
	if err := db.Create(&database.SysConfig{Key: "airport_filter_invalid", Value: "true"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := SyncAirportSubscription("sample"); err != nil {
		t.Fatal(err)
	}
	var old database.AirportNode
	if err := db.First(&old).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&old).Update("routing_type", 2).Error; err != nil {
		t.Fatal(err)
	}
	feed.body = "proxies:\n  - {name: 剩余流量, type: ss, server: 127.0.0.1, port: 8080, cipher: aes-128-gcm, password: demo}"
	feed.v2Header = "download=99"
	if err := SyncAirportSubscription("sample"); err == nil {
		t.Error("all-filtered response reported success")
	}
	var sub database.AirportSub
	if err := db.First(&sub).Error; err != nil {
		t.Fatal(err)
	}
	if sub.Download != 12 || sub.Version != 1 {
		t.Errorf("failed update changed usage or version: %d, %d", sub.Download, sub.Version)
	}
	var current database.AirportNode
	if err := db.First(&current, "id = ?", old.ID).Error; err != nil || current.RoutingType != 2 {
		t.Fatalf("lost previous selection: %v", err)
	}
}

func TestAirportRefreshQuotedPortAndStableSelection(t *testing.T) {
	const row = "  - {name: HK, type: ss, server: a.example.org, port: 8388, cipher: aes-128-gcm, password: demo}"
	feed := &audit4bcFeed{body: "proxies:\n" + row}
	attach4bcFeed(t, feed)
	db := database.DB
	if err := SyncAirportSubscription("sample"); err != nil {
		t.Fatal(err)
	}
	var old database.AirportNode
	if err := db.First(&old).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&old).Update("routing_type", 1).Error; err != nil {
		t.Fatal(err)
	}
	feed.body = "proxies:\n  - {name: JP, type: ss, server: j.example.org, port: '443', cipher: aes-128-gcm, password: demo}\n" + row
	if err := SyncAirportSubscription("sample"); err != nil {
		t.Fatal(err)
	}
	var rows []database.AirportNode
	if err := db.Order("original_index").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Name != "JP" {
		t.Errorf("expected both imported nodes, got %d", len(rows))
	}
	if len(rows) == 0 || rows[len(rows)-1].ID != old.ID || rows[len(rows)-1].RoutingType != 1 {
		t.Error("unchanged node lost its ID or routing choice")
	}
}

func TestAirportRefreshRollsBackLaterBatch(t *testing.T) {
	const proxy = "  - {name: HK%d, type: ss, server: a.example.org, port: 8388, cipher: aes-128-gcm, password: demo}\n"
	feed := &audit4bcFeed{body: "proxies:\n" + fmt.Sprintf(proxy, 0), v2Header: "download=7"}
	attach4bcFeed(t, feed)
	if err := SyncAirportSubscription("sample"); err != nil {
		t.Fatal(err)
	}
	db := database.DB
	var old database.AirportNode
	if err := db.First(&old).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TRIGGER fail_second_batch BEFORE INSERT ON airport_nodes WHEN NEW.original_index >= 100 BEGIN SELECT RAISE(ABORT, 'batch failed'); END").Error; err != nil {
		t.Fatal(err)
	}
	var body strings.Builder
	body.WriteString("proxies:\n")
	for i := 1; i <= 101; i++ {
		fmt.Fprintf(&body, proxy, i)
	}
	feed.body = body.String()
	feed.v2Header = "download=80"
	if err := SyncAirportSubscription("sample"); err == nil || !strings.Contains(err.Error(), "batch failed") {
		t.Fatalf("second batch: %v", err)
	}
	var nodes []database.AirportNode
	if err := db.Find(&nodes).Error; err != nil || len(nodes) != 1 || nodes[0].ID != old.ID {
		t.Fatalf("failed to restore previous node set: %v", err)
	}
	var sub database.AirportSub
	if err := db.First(&sub).Error; err != nil || sub.Download != 7 || sub.Version != 1 {
		t.Fatalf("failed to restore previous usage: %v", err)
	}
}
