package service

import (
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"
	"wirearc/internal/database"
)

func TestAudit24BotRestart(t *testing.T) {
	db := openAuditSQLite(t)
	localLog(t)
	for _, key := range []string{"tg_bot_enabled", "tg_bot_token", "tg_bot_whitelist", "tg_bot_register_commands"} {
		must24(t, db.Create(&database.SysConfig{Key: key, Value: ""}).Error)
	}
	finished := make(chan struct{}, 8)
	must24(t, db.Callback().Query().After("gorm:query").Register("trace:botdone", func(tx *gorm.DB) {
		if row, ok := tx.Statement.Dest.(*database.SysConfig); ok && row.Key == "tg_bot_register_commands" {
			finished <- struct{}{}
		}
	}))
	barrier := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); <-barrier; RestartTelegramBot() }()
	}
	close(barrier)
	wg.Wait()
	select {
	case <-tgBotDone:
	case <-time.After(4 * time.Second):
		t.Fatal("restart stalled")
	}
	for i := 0; i < 2; i++ {
		select {
		case <-finished:
		case <-time.After(4 * time.Second):
			t.Fatal("worker timeout")
		}
	}
}
