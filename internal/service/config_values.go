package service

import (
	"errors"
	"maps"
	"slices"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	gormlogger "gorm.io/gorm/logger"
	"wirearc/internal/database"
)

func sensitiveDB(db *gorm.DB) *gorm.DB {
	return db.Session(&gorm.Session{Logger: db.Logger.LogMode(gormlogger.Silent)})
}

func requireSingleWrite(result *gorm.DB) error {
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return errors.New("database write did not affect exactly one row")
	}
	return nil
}

// A settings request commits all its keys together. Keep lock ordering
// deterministic when concurrent PostgreSQL transactions overlap.
func saveConfigValues(values map[string]string) error {
	// Do not interpolate secrets into failed or slow SQL traces.
	db := sensitiveDB(database.DB)
	return db.Transaction(func(tx *gorm.DB) error {
		for _, key := range slices.Sorted(maps.Keys(values)) {
			result := tx.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "key"}},
				DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"}),
			}).Create(&database.SysConfig{Key: key, Value: values[key]})
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return errors.New("configuration write affected no row")
			}
		}
		return nil
	})
}
