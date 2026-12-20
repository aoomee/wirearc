package service

import (
	"maps"
	"slices"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"wirearc/internal/database"
)

// A settings request commits all its keys together. Keep lock ordering
// deterministic when concurrent PostgreSQL transactions overlap.
func saveConfigValues(values map[string]string) error {
	return database.DB.Transaction(func(tx *gorm.DB) error {
		for _, key := range slices.Sorted(maps.Keys(values)) {
			if err := tx.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "key"}},
				DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"}),
			}).Create(&database.SysConfig{Key: key, Value: values[key]}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}
